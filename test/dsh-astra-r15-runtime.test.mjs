// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { digest } from 'unitflow-core'
import { createDirectHost } from '../host.mjs'
import { validateConfig } from '../index.mjs'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { isReservedPhysicalStorageKey, readBlobsTxEpoch } from '../platform/store.mjs'
import {
  computeDurableConfigHash,
  convertWorkflowInstance,
  recoverInterruptedFilesConversions,
} from '../scripts/convert.mjs'
import { createTempWorkspace, startMockSseServer } from './helpers/mock-sse-server.mjs'

const FILE_RELEASE_TAG = 'files-compatibility-v1\n'
const sha256 = value => createHash('sha256').update(value).digest('hex')
const seal = value => {
  const body = JSON.parse(JSON.stringify(value))
  return { ...body, checksum: digest(body) }
}

function makeRelease(unitflowVersion, coreVersion = unitflowVersion, extra = {}) {
  return {
    workflowCompatibilityEpoch: 1,
    pluginVersions: {
      'dsh-unitflow': unitflowVersion,
      'unitflow-core': coreVersion,
    },
    ...extra,
  }
}

function makeSimpleProposal() {
  return {
    taskGraph: {
      title: 'Astra R15 Converter Fixture',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Paused Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [{ key: 'note', content: 'R15 test task spec.', parents: [] }],
      bindings: [
        {
          task: 'leaf',
          instruction: 'Write r15.txt and finish.',
          contexts: ['note'],
          inheritReports: [],
          tools: ['write', 'read'],
        },
      ],
    },
  }
}

function makeHostConfig(ws, endpoint) {
  return {
    storageFormat: 'files',
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    provider: 'mock-openai',
    model: 'mock-r15-model',
    transport: 'direct',
    systemPrompt: 'Astra R15 test worker.',
    allowedTools: ['write', 'read'],
    supervision: false,
    direct: {
      endpoint,
      api: 'openai-compatible',
      protocol: 'chat-completions',
      durable: true,
      runtime: {
        modules: ['filesystem', 'state'],
        sandboxMode: 'workspace-write',
        approvalPolicy: 'never',
        instructions: false,
      },
    },
    maxOutputTokens: 1024,
    maxRequestsPerTask: 8,
    timeoutMs: 30000,
  }
}

function retagFilesFixtureRelease({ directory, runPrefix, validatedConfig, markerRelease, checkpointRelease = markerRelease }) {
  const checkpointHash = computeDurableConfigHash(validatedConfig, null, checkpointRelease.pluginVersions)
  const markerPath = path.join(directory, '.workflow-storage-v1')
  const rawMarker = fs.readFileSync(markerPath, 'utf8')
  const parsed = JSON.parse(rawMarker.slice(FILE_RELEASE_TAG.length))
  parsed.release = markerRelease
  fs.writeFileSync(markerPath, FILE_RELEASE_TAG + JSON.stringify(parsed) + '\n', { mode: 0o600 })

  const contDir = path.join(directory, runPrefix, 'continuation')
  const head = JSON.parse(fs.readFileSync(path.join(contDir, 'head.json'), 'utf8'))
  const records = []
  let checkpointSeq = -1
  for (let seq = 1; seq <= head.sequence; seq++) {
    const rec = JSON.parse(fs.readFileSync(path.join(contDir, `record-${seq}.json`), 'utf8'))
    records.push(rec)
    if (['READY', 'PAUSED', 'REPORT_READY'].includes(rec.phase)) checkpointSeq = seq
  }
  const snapBase = path.basename(records[checkpointSeq - 1].data.snapshot.ref)
  const snapPath = path.join(contDir, snapBase)
  const snap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
  const { checksum: _s, ...snapBody } = snap
  snapBody.state.workflowCompatibilityEpoch = checkpointRelease.workflowCompatibilityEpoch
  snapBody.state.pluginVersions = { ...checkpointRelease.pluginVersions }
  snapBody.state.configHash = checkpointHash
  const newSnapBytes = Buffer.from(JSON.stringify(seal(snapBody)) + '\n', 'utf8')
  fs.writeFileSync(snapPath, newSnapBytes, { mode: 0o600 })

  let prev = checkpointSeq === 1 ? null : records[checkpointSeq - 2].checksum
  for (let seq = checkpointSeq; seq <= head.sequence; seq++) {
    const { checksum: _r, ...recBody } = records[seq - 1]
    recBody.previous = prev
    if (seq === checkpointSeq) {
      recBody.data = {
        ...recBody.data,
        snapshot: {
          ...recBody.data.snapshot,
          sha256: sha256(newSnapBytes),
          ...(Object.hasOwn(recBody.data.snapshot, 'bytes') ? { bytes: newSnapBytes.length } : {}),
        },
      }
    }
    const sealed = seal(recBody)
    prev = sealed.checksum
    fs.writeFileSync(path.join(contDir, `record-${seq}.json`), JSON.stringify(sealed) + '\n', { mode: 0o600 })
  }
  const newHead = seal({ schema: 1, sequence: head.sequence, record: prev })
  fs.writeFileSync(path.join(contDir, 'head.json'), JSON.stringify(newHead) + '\n', { mode: 0o600 })
  return {
    contDir,
    snapBase,
    snapRelKey: `${runPrefix}/continuation/${snapBase}`,
    snapPath,
    checkpointHash,
    headChecksum: newHead.record,
    headSequence: head.sequence,
  }
}

async function seedPausedFilesWorkflow(prefix) {
  const ws = createTempWorkspace(prefix)
  let calls = 0
  const server = await startMockSseServer(() => {
    calls++
    if (calls === 1) {
      return {
        id: 'resp_r15_write',
        toolCalls: [
          {
            id: 'call_r15_write',
            name: 'write',
            arguments: { file_path: 'r15.txt', content: 'R15\n' },
          },
        ],
      }
    }
    return { id: 'resp_r15_done', text: 'R15 resumed cleanly.' }
  })
  let host = null
  try {
    const config = makeHostConfig(ws, server.endpoint)
    const validated = validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...config })
    host = await createDirectHost(config)
    host.runner.submit(makeSimpleProposal())
    const paused = await host.runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
    assert.equal(paused.paused, true)
    await host.close()
    host = null
    return { ws, server, config, validated, paused, getCalls: () => calls }
  } catch (err) {
    if (host) await host.close()
    await server.close()
    ws.cleanup()
    throw err
  }
}

function assertNoConverterArtifacts(attemptDir, { allowUserSwapIntent = false } = {}) {
  const entries = fs.readdirSync(attemptDir)
  assert.equal(entries.some(n => n.startsWith('continuation.migrating-')), false, `leftover migrating dir: ${entries}`)
  assert.equal(entries.some(n => n.startsWith('continuation.pre-convert-')), false, `leftover pre-convert dir: ${entries}`)
  assert.equal(entries.some(n => n.startsWith('continuation.broken-')), false, `leaked continuation.broken-*: ${entries}`)
  assert.equal(entries.some(n => n.startsWith('.pending-convert-')), false, `leftover .pending-convert-*: ${entries}`)
  if (!allowUserSwapIntent) {
    assert.equal(entries.includes('continuation.swap-intent.json'), false, `leftover swap-intent: ${entries}`)
  }
}

// ============================================================================
// 1. [DSH R15 P1 #1] Never treat or delete an ordinary public blob named
//    `continuation.swap-intent.json` lacking valid converter ownership/schema.
// ============================================================================

test('DSH R15 P1 #1: ordinary public blobs named continuation.swap-intent.json survive recovery, dryRun, and full conversion untouched', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-1-user-intent-')
  const storage = createDshStorageAdapter({
    storageFormat: 'files',
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
  })
  try {
    const { snapPath } = retagFilesFixtureRelease({
      directory: ws.directory,
      runPrefix: paused.runPrefix,
      validatedConfig: validated,
      markerRelease: rel090,
    })

    const userBlobs = [
      { key: 'attempt_fixture/continuation.swap-intent.json', body: '{"note":"keep"}' },
      { key: 'attempt_invalid_json/continuation.swap-intent.json', body: '{not-valid-json' },
      { key: 'attempt_partial_schema/continuation.swap-intent.json', body: '{"schema":1,"live":"continuation"}' },
      {
        key: 'attempt_forged_schema/continuation.swap-intent.json',
        body: JSON.stringify({
          schema: 1,
          format: 'dsh-continuation-swap-intent-v1',
          live: 'continuation',
          staging: 'continuation.migrating-12345678-9ab',
          backup: 'continuation.pre-convert-12345678-9ab',
          expectedHeadChecksum: null,
          createdAt: '2026-01-01T00:00:00.000Z',
        }),
      },
      { key: 'attempt_dir_fixture/continuation.swap-intent.json/note.txt', body: 'nested-user-note\n' },
      // Also place an ordinary user blob right inside the live paused attempt being converted!
      { key: `${paused.runPrefix}/continuation.swap-intent.json`, body: '{"note":"keep-in-live-attempt"}' },
    ]
    for (const item of userBlobs) {
      const receipt = storage.blobs.writeBytes(item.key, Buffer.from(item.body, 'utf8'))
      assert.equal(receipt.kind, 'artifact')
      assert.equal(storage.blobs.readText(item.key), item.body)
    }

    // Reserved converter swap-intent & owner marker paths MUST be rejected by public DshBlobStore
    assert.throws(
      () => storage.blobs.writeBytes(
        `${paused.runPrefix}/.pending-convert-swap-intent.json`,
        Buffer.from('{"forged":true}\n', 'utf8'),
      ),
      err => err?.code === 'WORKFLOW_STORAGE_RESERVED_PATH',
    )
    assert.throws(
      () => storage.blobs.writeBytes(
        `${paused.runPrefix}/.pending-convert-artifact.continuation.swap-intent.json.json`,
        Buffer.from('{"forged":true}\n', 'utf8'),
      ),
      err => err?.code === 'WORKFLOW_STORAGE_RESERVED_PATH',
    )

    // 1. Standalone recovery MUST do nothing and preserve EVERY user continuation.swap-intent.json!
    const rec = recoverInterruptedFilesConversions(ws.directory)
    assert.deepEqual(rec, [])
    for (const item of userBlobs) {
      assert.equal(storage.blobs.exists(item.key), true, `${item.key} must survive standalone recovery`)
      assert.equal(storage.blobs.readText(item.key), item.body)
    }

    // 2. --dry-run MUST NOT misclassify user continuation.swap-intent.json as interruptedSwapPending
    const dry = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      executionConfig: validated,
      targetRelease: rel100,
      dryRun: true,
    })
    assert.equal(dry.ok, true)
    assert.equal(Boolean(dry.interruptedSwapPending), false)
    for (const item of userBlobs) {
      assert.equal(storage.blobs.readText(item.key), item.body)
    }

    // 3. Full conversion MUST succeed AND preserve ALL user continuation.swap-intent.json blobs (including in the live attempt!)
    const applied = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir: path.join(ws.base, 'backups-r15-1-apply'),
      executionConfig: validated,
      targetRelease: rel100,
      dryRun: false,
    })
    assert.equal(applied.ok, true)
    assert.equal(applied.verification.ok, true)
    assert.deepEqual(applied.interruptedRecovery ?? [], [])
    assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
    for (const item of userBlobs) {
      assert.equal(storage.blobs.exists(item.key), true, `${item.key} must survive full conversion`)
      assert.equal(storage.blobs.readText(item.key), item.body)
    }
    assertNoConverterArtifacts(path.join(ws.directory, paused.runPrefix), { allowUserSwapIntent: true })
  } finally {
    await storage.close()
    await server.close()
    ws.cleanup()
  }
})

for (const crashStage of ['staged', 'intent', 'moved-live', 'swapped-pre-epoch', 'swapped']) {
  test(`DSH R15 P1 #1 (coexistence with crash recovery — ${crashStage}): crash preserves user continuation.swap-intent.json via reserved fallback`, async () => {
    const rel090 = makeRelease('0.9.0', '0.9.0')
    const rel100 = makeRelease('1.0.0', '1.0.0')
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow(`astra-r15-1-coexist-${crashStage}-`)
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { snapPath } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const userIntentKey = `${paused.runPrefix}/continuation.swap-intent.json`
      const userBody = `{"note":"keep-${crashStage}"}`
      storage.blobs.writeBytes(userIntentKey, Buffer.from(userBody, 'utf8'))

      let seenIntentPath = null
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, `backups-r15-1-${crashStage}-crash`),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage, info) {
            if (stage === crashStage) {
              seenIntentPath = info.intentFile
              throw Object.assign(new Error(`CRASH_${crashStage}`), { code: `CRASH_${crashStage}` })
            }
          },
        }),
        err => err?.code === `CRASH_${crashStage}`,
      )

      assert.equal(path.basename(seenIntentPath), '.pending-convert-swap-intent.json', 'Must fall back to reserved swap-intent file when user occupies continuation.swap-intent.json')
      if (crashStage !== 'staged') {
        const reservedDoc = JSON.parse(fs.readFileSync(seenIntentPath, 'utf8'))
        assert.equal(reservedDoc.format, 'dsh-continuation-swap-intent-v1')
      }

      const retried = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, `backups-r15-1-${crashStage}-retry`),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      })
      assert.equal(retried.ok, true)
      assert.equal(retried.verification.ok, true)
      assert.equal(retried.interruptedRecovery.length, 1)
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
      assert.equal(storage.blobs.readText(userIntentKey), userBody, `User continuation.swap-intent.json must survive ${crashStage} crash + retry`)
      assertNoConverterArtifacts(attemptDir, { allowUserSwapIntent: true })
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  })
}

test('DSH R15 P1 #1 (control): converter-owned swap-intent stamps format and cleans up even if truncated', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')
  // Control: converter-owned continuation.swap-intent.json stamps format='dsh-continuation-swap-intent-v1'
  // and even if truncated mid-crash, its reserved owner marker still lets recovery clean it up.
  const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-1-owned-truncated-')
  try {
    retagFilesFixtureRelease({
      directory: ws.directory,
      runPrefix: paused.runPrefix,
      validatedConfig: validated,
      markerRelease: rel090,
    })
    const attemptDir = path.join(ws.directory, paused.runPrefix)
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r15-1-ctrl-crash'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
        _onFilesWriteStep(stage) {
          if (stage === 'intent') throw Object.assign(new Error('CRASH_INTENT'), { code: 'CRASH_INTENT' })
        },
      }),
      err => err?.code === 'CRASH_INTENT',
    )
    const intentPath = path.join(attemptDir, '.pending-convert-swap-intent.json')
    const doc = JSON.parse(fs.readFileSync(intentPath, 'utf8'))
    assert.equal(doc.format, 'dsh-continuation-swap-intent-v1')
    assert.equal(fs.existsSync(path.join(attemptDir, 'continuation.swap-intent.json')), false)
    // Corrupt converter-owned reserved swap-intent JSON -> still cleaned up cleanly!
    fs.writeFileSync(intentPath, '{truncated-owned-intent', { mode: 0o600 })
    const rec = recoverInterruptedFilesConversions(ws.directory)
    assert.equal(rec.length, 1)
    assert.equal(rec[0].action, 'cleaned-leftover-artifacts')
    assertNoConverterArtifacts(attemptDir)
  } finally {
    await server.close()
    ws.cleanup()
  }
})

// ============================================================================
// 2. [DSH R15 P1 #2] Verify FULL live tree against intent.stagedSnapshot before
//    advancing an owned odd epoch and deleting pre-convert.
// ============================================================================

test('DSH R15 P1 #2: damaged ordinary live file in post-rename pre-epoch window is NEVER committed; recovery rolls back intact pre-convert (and apply re-stages cleanly)', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A: standalone recovery rolls back intact pre-convert when live/report.txt is damaged ('good' -> 'bad')
  // while live's journal is still 100% valid and owned odd epoch (seq: 1) is active!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-2a-pre-epoch-recover-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { contDir, snapPath, checkpointHash } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      const reportPath = path.join(contDir, 'report.txt')
      storage.blobs.writeBytes(reportKey, Buffer.from('good\n', 'utf8'))
      if (process.platform !== 'win32') fs.chmodSync(reportPath, 0o640)

      // Interrupt right AFTER staging -> live rename and BEFORE advancing odd .blobs-tx.epoch!
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-2a-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped-pre-epoch') {
              throw Object.assign(new Error('CRASH_SWAPPED_PRE_EPOCH'), { code: 'CRASH_SWAPPED_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_SWAPPED_PRE_EPOCH',
      )

      const oddEpoch = readBlobsTxEpoch(ws.directory)
      assert.equal(oddEpoch.seq % 2, 1, 'Epoch must still be converter-owned ODD')
      assert.throws(
        () => storage.blobs.readText(reportKey),
        err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      )

      // Damage ONLY ordinary live file report.txt ('good\n' -> 'bad\n'); live journal remains valid!
      fs.writeFileSync(reportPath, 'bad\n', { mode: 0o640 })
      if (process.platform !== 'win32') fs.chmodSync(reportPath, 0o640)

      // dryRun MUST NOT claim live (1.0.0 with bad) is already migrated; it falls back to intact 0.9.0 pre-convert!
      const entriesBeforeDry = fs.readdirSync(attemptDir).sort()
      const dry = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: true,
      })
      assert.equal(dry.ok, true)
      assert.equal(dry.interruptedSwapPending, true)
      assert.equal(dry.interruptedSwaps[0].sourceKind, 'pre-convert')
      assert.equal(dry.checkpoints[0].alreadyMigrated, false)
      assert.deepEqual(fs.readdirSync(attemptDir).sort(), entriesBeforeDry)

      // Standalone recovery MUST roll back intact pre-convert ('good\n'), advance epoch to EVEN, and clean up!
      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'replaced-corrupt-live-from-pre-convert')
      assert.equal(readBlobsTxEpoch(ws.directory).seq, oddEpoch.seq + 1)
      assert.equal(fs.readFileSync(reportPath, 'utf8'), 'good\n', 'Must NOT commit damaged "bad" live file')
      assert.equal(storage.blobs.readText(reportKey), 'good\n')
      if (process.platform !== 'win32') {
        assert.equal(fs.lstatSync(reportPath).mode & 0o7777, 0o640, 'Original 0640 mode must be restored')
      }
      assert.equal(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.configHash, checkpointHash)
      assertNoConverterArtifacts(attemptDir)
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: convertWorkflowInstance apply rolls back intact pre-convert and re-stages cleanly to 1.0.0 with 'good\n'
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-2b-pre-epoch-apply-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { contDir, snapPath } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      const reportPath = path.join(contDir, 'report.txt')
      storage.blobs.writeBytes(reportKey, Buffer.from('good\n', 'utf8'))

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-2b-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped-pre-epoch') {
              throw Object.assign(new Error('CRASH_SWAPPED_PRE_EPOCH'), { code: 'CRASH_SWAPPED_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_SWAPPED_PRE_EPOCH',
      )

      fs.writeFileSync(reportPath, 'bad\n', { mode: 0o600 })

      const applied = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r15-2b-retry'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      })
      assert.equal(applied.ok, true)
      assert.equal(applied.verification.ok, true)
      assert.equal(applied.interruptedRecovery.length, 1)
      assert.equal(applied.interruptedRecovery[0].action, 'replaced-corrupt-live-from-pre-convert')
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
      assert.equal(storage.blobs.readText(reportKey), 'good\n')
      assertNoConverterArtifacts(path.join(ws.directory, paused.runPrefix))
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})

test('DSH R15 P1 #2 (both damaged, POSIX mode tamper, and intact control): fails closed with WORKFLOW_CONVERSION_ARTIFACT_DAMAGED when both live & pre-convert are damaged, catches mode tamper, and commits intact live matching stagedSnapshot', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase 1: BOTH live and pre-convert damaged at swapped-pre-epoch -> fail closed leaving everything untouched
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-2c-both-damaged-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportPath = path.join(contDir, 'report.txt')
      fs.writeFileSync(reportPath, 'good\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-2c-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped-pre-epoch') {
              throw Object.assign(new Error('CRASH_SWAPPED_PRE_EPOCH'), { code: 'CRASH_SWAPPED_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_SWAPPED_PRE_EPOCH',
      )

      const intentDoc = JSON.parse(fs.readFileSync(path.join(attemptDir, '.pending-convert-swap-intent.json'), 'utf8'))
      fs.writeFileSync(reportPath, 'bad-live\n', { mode: 0o600 })
      fs.writeFileSync(path.join(attemptDir, intentDoc.backup, 'report.txt'), 'bad-backup\n', { mode: 0o600 })

      const epochBefore = readBlobsTxEpoch(ws.directory)
      const entriesBefore = fs.readdirSync(attemptDir).sort()

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory),
        err => err?.code === 'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
      )
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-2c-retry'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
        }),
        err => err?.code === 'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
      )
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: true,
        }),
        err => err?.code === 'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
      )

      assert.equal(readBlobsTxEpoch(ws.directory).seq, epochBefore.seq)
      assert.deepEqual(fs.readdirSync(attemptDir).sort(), entriesBefore)
      assert.equal(fs.readFileSync(reportPath, 'utf8'), 'bad-live\n')
      assert.equal(fs.readFileSync(path.join(attemptDir, intentDoc.backup, 'report.txt'), 'utf8'), 'bad-backup\n')
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase 2 (POSIX): live/report.txt mode tampered 0640 -> 0600 (same bytes) at swapped-pre-epoch -> rolls back intact pre-convert
  if (process.platform !== 'win32') {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-2d-mode-tamper-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const reportPath = path.join(contDir, 'report.txt')
      fs.writeFileSync(reportPath, 'good\n', { mode: 0o640 })
      fs.chmodSync(reportPath, 0o640)

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-2d-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped-pre-epoch') {
              throw Object.assign(new Error('CRASH_SWAPPED_PRE_EPOCH'), { code: 'CRASH_SWAPPED_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_SWAPPED_PRE_EPOCH',
      )

      fs.chmodSync(reportPath, 0o600)
      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'replaced-corrupt-live-from-pre-convert')
      assert.equal(fs.lstatSync(reportPath).mode & 0o7777, 0o640)
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase 3 (control): intact live matching stagedSnapshot at swapped-pre-epoch cleanly commits 1.0.0
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-2e-intact-control-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { snapPath } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      storage.blobs.writeBytes(reportKey, Buffer.from('good\n', 'utf8'))

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-2e-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped-pre-epoch') {
              throw Object.assign(new Error('CRASH_SWAPPED_PRE_EPOCH'), { code: 'CRASH_SWAPPED_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_SWAPPED_PRE_EPOCH',
      )

      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 1)
      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'cleaned-leftover-artifacts')
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
      assert.equal(storage.blobs.readText(reportKey), 'good\n')
      assertNoConverterArtifacts(path.join(ws.directory, paused.runPrefix))
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 3. [DSH R15 P1 #3] Never strand the files store if rollback (or forward swap)
//    is interrupted AFTER renaming verified pre-convert -> live (or staging -> live)
//    and BEFORE advancing the owned odd epoch.
// ============================================================================

test('DSH R15 P1 #3: interrupting rollback after pre-convert -> live and before advancing owned odd epoch never strands the store (retry advances epoch, cleans up, restores public reads/writes)', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A: standalone recovery retry + full public store verification
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-3a-rollback-stranded-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { contDir, snapPath, checkpointHash } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      const reportPath = path.join(contDir, 'report.txt')
      storage.blobs.writeBytes(reportKey, Buffer.from('good\n', 'utf8'))
      const beforeList = storage.blobs.list()
      const beforeUsage = storage.blobs.usageBytes()

      // 1. Crash conversion at swapped-pre-epoch (odd epoch seq 1), then damage live/report.txt
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-3a-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped-pre-epoch') {
              throw Object.assign(new Error('CRASH_SWAPPED_PRE_EPOCH'), { code: 'CRASH_SWAPPED_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_SWAPPED_PRE_EPOCH',
      )
      fs.writeFileSync(reportPath, 'bad\n', { mode: 0o600 })

      // 2. Interrupt recovery right AFTER pre-convert -> live rename and BEFORE advancing odd epoch!
      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory, {
          _onRecoveryStep(stage) {
            if (stage === 'restored-backup-pre-epoch') {
              throw Object.assign(new Error('CRASH_AFTER_RESTORE_PRE_EPOCH'), { code: 'CRASH_AFTER_RESTORE_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_AFTER_RESTORE_PRE_EPOCH',
      )

      // Verify exact pre-fix stranding state: NO staging dir, NO backup dir, live exists, odd epoch still active!
      const midEntries = fs.readdirSync(attemptDir)
      assert.equal(midEntries.includes('continuation'), true)
      assert.equal(midEntries.some(n => n.startsWith('continuation.migrating-')), false)
      assert.equal(midEntries.some(n => n.startsWith('continuation.pre-convert-')), false)
      assert.equal(midEntries.includes('.pending-convert-swap-intent.json'), true)
      assert.equal(midEntries.includes('continuation.swap-intent.json'), false)
      assert.equal(midEntries.some(n => n.startsWith('.pending-convert-broken-')), true)
      const oddEpoch = readBlobsTxEpoch(ws.directory)
      assert.equal(oddEpoch.seq % 2, 1)
      assert.throws(
        () => storage.blobs.readText(reportKey),
        err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      )

      // 3. --dry-run MUST NOT throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION and MUST NOT mutate disk
      const midEntriesSorted = [...midEntries].sort()
      const dry = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: true,
      })
      assert.equal(dry.ok, true)
      assert.equal(dry.interruptedSwapPending, true)
      assert.deepEqual(fs.readdirSync(attemptDir).sort(), midEntriesSorted)

      // 4. Retry recovery MUST finalize rollback, advance odd epoch -> even, and delete intent + broken dir + markers!
      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'cleaned-leftover-artifacts')
      assert.equal(rec[0].finalized, 'rollback')
      assert.equal(readBlobsTxEpoch(ws.directory).seq, oddEpoch.seq + 1)
      assertNoConverterArtifacts(attemptDir)

      // 5. Public store is completely unstranded with exact baseline list, usageBytes, and restored 0.9.0 data!
      assert.equal(storage.blobs.readText(reportKey), 'good\n')
      assert.deepEqual(storage.blobs.list(), beforeList)
      assert.equal(storage.blobs.usageBytes(), beforeUsage)
      assert.equal(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.configHash, checkpointHash)

      // Public writes also succeed cleanly after recovery
      storage.blobs.writeBytes(`${paused.runPrefix}/after-unstrand.txt`, Buffer.from('ok\n', 'utf8'))
      assert.equal(storage.blobs.readText(`${paused.runPrefix}/after-unstrand.txt`), 'ok\n')
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: convertWorkflowInstance apply from stranded rollback window unstrands AND completes 0.9.0 -> 1.0.0
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-3b-rollback-apply-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { contDir, snapPath } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      storage.blobs.writeBytes(reportKey, Buffer.from('good\n', 'utf8'))

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-3b-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped-pre-epoch') {
              throw Object.assign(new Error('CRASH_SWAPPED_PRE_EPOCH'), { code: 'CRASH_SWAPPED_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_SWAPPED_PRE_EPOCH',
      )
      fs.writeFileSync(path.join(contDir, 'report.txt'), 'bad\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-3b-rec-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onRecoveryStep(stage) {
            if (stage === 'restored-backup-pre-epoch') {
              throw Object.assign(new Error('CRASH_AFTER_RESTORE_PRE_EPOCH'), { code: 'CRASH_AFTER_RESTORE_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_AFTER_RESTORE_PRE_EPOCH',
      )

      const applied = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r15-3b-retry'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      })
      assert.equal(applied.ok, true)
      assert.equal(applied.verification.ok, true)
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
      assert.equal(storage.blobs.readText(reportKey), 'good\n')
      assertNoConverterArtifacts(path.join(ws.directory, paused.runPrefix))
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})

test('DSH R15 P1 #3 (forward-swap no-dirs & neither-snapshot fail-closed): finalizes verified stagedSnapshot when staging & backup are gone, and fails closed with WORKFLOW_CONVERSION_ARTIFACT_DAMAGED if live matches neither snapshot', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase C: completed forward swap (matches stagedSnapshot) with NO staging/backup dirs remaining & owned odd epoch
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-3c-forward-nodirs-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { snapPath } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      storage.blobs.writeBytes(reportKey, Buffer.from('good\n', 'utf8'))

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-3c-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped-pre-epoch') {
              throw Object.assign(new Error('CRASH_SWAPPED_PRE_EPOCH'), { code: 'CRASH_SWAPPED_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_SWAPPED_PRE_EPOCH',
      )

      // Remove pre-convert dir & its owner marker to simulate completed forward swap with neither staging nor backup remaining
      const intentDoc = JSON.parse(fs.readFileSync(path.join(attemptDir, '.pending-convert-swap-intent.json'), 'utf8'))
      fs.rmSync(path.join(attemptDir, intentDoc.backup), { recursive: true, force: true })
      fs.rmSync(path.join(attemptDir, `.pending-convert-artifact.${intentDoc.backup}.json`), { force: true })

      const oddEpoch = readBlobsTxEpoch(ws.directory)
      assert.equal(oddEpoch.seq % 2, 1)

      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'cleaned-leftover-artifacts')
      assert.equal(rec[0].finalized, 'swap')
      assert.equal(readBlobsTxEpoch(ws.directory).seq, oddEpoch.seq + 1)
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
      assert.equal(storage.blobs.readText(reportKey), 'good\n')
      assertNoConverterArtifacts(attemptDir)
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase D: live matches NEITHER liveSnapshot NOR stagedSnapshot while owned odd epoch & intent remain (no staging/backup)
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-3d-neither-snap-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportPath = path.join(contDir, 'report.txt')
      fs.writeFileSync(reportPath, 'good\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-3d-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped-pre-epoch') {
              throw Object.assign(new Error('CRASH_SWAPPED_PRE_EPOCH'), { code: 'CRASH_SWAPPED_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_SWAPPED_PRE_EPOCH',
      )
      fs.writeFileSync(reportPath, 'bad\n', { mode: 0o600 })

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory, {
          _onRecoveryStep(stage) {
            if (stage === 'restored-backup-pre-epoch') {
              throw Object.assign(new Error('CRASH_AFTER_RESTORE_PRE_EPOCH'), { code: 'CRASH_AFTER_RESTORE_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_AFTER_RESTORE_PRE_EPOCH',
      )

      // Tamper restored live so it matches NEITHER liveSnapshot NOR stagedSnapshot!
      fs.writeFileSync(reportPath, 'tampered-neither\n', { mode: 0o600 })
      const epochBefore = readBlobsTxEpoch(ws.directory)
      const entriesBefore = fs.readdirSync(attemptDir).sort()

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory),
        err => err?.code === 'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
      )
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-3d-retry'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
        }),
        err => err?.code === 'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
      )
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: true,
        }),
        err => err?.code === 'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
      )

      assert.equal(readBlobsTxEpoch(ws.directory).seq, epochBefore.seq)
      assert.deepEqual(fs.readdirSync(attemptDir).sort(), entriesBefore)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 4. [DSH R15 P2 #10] Never leak `continuation.broken-*` in the public blob
//    namespace on interrupted rollback; quarantine under dot-prefixed reserved
//    `.pending-convert-broken-<uuid>` and clean up completely on retry.
// ============================================================================

test('DSH R15 P2 #10: interrupted rollback moves corrupt live to reserved .pending-convert-broken-<uuid>, never leaks into blobs.list() or usageBytes(), and cleans up completely on retry', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A: even-epoch post-swapped corrupt live interrupted right after moving corrupt live -> .pending-convert-broken-*
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-10a-broken-even-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { contDir, snapPath, checkpointHash } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      storage.blobs.writeBytes(reportKey, Buffer.from('good-payload-for-usage-check\n', 'utf8'))

      const baselineList = storage.blobs.list()
      const baselineUsage = storage.blobs.usageBytes()

      // Crash at swapped (even epoch), corrupt live/head.json
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-10a-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      // Interrupt rollback right AFTER moving corrupt live -> .pending-convert-broken-<uuid> and BEFORE backup -> live!
      let capturedBrokenName = null
      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory, {
          _onRecoveryStep(stage, info) {
            if (stage === 'moved-corrupt-live') {
              capturedBrokenName = info.brokenName
              throw Object.assign(new Error('CRASH_MOVED_CORRUPT_LIVE'), { code: 'CRASH_MOVED_CORRUPT_LIVE' })
            }
          },
        }),
        err => err?.code === 'CRASH_MOVED_CORRUPT_LIVE',
      )

      assert.ok(capturedBrokenName && capturedBrokenName.startsWith('.pending-convert-broken-'))
      const midEntries = fs.readdirSync(attemptDir)
      assert.equal(midEntries.some(n => n.startsWith('continuation.broken-')), false, 'Must NEVER create public continuation.broken-*')
      assert.equal(midEntries.includes(capturedBrokenName), true)
      assert.equal(midEntries.includes(`.pending-convert-artifact.${capturedBrokenName}.json`), true)
      assert.equal(isReservedPhysicalStorageKey(`${paused.runPrefix}/${capturedBrokenName}/report.txt`), true)

      // Even-epoch rollback now opens a converter-owned ODD rollback epoch BEFORE moved-corrupt-live,
      // fencing public blobs.list()/readText()/usageBytes() across the missing-live gap while
      // reserved .pending-convert-broken-* paths are strictly rejected.
      const rollbackOddEpoch = readBlobsTxEpoch(ws.directory)
      assert.equal(rollbackOddEpoch.seq % 2, 1, 'Rollback must fence moved-corrupt-live under an ODD epoch')
      assert.throws(
        () => storage.blobs.list(),
        err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      )
      assert.throws(
        () => storage.blobs.readBytes(`${paused.runPrefix}/${capturedBrokenName}/report.txt`),
        err => err?.code === 'WORKFLOW_STORAGE_RESERVED_PATH',
      )
      assert.throws(
        () => storage.blobs.usageBytes(`${paused.runPrefix}/${capturedBrokenName}`),
        err => err?.code === 'WORKFLOW_STORAGE_RESERVED_PATH',
      )
      assert.throws(
        () => storage.blobs.usageBytes(),
        err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      )

      // Retry recovery restores pre-convert, advances odd rollback epoch -> clean EVEN, removes .pending-convert-broken-* + markers, and restores exact baseline list & usageBytes!
      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'restored-from-pre-convert')
      assert.equal(readBlobsTxEpoch(ws.directory).seq, rollbackOddEpoch.seq + 1)
      assertNoConverterArtifacts(attemptDir)
      assert.equal(storage.blobs.readText(reportKey), 'good-payload-for-usage-check\n')
      assert.equal(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.configHash, checkpointHash)
      assert.deepEqual(storage.blobs.list(), baselineList, 'blobs.list() must match exact baseline with zero leaks')
      assert.equal(storage.blobs.usageBytes(), baselineUsage, 'usageBytes() must match exact baseline after recovery')

      // Even if a leftover .pending-convert-broken-* dir exists under a clean EVEN epoch (e.g. crash right after
      // advancing epoch and before cleanup), it MUST be invisible to blobs.list(), rejected by readBytes()/usageBytes(),
      // and contribute 0 bytes to usageBytes(), then cleaned up cleanly on next recovery!
      const postEpochBrokenDir = path.join(attemptDir, capturedBrokenName)
      fs.mkdirSync(postEpochBrokenDir, { mode: 0o700 })
      fs.writeFileSync(path.join(postEpochBrokenDir, 'report.txt'), 'quarantined-bytes-not-counted\n', { mode: 0o600 })
      assert.deepEqual(storage.blobs.list(), baselineList, 'quarantined .pending-convert-broken-* must never leak into blobs.list()')
      assert.equal(storage.blobs.usageBytes(), baselineUsage, 'usageBytes must NOT count quarantined .pending-convert-broken-* bytes')
      const cleanupRec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(cleanupRec.length, 1)
      assertNoConverterArtifacts(attemptDir)
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: odd-epoch rollback interrupted at moved-corrupt-live restores backup cleanly, advances epoch, and leaves zero leaks
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r15-10b-broken-odd-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { contDir, snapPath, checkpointHash } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      storage.blobs.writeBytes(reportKey, Buffer.from('good-odd-payload\n', 'utf8'))

      const baselineList = storage.blobs.list()
      const baselineUsage = storage.blobs.usageBytes()

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r15-10b-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped-pre-epoch') {
              throw Object.assign(new Error('CRASH_SWAPPED_PRE_EPOCH'), { code: 'CRASH_SWAPPED_PRE_EPOCH' })
            }
          },
        }),
        err => err?.code === 'CRASH_SWAPPED_PRE_EPOCH',
      )
      fs.writeFileSync(path.join(contDir, 'report.txt'), 'corrupt-odd-payload\n', { mode: 0o600 })

      let capturedBrokenName = null
      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory, {
          _onRecoveryStep(stage, info) {
            if (stage === 'moved-corrupt-live') {
              capturedBrokenName = info.brokenName
              throw Object.assign(new Error('CRASH_MOVED_CORRUPT_LIVE'), { code: 'CRASH_MOVED_CORRUPT_LIVE' })
            }
          },
        }),
        err => err?.code === 'CRASH_MOVED_CORRUPT_LIVE',
      )

      assert.ok(capturedBrokenName && capturedBrokenName.startsWith('.pending-convert-broken-'))
      assert.equal(fs.readdirSync(attemptDir).some(n => n.startsWith('continuation.broken-')), false)
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 1)

      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'restored-from-pre-convert')
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)
      assertNoConverterArtifacts(attemptDir)
      assert.equal(storage.blobs.readText(reportKey), 'good-odd-payload\n')
      assert.equal(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.configHash, checkpointHash)
      assert.deepEqual(storage.blobs.list(), baselineList)
      assert.equal(storage.blobs.usageBytes(), baselineUsage)
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})
