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
import { readBlobsTxEpoch } from '../platform/store.mjs'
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
      title: 'Astra R14 Converter Fixture',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Paused Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [{ key: 'note', content: 'R14 test task spec.', parents: [] }],
      bindings: [
        {
          task: 'leaf',
          instruction: 'Write r14.txt and finish.',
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
    model: 'mock-r14-model',
    transport: 'direct',
    systemPrompt: 'Astra R14 test worker.',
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
        id: 'resp_r14_write',
        toolCalls: [
          {
            id: 'call_r14_write',
            name: 'write',
            arguments: { file_path: 'r14.txt', content: 'R14\n' },
          },
        ],
      }
    }
    return { id: 'resp_r14_done', text: 'R14 resumed cleanly.' }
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

// ============================================================================
// 1. [DSH R14 P1 #1] Never delete user directories whose name starts with
//    `continuation.migrating-` or `continuation.pre-convert-`.
// ============================================================================

test('DSH R14 P1 #1: user directories named continuation.migrating-* / continuation.pre-convert-* (even UUID-shaped) survive recovery, dryRun, and full conversion untouched', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-1-user-dirs-')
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
      { key: `${paused.runPrefix}/continuation.migrating-notes/summary.txt`, body: 'user-migrating-notes\n' },
      { key: `${paused.runPrefix}/continuation.pre-convert-notes/archive.txt`, body: 'user-pre-convert-notes\n' },
      { key: `${paused.runPrefix}/continuation.migrating-deadbeef-123/uuid-shaped.txt`, body: 'user-uuid-migrating\n' },
      { key: `${paused.runPrefix}/continuation.pre-convert-deadbeef-123/uuid-shaped.txt`, body: 'user-uuid-pre-convert\n' },
      { key: `${paused.runPrefix}/continuation.migrating-plain.txt`, body: 'user-plain-file\n' },
    ]
    for (const item of userBlobs) {
      const receipt = storage.blobs.writeBytes(item.key, Buffer.from(item.body, 'utf8'))
      assert.equal(receipt.kind, 'artifact')
      assert.equal(storage.blobs.readText(item.key), item.body)
    }

    // Public blobs API MUST NOT be able to forge the converter ownership marker
    assert.throws(
      () => storage.blobs.writeBytes(
        `${paused.runPrefix}/.pending-convert-artifact.continuation.migrating-deadbeef-123.json`,
        Buffer.from('{"forged":true}\n', 'utf8'),
      ),
      err => err?.code === 'WORKFLOW_STORAGE_RESERVED_PATH',
      'Public blobs.writeBytes must reject reserved converter ownership marker paths',
    )

    // 1. Standalone recovery MUST leave all user directories completely untouched
    const rec = recoverInterruptedFilesConversions(ws.directory)
    assert.deepEqual(rec, [], 'User directories without ownership markers must not trigger recovery')
    for (const item of userBlobs) {
      assert.equal(storage.blobs.exists(item.key), true, `${item.key} must survive standalone recovery`)
      assert.equal(storage.blobs.readText(item.key), item.body)
    }

    // 2. --dry-run MUST NOT report interruptedSwapPending or touch user directories
    const dry = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      executionConfig: validated,
      targetRelease: rel100,
      dryRun: true,
    })
    assert.equal(dry.ok, true)
    assert.equal(Boolean(dry.interruptedSwapPending), false, 'User dirs must not be misclassified as interrupted swaps')
    for (const item of userBlobs) {
      assert.equal(storage.blobs.readText(item.key), item.body)
    }

    // 3. Full conversion MUST succeed AND preserve all user directories untouched
    const applied = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir: path.join(ws.base, 'backups-r14-1'),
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
  } finally {
    await storage.close()
    await server.close()
    ws.cleanup()
  }
})

test('DSH R14 P1 #1 (coexistence with crash recovery): real staged and moved-live crashes clean ONLY converter-owned artifacts while preserving user continuation.migrating-notes and continuation.pre-convert-notes', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  for (const crashStage of ['staged', 'moved-live']) {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow(`astra-r14-1-coexist-${crashStage}-`)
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
      const migNotesKey = `${paused.runPrefix}/continuation.migrating-notes/summary.txt`
      const preNotesKey = `${paused.runPrefix}/continuation.pre-convert-notes/summary.txt`
      storage.blobs.writeBytes(migNotesKey, Buffer.from(`mig-notes-${crashStage}\n`, 'utf8'))
      storage.blobs.writeBytes(preNotesKey, Buffer.from(`pre-notes-${crashStage}\n`, 'utf8'))

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, `backups-r14-1-${crashStage}-crash`),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === crashStage) {
              throw Object.assign(new Error(`CRASH_${crashStage}`), { code: `CRASH_${crashStage}` })
            }
          },
        }),
        err => err?.code === `CRASH_${crashStage}`,
      )

      // Retry recovers converter-owned artifacts and cleans converter markers ONLY
      const retried = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, `backups-r14-1-${crashStage}-retry`),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      })
      assert.equal(retried.ok, true)
      assert.equal(retried.verification.ok, true)
      assert.equal(retried.interruptedRecovery.length, 1)
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)

      // Converter-owned dirs, swap-intent, and owner markers MUST be gone
      const entriesAfter = fs.readdirSync(attemptDir)
      assert.equal(entriesAfter.includes('continuation.swap-intent.json'), false)
      assert.equal(entriesAfter.includes('.pending-convert-swap-intent.json'), false)
      assert.equal(entriesAfter.some(n => n.startsWith('.pending-convert-artifact.')), false)
      assert.deepEqual(
        entriesAfter.filter(n => n.startsWith('continuation.migrating-') || n.startsWith('continuation.pre-convert-')).sort(),
        ['continuation.migrating-notes', 'continuation.pre-convert-notes'],
      )

      // User directories MUST survive 100% untouched
      assert.equal(storage.blobs.readText(migNotesKey), `mig-notes-${crashStage}\n`)
      assert.equal(storage.blobs.readText(preNotesKey), `pre-notes-${crashStage}\n`)
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 2. [DSH R14 P1 #2] Verify replacement tree's ordinary files & modes against
//    stagedSnapshot / liveSnapshot in BOTH directions before promotion or rollback.
// ============================================================================

test('DSH R14 P1 #2 (Direction A - moved-live): damaged staging report.txt is NEVER promoted over intact pre-convert; recovery restores intact pre-convert (and apply re-stages cleanly)', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase 1: standalone recoverInterruptedFilesConversions with matching targetRelease + expectedTargetHash
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-2a-moved-live-recover-')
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
      storage.blobs.writeBytes(reportKey, Buffer.from('complete\n', 'utf8'))
      if (process.platform !== 'win32') fs.chmodSync(reportPath, 0o640)

      // Interrupt at moved-live
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-2a-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'moved-live') throw Object.assign(new Error('CRASH_MOVED_LIVE'), { code: 'CRASH_MOVED_LIVE' })
          },
        }),
        err => err?.code === 'CRASH_MOVED_LIVE',
      )

      const intentDoc = JSON.parse(fs.readFileSync(path.join(attemptDir, '.pending-convert-swap-intent.json'), 'utf8'))
      const stagingReportPath = path.join(attemptDir, intentDoc.staging, 'report.txt')
      const preConvertReportPath = path.join(attemptDir, intentDoc.backup, 'report.txt')
      assert.equal(fs.readFileSync(stagingReportPath, 'utf8'), 'complete\n')
      assert.equal(fs.readFileSync(preConvertReportPath, 'utf8'), 'complete\n')

      // Corrupt ONLY staging's ordinary report.txt (staging's journal remains 100% valid!)
      fs.writeFileSync(stagingReportPath, 'truncated\n', { mode: 0o640 })
      if (process.platform !== 'win32') fs.chmodSync(stagingReportPath, 0o640)

      // Target-only dryRun MUST NOT claim pendingSwapCompletion from damaged staging
      const entriesBeforeDry = fs.readdirSync(attemptDir).sort()
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          targetRelease: rel100,
          dryRun: true,
        }),
        err => err?.code === 'CONVERT_CONFIG_REQUIRED_FOR_ACTIVE_CHECKPOINT',
      )
      assert.deepEqual(fs.readdirSync(attemptDir).sort(), entriesBeforeDry)

      // Standalone recovery with matching targetRelease MUST refuse damaged staging and restore intact pre-convert!
      const expectedTargetHash = computeDurableConfigHash(validated, null, rel100.pluginVersions)
      const rec = recoverInterruptedFilesConversions(ws.directory, {
        targetRelease: rel100,
        expectedTargetHash,
        hasExplicitConfig: true,
      })
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'restored-from-pre-convert')
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)
      assert.equal(fs.readFileSync(reportPath, 'utf8'), 'complete\n', 'Healthy pre-convert report.txt must be restored')
      assert.equal(storage.blobs.readText(reportKey), 'complete\n')
      if (process.platform !== 'win32') {
        assert.equal(fs.lstatSync(reportPath).mode & 0o7777, 0o640, 'Original 0640 mode must be preserved')
      }
      assert.equal(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.configHash, checkpointHash)
      assert.equal(fs.readdirSync(attemptDir).some(n => n.startsWith('continuation.migrating-') || n.startsWith('continuation.pre-convert-') || n.startsWith('.pending-convert-artifact.') || n === 'continuation.swap-intent.json' || n === '.pending-convert-swap-intent.json'), false)
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase 2: convertWorkflowInstance with sourceConfig restores healthy pre-convert and re-converts cleanly to 1.0.0
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-2a-moved-live-apply-')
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
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      storage.blobs.writeBytes(reportKey, Buffer.from('complete\n', 'utf8'))

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-2a2-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'moved-live') throw Object.assign(new Error('CRASH_MOVED_LIVE'), { code: 'CRASH_MOVED_LIVE' })
          },
        }),
        err => err?.code === 'CRASH_MOVED_LIVE',
      )

      const intentDoc = JSON.parse(fs.readFileSync(path.join(attemptDir, '.pending-convert-swap-intent.json'), 'utf8'))
      fs.writeFileSync(path.join(attemptDir, intentDoc.staging, 'report.txt'), 'truncated\n', { mode: 0o600 })

      const applied = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r14-2a2-retry'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      })
      assert.equal(applied.ok, true)
      assert.equal(applied.verification.ok, true)
      assert.equal(applied.interruptedRecovery.length, 1)
      assert.equal(applied.interruptedRecovery[0].action, 'restored-from-pre-convert')
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
      assert.equal(fs.readFileSync(path.join(contDir, 'report.txt'), 'utf8'), 'complete\n')
      assert.equal(storage.blobs.readText(reportKey), 'complete\n')
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})

test('DSH R14 P1 #2 (Direction A - both damaged & POSIX mode tamper): fails closed with WORKFLOW_CONVERSION_ARTIFACT_DAMAGED when both staging and pre-convert fail snapshots, and catches staging mode tampering', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase 1: BOTH staging and pre-convert have damaged report.txt -> fail closed leaving all directories untouched
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-2a-both-damaged-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      fs.writeFileSync(path.join(contDir, 'report.txt'), 'complete\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-2ab-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'moved-live') throw Object.assign(new Error('CRASH_MOVED_LIVE'), { code: 'CRASH_MOVED_LIVE' })
          },
        }),
        err => err?.code === 'CRASH_MOVED_LIVE',
      )

      const intentDoc = JSON.parse(fs.readFileSync(path.join(attemptDir, '.pending-convert-swap-intent.json'), 'utf8'))
      fs.writeFileSync(path.join(attemptDir, intentDoc.staging, 'report.txt'), 'staging-corrupt\n', { mode: 0o600 })
      fs.writeFileSync(path.join(attemptDir, intentDoc.backup, 'report.txt'), 'backup-corrupt\n', { mode: 0o600 })

      const entriesBefore = fs.readdirSync(attemptDir).sort()

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory, {
          targetRelease: rel100,
          expectedTargetHash: computeDurableConfigHash(validated, null, rel100.pluginVersions),
          hasExplicitConfig: true,
        }),
        err => err?.code === 'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
      )
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-2ab-retry'),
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

      // All directories and files remain untouched for manual inspection
      assert.deepEqual(fs.readdirSync(attemptDir).sort(), entriesBefore)
      assert.equal(fs.existsSync(contDir), false)
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 1)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase 2 (POSIX): staging report.txt mode changed 0640 -> 0600 (same bytes) -> refuses damaged staging, restores intact pre-convert
  if (process.platform !== 'win32') {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-2a-mode-tamper-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportPath = path.join(contDir, 'report.txt')
      fs.writeFileSync(reportPath, 'complete\n', { mode: 0o640 })
      fs.chmodSync(reportPath, 0o640)

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-2am-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'moved-live') throw Object.assign(new Error('CRASH_MOVED_LIVE'), { code: 'CRASH_MOVED_LIVE' })
          },
        }),
        err => err?.code === 'CRASH_MOVED_LIVE',
      )

      const intentDoc = JSON.parse(fs.readFileSync(path.join(attemptDir, '.pending-convert-swap-intent.json'), 'utf8'))
      fs.chmodSync(path.join(attemptDir, intentDoc.staging, 'report.txt'), 0o600)

      const rec = recoverInterruptedFilesConversions(ws.directory, {
        targetRelease: rel100,
        expectedTargetHash: computeDurableConfigHash(validated, null, rel100.pluginVersions),
        hasExplicitConfig: true,
      })
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'restored-from-pre-convert')
      assert.equal(fs.lstatSync(reportPath).mode & 0o7777, 0o640)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase 3: crash at intent + damaged staging report.txt MUST NOT promote damaged staging over healthy liveDir
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-2a-intent-damaged-staging-')
    try {
      const { contDir, snapPath, checkpointHash } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportPath = path.join(contDir, 'report.txt')
      fs.writeFileSync(reportPath, 'complete\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-2ai-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'intent') throw Object.assign(new Error('CRASH_INTENT'), { code: 'CRASH_INTENT' })
          },
        }),
        err => err?.code === 'CRASH_INTENT',
      )

      const intentDoc = JSON.parse(fs.readFileSync(path.join(attemptDir, '.pending-convert-swap-intent.json'), 'utf8'))
      fs.writeFileSync(path.join(attemptDir, intentDoc.staging, 'report.txt'), 'truncated\n', { mode: 0o600 })

      const rec = recoverInterruptedFilesConversions(ws.directory, {
        targetRelease: rel100,
        expectedTargetHash: computeDurableConfigHash(validated, null, rel100.pluginVersions),
        hasExplicitConfig: false,
      })
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'cleaned-leftover-artifacts')
      assert.equal(fs.readFileSync(reportPath, 'utf8'), 'complete\n')
      assert.equal(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.configHash, checkpointHash)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }
})

test('DSH R14 P1 #2 (Direction B - swapped): corrupt live head.json alongside damaged pre-convert report.txt (or mode change) fails closed with WORKFLOW_CONVERSION_ARTIFACT_DAMAGED and preserves healthy live report.txt', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase 1: pre-convert report.txt truncated ('complete' -> 'truncated') while live report.txt is still 'complete'
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-2b-swapped-damaged-backup-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      const reportPath = path.join(contDir, 'report.txt')
      storage.blobs.writeBytes(reportKey, Buffer.from('complete\n', 'utf8'))

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-2b-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      const intentDoc = JSON.parse(fs.readFileSync(path.join(attemptDir, '.pending-convert-swap-intent.json'), 'utf8'))
      // Damage live head.json AND pre-convert's report.txt, leaving live report.txt intact!
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })
      fs.writeFileSync(path.join(attemptDir, intentDoc.backup, 'report.txt'), 'truncated\n', { mode: 0o600 })

      const entriesBefore = fs.readdirSync(attemptDir).sort()

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory),
        err => err?.code === 'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
        'Standalone recovery must refuse to replace healthy live report.txt with damaged pre-convert backup',
      )
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-2b-retry'),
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

      // Healthy live report.txt MUST remain untouched!
      assert.equal(fs.readFileSync(reportPath, 'utf8'), 'complete\n')
      assert.equal(storage.blobs.readText(reportKey), 'complete\n')
      assert.deepEqual(fs.readdirSync(attemptDir).sort(), entriesBefore)
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase 2 (POSIX): pre-convert report.txt mode changed 0640 -> 0600 -> fails closed
  if (process.platform !== 'win32') {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-2b-swapped-mode-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportPath = path.join(contDir, 'report.txt')
      fs.writeFileSync(reportPath, 'complete\n', { mode: 0o640 })
      fs.chmodSync(reportPath, 0o640)

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-2bm-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      const intentDoc = JSON.parse(fs.readFileSync(path.join(attemptDir, '.pending-convert-swap-intent.json'), 'utf8'))
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })
      fs.chmodSync(path.join(attemptDir, intentDoc.backup, 'report.txt'), 0o600)

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory),
        err => err?.code === 'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
      )
      assert.equal(fs.lstatSync(reportPath).mode & 0o7777, 0o640)
      assert.equal(fs.readFileSync(reportPath, 'utf8'), 'complete\n')
    } finally {
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 3. [DSH R14 P1 #3] Never exempt unowned ordinary blobs matching `snapshot-*.json`
//    (or `record-*.json`) from post-`swapped` live divergence checks.
// ============================================================================

test('DSH R14 P1 #3: modifying pre-existing unowned snapshot-cafe.json after swapped + corrupt head.json fails closed with WORKFLOW_CONVERSION_LIVE_DIVERGED and preserves "after"', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-3-snapshot-cafe-')
  const storage = createDshStorageAdapter({
    storageFormat: 'files',
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
  })
  try {
    const { contDir, snapBase } = retagFilesFixtureRelease({
      directory: ws.directory,
      runPrefix: paused.runPrefix,
      validatedConfig: validated,
      markerRelease: rel090,
    })
    const attemptDir = path.join(ws.directory, paused.runPrefix)
    const cafeKey = `${paused.runPrefix}/continuation/snapshot-cafe.json`
    const cafePath = path.join(contDir, 'snapshot-cafe.json')
    storage.blobs.writeBytes(cafeKey, Buffer.from('before\n', 'utf8'))
    assert.equal(storage.blobs.readText(cafeKey), 'before\n')

    // 1. Interrupt conversion right at 'swapped'
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r14-3-crash'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
        _onFilesWriteStep(stage) {
          if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
        },
      }),
      err => err?.code === 'CRASH_SWAPPED',
    )

    // Verify swap-intent persists exact journalOwnedFiles excluding unowned snapshot-cafe.json
    const intentDoc = JSON.parse(fs.readFileSync(path.join(attemptDir, '.pending-convert-swap-intent.json'), 'utf8'))
    assert.ok(Array.isArray(intentDoc.journalOwnedFiles), 'swap-intent must persist exact journalOwnedFiles')
    assert.equal(intentDoc.journalOwnedFiles.includes('head.json'), true)
    assert.equal(intentDoc.journalOwnedFiles.includes(snapBase), true)
    assert.equal(intentDoc.journalOwnedFiles.includes('snapshot-cafe.json'), false, 'Unowned snapshot-cafe.json must NOT be in journalOwnedFiles')

    // 2. Update unowned ordinary blob snapshot-cafe.json to 'after' after swapped, then corrupt head.json
    storage.blobs.writeBytes(cafeKey, Buffer.from('after\n', 'utf8'))
    assert.equal(storage.blobs.readText(cafeKey), 'after\n')
    fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

    const entriesBefore = fs.readdirSync(attemptDir).sort()

    // 3. Apply, standalone recovery, AND dryRun MUST ALL fail closed with WORKFLOW_CONVERSION_LIVE_DIVERGED
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r14-3-retry'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      }),
      err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
    )
    assert.throws(
      () => recoverInterruptedFilesConversions(ws.directory),
      err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
    )
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: true,
      }),
      err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
    )

    // 4. snapshot-cafe.json MUST still hold 'after\n' (NEVER reverted to 'before\n')
    assert.equal(fs.readFileSync(cafePath, 'utf8'), 'after\n')
    assert.equal(storage.blobs.readText(cafeKey), 'after\n')
    assert.deepEqual(fs.readdirSync(attemptDir).sort(), entriesBefore)
  } finally {
    await storage.close()
    await server.close()
    ws.cleanup()
  }
})

test('DSH R14 P1 #3 (edge cases & control): unowned record-99.json, legacy intent without journalOwnedFiles, and tampered journalOwnedFiles fail closed; untouched snapshot-cafe.json still recovers cleanly', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A: pre-existing unowned record-99.json updated after swapped -> fails closed
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-3a-record99-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const unownedRecPath = path.join(contDir, 'record-99.json')
      fs.writeFileSync(unownedRecPath, 'before-rec\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-3a-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      fs.writeFileSync(unownedRecPath, 'after-rec\n', { mode: 0o600 })
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory),
        err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
      )
      assert.equal(fs.readFileSync(unownedRecPath, 'utf8'), 'after-rec\n')
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: legacy intent missing journalOwnedFiles + modified snapshot-cafe.json -> still fails closed using verified pre-convert journal
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-3b-legacy-cafe-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const cafePath = path.join(contDir, 'snapshot-cafe.json')
      fs.writeFileSync(cafePath, 'before\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-3b-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      const intentFile = path.join(attemptDir, '.pending-convert-swap-intent.json')
      const legacyIntent = JSON.parse(fs.readFileSync(intentFile, 'utf8'))
      delete legacyIntent.journalOwnedFiles
      fs.writeFileSync(intentFile, JSON.stringify(legacyIntent, null, 2) + '\n', { mode: 0o600 })

      fs.writeFileSync(cafePath, 'after\n', { mode: 0o600 })
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory),
        err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
      )
      assert.equal(fs.readFileSync(cafePath, 'utf8'), 'after\n')
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase C: tampered swap-intent injecting snapshot-cafe.json into journalOwnedFiles -> fails closed
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-3c-tampered-owned-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const cafePath = path.join(contDir, 'snapshot-cafe.json')
      fs.writeFileSync(cafePath, 'before\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-3c-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      const intentFile = path.join(attemptDir, '.pending-convert-swap-intent.json')
      const tamperedIntent = JSON.parse(fs.readFileSync(intentFile, 'utf8'))
      tamperedIntent.journalOwnedFiles = [...tamperedIntent.journalOwnedFiles, 'snapshot-cafe.json']
      fs.writeFileSync(intentFile, JSON.stringify(tamperedIntent, null, 2) + '\n', { mode: 0o600 })

      fs.writeFileSync(cafePath, 'after\n', { mode: 0o600 })
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory),
        err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
      )
      assert.equal(fs.readFileSync(cafePath, 'utf8'), 'after\n')
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase D (control): untouched snapshot-cafe.json + ONLY head.json corrupted -> recovers cleanly from pre-convert
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-3d-control-cafe-')
    try {
      const { contDir, snapPath, checkpointHash } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const cafePath = path.join(contDir, 'snapshot-cafe.json')
      fs.writeFileSync(cafePath, 'before\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-3d-crash'),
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

      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'replaced-corrupt-live-from-pre-convert')
      assert.equal(fs.readFileSync(cafePath, 'utf8'), 'before\n')
      assert.equal(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.configHash, checkpointHash)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 4. [DSH R14 P2 #4] Allow valid POSIX literal backslashes in blob basenames
//    during conversion (and still reject them on win32).
// ============================================================================

test('DSH R14 P2 #4: POSIX files-mode workflow containing literal backslash blob basenames converts end-to-end and recovers cleanly across moved-live, while win32 rejects backslash names', async () => {
  if (process.platform === 'win32') return

  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A: end-to-end conversion preserves literal backslash files & nested backslash dirs
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-4a-posix-backslash-')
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

      const directKey = `${paused.runPrefix}/continuation/finance\\weekly.txt`
      const nestedKey = `${paused.runPrefix}/continuation/reports\\2026/summary\\final.txt`
      const directBody = 'weekly-ledger-bytes\n'
      const nestedBody = 'nested-backslash-bytes\n'

      storage.blobs.writeBytes(directKey, Buffer.from(directBody, 'utf8'))
      storage.blobs.writeBytes(nestedKey, Buffer.from(nestedBody, 'utf8'))
      const directPath = path.join(contDir, 'finance\\weekly.txt')
      const nestedPath = path.join(contDir, 'reports\\2026', 'summary\\final.txt')
      fs.chmodSync(directPath, 0o640)

      assert.equal(storage.blobs.readText(directKey), directBody)
      assert.equal(storage.blobs.readText(nestedKey), nestedBody)

      // Simulated win32 MUST still reject backslash entry names (omit projectRoot/storageRoot
      // so the existing files marker binding is used while exercising win32 path validation)
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          backupDir: path.join(ws.base, 'backups-r14-4a-win32'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _platform: 'win32',
        }),
        err => err?.code === 'WORKFLOW_STORAGE_UNSAFE_FILE',
      )

      // POSIX dryRun + apply MUST succeed cleanly!
      const dry = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: true,
      })
      assert.equal(dry.ok, true)
      assert.equal(dry.changed, true)

      const applied = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r14-4a-apply'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      })
      assert.equal(applied.ok, true)
      assert.equal(applied.verification.ok, true)
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)

      // Exact files, bytes, and modes preserved!
      assert.equal(fs.existsSync(directPath), true)
      assert.equal(fs.readFileSync(directPath, 'utf8'), directBody)
      assert.equal(fs.lstatSync(directPath).mode & 0o7777, 0o640)
      assert.equal(storage.blobs.readText(directKey), directBody)

      assert.equal(fs.existsSync(nestedPath), true)
      assert.equal(fs.readFileSync(nestedPath, 'utf8'), nestedBody)
      assert.equal(storage.blobs.readText(nestedKey), nestedBody)
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: crash at moved-live with literal backslash file recovers cleanly through stagedSnapshot verification
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r14-4b-backslash-moved-live-')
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
      const directKey = `${paused.runPrefix}/continuation/finance\\weekly.txt`
      const directBody = 'moved-live-backslash-survives\n'
      storage.blobs.writeBytes(directKey, Buffer.from(directBody, 'utf8'))

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r14-4b-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'moved-live') throw Object.assign(new Error('CRASH_MOVED_LIVE'), { code: 'CRASH_MOVED_LIVE' })
          },
        }),
        err => err?.code === 'CRASH_MOVED_LIVE',
      )

      const recovered = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r14-4b-retry'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      })
      assert.equal(recovered.ok, true)
      assert.equal(recovered.verification.ok, true)
      assert.equal(recovered.interruptedRecovery.length, 1)
      assert.equal(recovered.interruptedRecovery[0].action, 'completed-from-staging')
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
      assert.equal(storage.blobs.readText(directKey), directBody)
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})
