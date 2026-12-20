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
      title: 'Astra R13 Converter Fixture',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Paused Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [{ key: 'note', content: 'R13 test task spec.', parents: [] }],
      bindings: [
        {
          task: 'leaf',
          instruction: 'Write r13.txt and finish.',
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
    model: 'mock-r13-model',
    transport: 'direct',
    systemPrompt: 'Astra R13 test worker.',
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
    timeoutMs: 90000,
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
  }
}

async function seedPausedFilesWorkflow(prefix) {
  const ws = createTempWorkspace(prefix)
  let calls = 0
  const server = await startMockSseServer(() => {
    calls++
    if (calls === 1) {
      return {
        id: 'resp_r13_write',
        toolCalls: [
          {
            id: 'call_r13_write',
            name: 'write',
            arguments: { file_path: 'r13.txt', content: 'R13\n' },
          },
        ],
      }
    }
    return { id: 'resp_r13_done', text: 'R13 resumed cleanly.' }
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
// 1. [DSH R13 P1 #1] Conversion retry MUST NEVER delete writes acknowledged
//    between durable `intent` and the odd `.blobs-tx.epoch`.
// ============================================================================

test('DSH R13 P1 #1: write acknowledged via blobs.writeBytes() between durable intent and odd epoch is never deleted by target-only retry, cleans stale staging, and survives clean re-staging', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r13-1-intent-write-')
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
    const intentFile = path.join(attemptDir, '.pending-convert-swap-intent.json')

    // 1. Interrupt conversion right at 'intent' (durable swap-intent.json written, BEFORE odd epoch)
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r13-1-crash'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
        _onFilesWriteStep(stage) {
          if (stage === 'intent') {
            throw Object.assign(new Error('CRASH_INTENT'), { code: 'CRASH_INTENT' })
          }
        },
      }),
      err => err?.code === 'CRASH_INTENT',
    )

    assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0, '.blobs-tx.epoch is still even at intent crash')
    const intentDoc = JSON.parse(fs.readFileSync(intentFile, 'utf8'))
    assert.ok(intentDoc.preStageEpoch && typeof intentDoc.preStageEpoch === 'object', 'swap-intent must persist preStageEpoch')
    assert.ok(intentDoc.liveSnapshot && Array.isArray(intentDoc.liveSnapshot.entries), 'swap-intent must persist liveSnapshot')
    assert.ok(intentDoc.stagedSnapshot && Array.isArray(intentDoc.stagedSnapshot.entries), 'swap-intent must persist stagedSnapshot')

    // 2. Public caller writes and reads back `accepted.txt` before retry
    const acceptedKey = `${paused.runPrefix}/continuation/accepted.txt`
    const acceptedPath = path.join(contDir, 'accepted.txt')
    const acceptedBody = 'acknowledged-between-intent-and-odd-epoch\n'
    const receipt = storage.blobs.writeBytes(acceptedKey, Buffer.from(acceptedBody, 'utf8'))
    assert.equal(receipt.kind, 'artifact')
    assert.equal(storage.blobs.exists(acceptedKey), true)
    assert.equal(storage.blobs.readText(acceptedKey), acceptedBody)

    // 3. --dry-run with targetRelease and NO sourceConfig MUST fail closed with WORKFLOW_CONVERSION_LIVE_DIVERGED without mutating disk
    const entriesBeforeDryRun = fs.readdirSync(attemptDir).sort()
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        targetRelease: rel100,
        dryRun: true,
      }),
      err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
      'dryRun with no sourceConfig must fail closed when liveDir diverged after intent',
    )
    assert.deepEqual(fs.readdirSync(attemptDir).sort(), entriesBeforeDryRun)

    // 4. Exact R13 #1 counterexample: retry with targetRelease and NO sourceConfig MUST NOT complete-from-staging or delete accepted.txt!
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r13-1-target-only'),
        targetRelease: rel100,
        dryRun: false,
      }),
      err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
      'Retry after post-intent blobs write must fail closed with WORKFLOW_CONVERSION_LIVE_DIVERGED',
    )

    // Stale staging & swap-intent MUST be cleanly removed while liveDir + accepted.txt remain 100% untouched!
    assert.equal(fs.existsSync(intentFile), false, 'stale swap-intent.json must be removed')
    assert.equal(
      fs.readdirSync(attemptDir).some(name => name.startsWith('continuation.migrating-') || name.startsWith('continuation.pre-convert-')),
      false,
      'stale migrating staging dir must be removed',
    )
    assert.equal(storage.blobs.exists(acceptedKey), true, 'accepted.txt MUST NOT be deleted')
    assert.equal(storage.blobs.readText(acceptedKey), acceptedBody)
    assert.equal(fs.readFileSync(acceptedPath, 'utf8'), acceptedBody)
    const liveSnap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
    assert.deepEqual(liveSnap.state.pluginVersions, rel090.pluginVersions)
    assert.equal(liveSnap.state.configHash, checkpointHash)

    // 5. Clean retry WITH original sourceConfig freshly stages liveDir (including accepted.txt) and succeeds!
    const cleanRetry = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir: path.join(ws.base, 'backups-r13-1-clean-retry'),
      executionConfig: validated,
      targetRelease: rel100,
      dryRun: false,
    })
    assert.equal(cleanRetry.ok, true)
    assert.equal(cleanRetry.verification.ok, true)
    assert.equal(storage.blobs.exists(acceptedKey), true)
    assert.equal(storage.blobs.readText(acceptedKey), acceptedBody)
    assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
  } finally {
    await storage.close()
    await server.close()
    ws.cleanup()
  }
})

test('DSH R13 P1 #1 (control & provenance guards): clean intent crash completes from staging; direct liveDir mutation without epoch bump and legacy intent without provenance both fail closed', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A (control): clean intent crash with ZERO intervening writes completes from staging with targetRelease only
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r13-1-clean-intent-')
    try {
      const { snapPath } = retagFilesFixtureRelease({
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
          backupDir: path.join(ws.base, 'backups-r13-1a-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'intent') throw Object.assign(new Error('CRASH_INTENT'), { code: 'CRASH_INTENT' })
          },
        }),
        err => err?.code === 'CRASH_INTENT',
      )

      const dryRes = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        targetRelease: rel100,
        dryRun: true,
      })
      assert.equal(dryRes.ok, true)
      assert.equal(dryRes.interruptedSwapPending, true)
      assert.equal(dryRes.checkpoints[0].pendingSwapCompletion, true)

      const retryRes = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r13-1a-retry'),
        targetRelease: rel100,
        dryRun: false,
      })
      assert.equal(retryRes.ok, true)
      assert.equal(retryRes.verification.ok, true)
      assert.deepEqual(retryRes.interruptedRecovery.map(r => r.action), ['completed-from-staging'])
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
      assert.equal(
        fs.readdirSync(attemptDir).some(n => n.startsWith('continuation.migrating-') || n.startsWith('continuation.pre-convert-') || n === 'continuation.swap-intent.json' || n === '.pending-convert-swap-intent.json'),
        false,
      )
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: direct filesystem write into liveDir at intent (WITHOUT advancing .blobs-tx.epoch) fails closed via liveSnapshot
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r13-1-direct-write-')
    try {
      const { contDir, snapPath } = retagFilesFixtureRelease({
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
          backupDir: path.join(ws.base, 'backups-r13-1b-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'intent') throw Object.assign(new Error('CRASH_INTENT'), { code: 'CRASH_INTENT' })
          },
        }),
        err => err?.code === 'CRASH_INTENT',
      )

      const epochBeforeDirectWrite = readBlobsTxEpoch(ws.directory)
      const directFile = path.join(contDir, 'direct-post-intent.txt')
      fs.writeFileSync(directFile, 'direct-write-survives\n', { mode: 0o600 })
      const epochAfterDirectWrite = readBlobsTxEpoch(ws.directory)
      assert.equal(epochAfterDirectWrite.seq, epochBeforeDirectWrite.seq, 'epoch seq untouched by direct write')
      assert.equal(epochAfterDirectWrite.txId, epochBeforeDirectWrite.txId, 'epoch txId untouched by direct write')

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r13-1b-retry'),
          targetRelease: rel100,
          dryRun: false,
        }),
        err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
      )
      assert.equal(fs.readFileSync(directFile, 'utf8'), 'direct-write-survives\n')
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel090.pluginVersions)
      assert.equal(fs.readdirSync(attemptDir).some(n => n.startsWith('continuation.migrating-') || n === 'continuation.swap-intent.json' || n === '.pending-convert-swap-intent.json'), false)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase C: legacy swap-intent.json missing preStageEpoch / liveSnapshot MUST NOT blindly promote over unverified liveDir
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r13-1-legacy-intent-')
    try {
      const { snapPath } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const intentFile = path.join(attemptDir, '.pending-convert-swap-intent.json')

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r13-1c-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'intent') throw Object.assign(new Error('CRASH_INTENT'), { code: 'CRASH_INTENT' })
          },
        }),
        err => err?.code === 'CRASH_INTENT',
      )

      const legacyIntent = JSON.parse(fs.readFileSync(intentFile, 'utf8'))
      delete legacyIntent.preStageEpoch
      delete legacyIntent.liveSnapshot
      fs.writeFileSync(intentFile, JSON.stringify(legacyIntent, null, 2) + '\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r13-1c-retry'),
          targetRelease: rel100,
          dryRun: false,
        }),
        err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
      )
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel090.pluginVersions)
      assert.equal(fs.readdirSync(attemptDir).some(n => n.startsWith('continuation.migrating-') || n === 'continuation.swap-intent.json' || n === '.pending-convert-swap-intent.json'), false)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 2. [DSH R13 P1 #2] Recovery from a corrupt `swapped` checkpoint MUST NEVER
//    delete healthy sibling blobs written after the swap.
// ============================================================================

test('DSH R13 P1 #2: corrupt swapped head.json alongside post-swap independent-note.txt fails closed with WORKFLOW_CONVERSION_LIVE_DIVERGED and preserves independent-note.txt across apply, standalone recovery, and dryRun', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r13-2-swapped-sibling-')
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

    // 1. Interrupt conversion right at 'swapped'
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r13-2-crash'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
        _onFilesWriteStep(stage) {
          if (stage === 'swapped') {
            throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          }
        },
      }),
      err => err?.code === 'CRASH_SWAPPED',
    )

    // 2. Write & read back healthy sibling blob `independent-note.txt` after the swap
    const noteKey = `${paused.runPrefix}/continuation/independent-note.txt`
    const notePath = path.join(contDir, 'independent-note.txt')
    const noteBody = 'independent-post-swap-note-must-never-be-deleted\n'
    storage.blobs.writeBytes(noteKey, Buffer.from(noteBody, 'utf8'))
    assert.equal(storage.blobs.exists(noteKey), true)
    assert.equal(storage.blobs.readText(noteKey), noteBody)

    // 3. Truncate ONLY head.json (matching R12 control)
    fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

    const entriesBeforeRetry = fs.readdirSync(attemptDir).sort()

    // 4. Exact R13 #2 counterexample: retry with original executionConfig MUST fail closed (NOT replaced-corrupt-live-from-pre-convert!)
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r13-2-retry'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      }),
      err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
      'Retry with original config must fail closed instead of deleting post-swap independent-note.txt',
    )

    // 5. Standalone recoverInterruptedFilesConversions MUST also fail closed
    assert.throws(
      () => recoverInterruptedFilesConversions(ws.directory),
      err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
    )

    // 6. --dry-run MUST also fail closed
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

    // Verify independent-note.txt and liveDir survived 100% untouched!
    assert.equal(fs.existsSync(notePath), true, 'independent-note.txt MUST NOT be deleted')
    assert.equal(fs.readFileSync(notePath, 'utf8'), noteBody)
    assert.equal(storage.blobs.exists(noteKey), true)
    assert.equal(storage.blobs.readText(noteKey), noteBody)
    assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
    assert.deepEqual(fs.readdirSync(attemptDir).sort(), entriesBeforeRetry)
  } finally {
    await storage.close()
    await server.close()
    ws.cleanup()
  }
})

test('DSH R13 P1 #2 (edge cases & control): post-swap modified/deleted sibling, appended record, and legacy intent fail closed; untouched sibling with only truncated head.json still recovers from pre-convert', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A: pre-existing sibling modified after swapped + truncated head.json -> fails closed
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r13-2a-mod-sibling-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const existingPath = path.join(contDir, 'existing-note.txt')
      fs.writeFileSync(existingPath, 'before-swap\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r13-2a-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      fs.writeFileSync(existingPath, 'after-swap-updated\n', { mode: 0o600 })
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory),
        err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
      )
      assert.equal(fs.readFileSync(existingPath, 'utf8'), 'after-swap-updated\n')
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: pre-existing sibling deleted after swapped + truncated head.json -> fails closed (no resurrection)
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r13-2b-del-sibling-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const existingPath = path.join(contDir, 'removable-note.txt')
      fs.writeFileSync(existingPath, 'will-be-deleted-after-swap\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r13-2b-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      fs.rmSync(existingPath)
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory),
        err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
      )
      assert.equal(fs.existsSync(existingPath), false)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase C: post-swap appended journal record (record-99.json) + truncated head.json -> fails closed
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r13-2c-new-record-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r13-2c-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      const newRecPath = path.join(contDir, 'record-99.json')
      fs.writeFileSync(newRecPath, '{"postSwap":true}\n', { mode: 0o600 })
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory),
        err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
      )
      assert.equal(fs.readFileSync(newRecPath, 'utf8'), '{"postSwap":true}\n')
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase D: legacy swap-intent without stagedSnapshot + post-swap independent-note.txt -> still fails closed via pre-convert baseline
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r13-2d-legacy-swapped-')
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const intentFile = path.join(ws.directory, paused.runPrefix, '.pending-convert-swap-intent.json')

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r13-2d-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      const legacyIntent = JSON.parse(fs.readFileSync(intentFile, 'utf8'))
      delete legacyIntent.stagedSnapshot
      fs.writeFileSync(intentFile, JSON.stringify(legacyIntent, null, 2) + '\n', { mode: 0o600 })

      const notePath = path.join(contDir, 'legacy-post-swap.txt')
      fs.writeFileSync(notePath, 'must-survive-legacy\n', { mode: 0o600 })
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory),
        err => err?.code === 'WORKFLOW_CONVERSION_LIVE_DIVERGED',
      )
      assert.equal(fs.readFileSync(notePath, 'utf8'), 'must-survive-legacy\n')
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase E (control): pre-existing sibling completely UNCHANGED after swapped + ONLY head.json truncated -> recovers cleanly!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r13-2e-control-')
    try {
      const { contDir, snapPath, checkpointHash } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const preExisting = path.join(contDir, 'pre-existing.txt')
      fs.writeFileSync(preExisting, 'unchanged-pre-existing\n', { mode: 0o600 })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r13-2e-crash'),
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
      assert.equal(fs.readFileSync(preExisting, 'utf8'), 'unchanged-pre-existing\n')
      const restoredSnap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
      assert.deepEqual(restoredSnap.state.pluginVersions, rel090.pluginVersions)
      assert.equal(restoredSnap.state.configHash, checkpointHash)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 3. [DSH R13 P2 #8] Preserve full 12-bit POSIX modes (`03770`, special bits)
//    AND detect POSIX mode changes (`0640 -> 0600`) during `staged`.
// ============================================================================

test('DSH R13 P2 #8 (a): conversion preserves full 12-bit POSIX modes (03770 nested dir, child 0700 dir without inherited setgid, special file bits, and liveDir root mode)', async () => {
  if (process.platform === 'win32') return

  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r13-8a-modes-')
  try {
    const { contDir, snapPath } = retagFilesFixtureRelease({
      directory: ws.directory,
      runPrefix: paused.runPrefix,
      validatedConfig: validated,
      markerRelease: rel090,
    })

    const sharedDir = path.join(contDir, 'shared')
    const privateSubDir = path.join(sharedDir, 'private')
    const dataFile = path.join(sharedDir, 'data.txt')
    const specialFile = path.join(sharedDir, 'special.txt')

    fs.mkdirSync(sharedDir, { mode: 0o700 })
    fs.mkdirSync(privateSubDir, { mode: 0o700 })
    fs.writeFileSync(dataFile, 'mode-data\n', { mode: 0o640 })
    fs.writeFileSync(specialFile, 'special-bits\n', { mode: 0o640 })

    fs.chmodSync(dataFile, 0o640)
    fs.chmodSync(specialFile, 0o3640)
    fs.chmodSync(privateSubDir, 0o700)
    fs.chmodSync(sharedDir, 0o3770)
    fs.chmodSync(contDir, 0o1700)

    const expectedRootMode = fs.lstatSync(contDir).mode & 0o7777
    const expectedSharedMode = fs.lstatSync(sharedDir).mode & 0o7777
    const expectedPrivateMode = fs.lstatSync(privateSubDir).mode & 0o7777
    const expectedDataMode = fs.lstatSync(dataFile).mode & 0o7777
    const expectedSpecialMode = fs.lstatSync(specialFile).mode & 0o7777

    assert.equal(expectedSharedMode, 0o3770, 'precondition: kernel supports 03770 on nested dir')
    assert.equal(expectedPrivateMode, 0o700)
    assert.equal(expectedDataMode, 0o640)

    const res = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir: path.join(ws.base, 'backups-r13-8a'),
      executionConfig: validated,
      targetRelease: rel100,
      dryRun: false,
    })
    assert.equal(res.ok, true)
    assert.equal(res.verification.ok, true)
    assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)

    assert.equal(fs.lstatSync(contDir).mode & 0o7777, expectedRootMode, 'live continuation root 12-bit mode must be preserved')
    assert.equal(fs.lstatSync(sharedDir).mode & 0o7777, expectedSharedMode, 'nested directory mode 03770 must NOT be truncated to 0770')
    assert.equal(fs.lstatSync(privateSubDir).mode & 0o7777, expectedPrivateMode, 'child directory must preserve 0700 without inheriting parent setgid')
    assert.equal(fs.lstatSync(dataFile).mode & 0o7777, expectedDataMode, 'nested file mode 0640 must be preserved')
    assert.equal(fs.lstatSync(specialFile).mode & 0o7777, expectedSpecialMode, 'nested file 12-bit mode must be preserved')
    assert.equal(fs.readFileSync(dataFile, 'utf8'), 'mode-data\n')
    assert.equal(fs.readFileSync(specialFile, 'utf8'), 'special-bits\n')
  } finally {
    await server.close()
    ws.cleanup()
  }
})

test('DSH R13 P2 #8 (b): tightening file mode (0640 -> 0600) or directory mode (03770 -> 0700) at staged fails closed with DIRECT_EXECUTION_LEASE_HELD and clean retry preserves tightened modes', async () => {
  if (process.platform === 'win32') return

  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r13-8b-chmod-staged-')
  try {
    const { contDir, snapPath } = retagFilesFixtureRelease({
      directory: ws.directory,
      runPrefix: paused.runPrefix,
      validatedConfig: validated,
      markerRelease: rel090,
    })
    const attemptDir = path.join(ws.directory, paused.runPrefix)
    const secretFile = path.join(contDir, 'secret.txt')
    const boxDir = path.join(contDir, 'box')
    fs.writeFileSync(secretFile, 'tighten-me\n', { mode: 0o640 })
    fs.chmodSync(secretFile, 0o640)
    fs.mkdirSync(boxDir, { mode: 0o700 })
    fs.chmodSync(boxDir, 0o3770)

    // 1. Exact R13 #8b counterexample: tighten secret.txt from 0640 -> 0600 at staged
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r13-8b-file'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
        _onFilesWriteStep(stage) {
          if (stage === 'staged') {
            fs.chmodSync(secretFile, 0o600)
          }
        },
      }),
      err => err?.code === 'DIRECT_EXECUTION_LEASE_HELD',
      'Tightening file mode 0640 -> 0600 at staged must fail closed with DIRECT_EXECUTION_LEASE_HELD',
    )
    assert.equal(fs.lstatSync(secretFile).mode & 0o7777, 0o600, 'Tightened 0600 mode must NOT be reverted to 0640')
    assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel090.pluginVersions)
    assert.equal(fs.readdirSync(attemptDir).some(n => n.startsWith('continuation.migrating-')), false)

    // 2. Also verify directory mode tightening (03770 -> 0700) at staged fails closed
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r13-8b-dir'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
        _onFilesWriteStep(stage) {
          if (stage === 'staged') {
            fs.chmodSync(boxDir, 0o700)
          }
        },
      }),
      err => err?.code === 'DIRECT_EXECUTION_LEASE_HELD',
      'Tightening directory mode 03770 -> 0700 at staged must fail closed with DIRECT_EXECUTION_LEASE_HELD',
    )
    assert.equal(fs.lstatSync(boxDir).mode & 0o7777, 0o700, 'Tightened 0700 dir mode must NOT be reverted to 03770')

    // 3. Also verify root continuation/ dir mode tightening at staged fails closed
    fs.chmodSync(contDir, 0o750)
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r13-8b-root'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
        _onFilesWriteStep(stage) {
          if (stage === 'staged') {
            fs.chmodSync(contDir, 0o700)
          }
        },
      }),
      err => err?.code === 'DIRECT_EXECUTION_LEASE_HELD',
      'Tightening root continuation/ mode 0750 -> 0700 at staged must fail closed with DIRECT_EXECUTION_LEASE_HELD',
    )
    assert.equal(fs.lstatSync(contDir).mode & 0o7777, 0o700)

    // 4. Clean retry succeeds and preserves all tightened modes!
    const clean = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir: path.join(ws.base, 'backups-r13-8b-clean'),
      executionConfig: validated,
      targetRelease: rel100,
      dryRun: false,
    })
    assert.equal(clean.ok, true)
    assert.equal(clean.verification.ok, true)
    assert.equal(fs.lstatSync(secretFile).mode & 0o7777, 0o600)
    assert.equal(fs.lstatSync(boxDir).mode & 0o7777, 0o700)
    assert.equal(fs.lstatSync(contDir).mode & 0o7777, 0o700)
    assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
  } finally {
    await server.close()
    ws.cleanup()
  }
})
