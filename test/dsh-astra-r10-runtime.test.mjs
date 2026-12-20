// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { digest } from 'unitflow-core'
import { createDirectHost } from '../host.mjs'
import { validateConfig } from '../index.mjs'
import { DshBlobStore } from '../adapter/blob-store.mjs'
import { BLOBS_TX_EPOCH_FILE, readBlobsTxEpoch } from '../platform/store.mjs'
import { WorkflowDatabase } from '../workflow-database.mjs'
import {
  admitWorkflowRelease,
  openWorkflowStorage,
  storageBinding,
} from '../workflow-io.mjs'
import {
  computeDurableConfigHash,
  convertAll,
  convertWorkflowInstance,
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
      title: 'Astra R10 Converter Fixture',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Paused Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [{ key: 'note', content: 'R10 test task spec.', parents: [] }],
      bindings: [
        {
          task: 'leaf',
          instruction: 'Write r10.txt and finish.',
          contexts: ['note'],
          inheritReports: [],
          tools: ['write', 'read'],
        },
      ],
    },
  }
}

function makeHostConfig(ws, endpoint, storageFormat) {
  return {
    storageFormat,
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    provider: 'mock-openai',
    model: 'mock-r10-model',
    transport: 'direct',
    systemPrompt: 'Astra R10 test worker.',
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

function retagFixtureRelease({ mode, directory, storageRoot, runPrefix, validatedConfig, markerRelease, checkpointRelease = markerRelease }) {
  const checkpointHash = computeDurableConfigHash(validatedConfig, null, checkpointRelease.pluginVersions)

  if (mode === 'files') {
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
      snapRelKey: `${runPrefix}/continuation/${snapBase}`,
      snapPath,
      checkpointHash,
      headChecksum: newHead.record,
    }
  }

  const binding = storageBinding(fs.realpathSync(storageRoot), fs.realpathSync(directory))
  const wdb = new WorkflowDatabase(directory, binding)
  try {
    return wdb.transaction(() => {
      wdb.q('UPDATE instance SET workflow_release = ? WHERE id = 1').run(JSON.stringify(markerRelease))

      const contPrefix = `${runPrefix}/continuation`
      const head = JSON.parse(wdb.read(`${contPrefix}/head.json`).toString('utf8'))
      const records = []
      let checkpointSeq = -1
      for (let seq = 1; seq <= head.sequence; seq++) {
        const rec = JSON.parse(wdb.read(`${contPrefix}/record-${seq}.json`).toString('utf8'))
        records.push(rec)
        if (['READY', 'PAUSED', 'REPORT_READY'].includes(rec.phase)) checkpointSeq = seq
      }
      const snapBase = path.basename(records[checkpointSeq - 1].data.snapshot.ref)
      const snapRelKey = `${contPrefix}/${snapBase}`
      const snap = JSON.parse(wdb.read(snapRelKey).toString('utf8'))
      const { checksum: _s, ...snapBody } = snap
      snapBody.state.workflowCompatibilityEpoch = checkpointRelease.workflowCompatibilityEpoch
      snapBody.state.pluginVersions = { ...checkpointRelease.pluginVersions }
      snapBody.state.configHash = checkpointHash
      const newSnapBytes = Buffer.from(JSON.stringify(seal(snapBody)) + '\n', 'utf8')
      wdb.put(snapRelKey, newSnapBytes)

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
        wdb.put(`${contPrefix}/record-${seq}.json`, Buffer.from(JSON.stringify(sealed) + '\n', 'utf8'))
      }
      const newHead = seal({ schema: 1, sequence: head.sequence, record: prev })
      wdb.put(`${contPrefix}/head.json`, Buffer.from(JSON.stringify(newHead) + '\n', 'utf8'))
      return {
        contPrefix,
        snapRelKey,
        checkpointHash,
        headChecksum: newHead.record,
      }
    })
  } finally {
    wdb.close()
  }
}

async function seedPausedWorkflow(prefix, storageFormat) {
  const ws = createTempWorkspace(prefix)
  const server = await startMockSseServer(() => ({
    id: 'resp_r10_write',
    toolCalls: [
      {
        id: 'call_r10_write',
        name: 'write',
        arguments: { file_path: 'r10.txt', content: 'R10\n' },
      },
    ],
  }))
  let host = null
  try {
    const config = makeHostConfig(ws, server.endpoint, storageFormat)
    const validated = validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...config })
    host = await createDirectHost(config)
    host.runner.submit(makeSimpleProposal())
    const paused = await host.runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
    assert.equal(paused.paused, true)
    await host.close()
    host = null
    return { ws, server, config, validated, paused }
  } catch (err) {
    if (host) await host.close()
    await server.close()
    ws.cleanup()
    throw err
  }
}

function snapshotDirFiles(dir) {
  const out = {}
  for (const name of fs.readdirSync(dir).sort()) {
    const full = path.join(dir, name)
    const st = fs.lstatSync(full)
    if (st.isFile()) out[name] = fs.readFileSync(full, 'utf8')
  }
  return out
}

// ============================================================================
// 1. [DSH R10 P1 #4] Files converter MUST fail closed with
//    WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on stranded odd / rollback_failed
//    .blobs-tx.epoch in BOTH dryRun: true and dryRun: false (and Phase 4),
//    with ZERO release or continuation mutations.
// ============================================================================

test('DSH R10 P1 #4: files converter fails closed on rollback_failed and plain odd .blobs-tx.epoch in both dryRun and apply with zero mutations, and refuses mid-conversion / Phase 4 stranded epochs', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  const { ws, server, validated, paused } = await seedPausedWorkflow('astra-r10-4-epoch-', 'files')
  try {
    const { contDir, snapPath, checkpointHash } = retagFixtureRelease({
      mode: 'files',
      directory: ws.directory,
      storageRoot: ws.storageRoot,
      runPrefix: paused.runPrefix,
      validatedConfig: validated,
      markerRelease: rel090,
    })

    const markerPath = path.join(ws.directory, '.workflow-storage-v1')
    const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
    const attemptDir = path.join(ws.directory, paused.runPrefix)

    // --- Subcase A: { seq: 3, state: 'rollback_failed' } ---
    const rbFailedPayload = JSON.stringify({ seq: 3, state: 'rollback_failed', txId: 'r10-tx-rb-3' }) + '\n'
    fs.writeFileSync(epochPath, rbFailedPayload, { mode: 0o600 })

    // Confirm normal storage rejects the workflow with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
    const blobStore = new DshBlobStore({ directory: ws.directory })
    assert.throws(
      () => blobStore.list(''),
      err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
    )

    const markerBeforeA = fs.readFileSync(markerPath, 'utf8')
    const contBeforeA = snapshotDirFiles(contDir)
    const rootEntriesBeforeA = fs.readdirSync(ws.directory).sort()
    const backupDirA = path.join(ws.base, 'backups-r10-4a')

    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: true,
      }),
      err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      'dryRun: true must fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on rollback_failed epoch',
    )

    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: backupDirA,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      }),
      err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      'dryRun: false must fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on rollback_failed epoch',
    )

    assert.throws(
      () => convertAll({
        workflowDir: ws.directory,
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: backupDirA,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      }),
      err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      'convertAll must fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on rollback_failed epoch',
    )

    // Verify ZERO mutations occurred
    assert.equal(fs.readFileSync(markerPath, 'utf8'), markerBeforeA, 'marker must remain 0.9.0 untouched')
    assert.deepEqual(snapshotDirFiles(contDir), contBeforeA, 'continuation files must remain 0.9.0 untouched')
    assert.equal(fs.readFileSync(epochPath, 'utf8'), rbFailedPayload, '.blobs-tx.epoch must remain odd seq 3')
    assert.deepEqual(fs.readdirSync(ws.directory).sort(), rootEntriesBeforeA, 'no lockfiles or extra artifacts created')
    assert.equal(fs.existsSync(backupDirA), false, 'must fail preflight before creating backups')

    // --- Subcase B: plain stranded odd { seq: 1 } (no state field, no active .blobs-tx.lock.owner) ---
    const plainOddPayload = JSON.stringify({ seq: 1, txId: 'r10-tx-odd-1' }) + '\n'
    fs.writeFileSync(epochPath, plainOddPayload, { mode: 0o600 })
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), false)

    const rootEntriesBeforeB = fs.readdirSync(ws.directory).sort()
    const backupDirB = path.join(ws.base, 'backups-r10-4b')

    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: true,
      }),
      err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      'dryRun: true must fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on plain stranded odd epoch',
    )

    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: backupDirB,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      }),
      err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      'dryRun: false must fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on plain stranded odd epoch',
    )

    assert.equal(fs.readFileSync(markerPath, 'utf8'), markerBeforeA, 'marker must remain 0.9.0 untouched on plain odd epoch')
    assert.deepEqual(snapshotDirFiles(contDir), contBeforeA, 'continuation must remain 0.9.0 untouched on plain odd epoch')
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 1, 'odd epoch seq 1 must remain 1')
    assert.deepEqual(fs.readdirSync(ws.directory).sort(), rootEntriesBeforeB, 'no lockfiles or extra artifacts created')
    assert.equal(fs.existsSync(backupDirB), false, 'must fail preflight before creating backups')

    // --- Subcase C: .blobs-tx.epoch becomes rollback_failed during staged callback -> abort BEFORE publishing checkpoint ---
    fs.writeFileSync(epochPath, JSON.stringify({ seq: 2, txId: 'r10-tx-clean-2' }) + '\n', { mode: 0o600 })
    const stagesSeenC = []
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r10-4c'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
        _onFilesWriteStep(stage) {
          stagesSeenC.push(stage)
          if (stage === 'staged') {
            fs.writeFileSync(
              epochPath,
              JSON.stringify({ seq: 3, state: 'rollback_failed', txId: 'r10-tx-mid-rb-3' }) + '\n',
              { mode: 0o600 },
            )
          }
        },
      }),
      err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      'Converter must re-check .blobs-tx.epoch inside .workflow-open.lock BEFORE publishing staged continuation',
    )
    assert.deepEqual(stagesSeenC, ['staged'], 'Must abort immediately after staged before intent/moved-live/swapped')
    const liveSnapAfterC = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
    assert.deepEqual(liveSnapAfterC.state.pluginVersions, rel090.pluginVersions, 'Live continuation must stay at 0.9.0')
    assert.equal(liveSnapAfterC.state.configHash, checkpointHash)
    assert.equal(
      fs.readdirSync(attemptDir).some(name => name.startsWith('continuation.migrating-') || name === 'continuation.swap-intent.json'),
      false,
      'Staged temp directory must be cleaned up when pre-publish epoch check fails',
    )

    // --- Subcase D: .blobs-tx.epoch becomes rollback_failed right before Phase 4 verification -> NEVER certify releaseVerified: true ---
    fs.writeFileSync(epochPath, JSON.stringify({ seq: 4, txId: 'r10-tx-clean-4' }) + '\n', { mode: 0o600 })
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r10-4d'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
        _onFilesWriteStep(stage) {
          if (stage === 'swapped') {
            fs.writeFileSync(
              epochPath,
              JSON.stringify({ seq: 5, state: 'rollback_failed', txId: 'r10-tx-p4-rb-5' }) + '\n',
              { mode: 0o600 },
            )
          }
        },
      }),
      err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      'Phase 4 verification must reject stranded odd / rollback_failed .blobs-tx.epoch instead of returning releaseVerified: true',
    )

    // Once epoch is clean again (even seq 6), converter certifies cleanly
    fs.writeFileSync(epochPath, JSON.stringify({ seq: 6, txId: 'r10-tx-clean-6' }) + '\n', { mode: 0o600 })
    const cleanRes = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir: path.join(ws.base, 'backups-r10-4e'),
      executionConfig: validated,
      targetRelease: rel100,
      dryRun: false,
    })
    assert.equal(cleanRes.ok, true)
    assert.equal(cleanRes.verification.releaseVerified, true)
  } finally {
    await server.close()
    ws.cleanup()
  }
})

// ============================================================================
// 2. [DSH R10 P2 #10] Concurrent admitWorkflowRelease(1.1.0) during staging
//    MUST throw WORKFLOW_PLUGIN_DOWNGRADE under .workflow-open.lock BEFORE
//    publishing the older 1.0.0 continuation checkpoint, leaving marker at
//    1.1.0 and live continuation untouched (and cleaning up staged temp dir).
// ============================================================================

test('DSH R10 P2 #10 (files mode): admitWorkflowRelease(1.1.0) at staged callback throws WORKFLOW_PLUGIN_DOWNGRADE BEFORE publishing 1.0.0 continuation checkpoint', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')
  const rel110 = makeRelease('1.1.0', '1.1.0')

  // Case A: Workflow starts at 0.9.0 (both marker and PAUSED checkpoint at 0.9.0), target is 1.0.0
  {
    const { ws, server, validated, paused } = await seedPausedWorkflow('astra-r10-10-files-a-', 'files')
    try {
      const { contDir, snapPath, checkpointHash, headChecksum } = retagFixtureRelease({
        mode: 'files',
        directory: ws.directory,
        storageRoot: ws.storageRoot,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
        checkpointRelease: rel090,
      })
      const contBefore = snapshotDirFiles(contDir)
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const markerPath = path.join(ws.directory, '.workflow-storage-v1')
      const stagesSeen = []
      let admittedAtStaged = false

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r10-10a'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            stagesSeen.push(stage)
            if (stage === 'staged') {
              admitWorkflowRelease(
                { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory },
                null,
                rel110,
              )
              admittedAtStaged = true
            }
          },
        }),
        err => err?.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
        'Converter targeting 1.0.0 must throw WORKFLOW_PLUGIN_DOWNGRADE when 1.1.0 was admitted at staged callback',
      )

      assert.equal(admittedAtStaged, true, 'admitWorkflowRelease(1.1.0) must have completed in staged callback')
      assert.deepEqual(
        stagesSeen,
        ['staged'],
        'Converter MUST abort BEFORE intent / moved-live / swapped publication steps',
      )

      // 1. Marker MUST remain 1.1.0
      const finalMarker = JSON.parse(fs.readFileSync(markerPath, 'utf8').slice(FILE_RELEASE_TAG.length))
      assert.deepEqual(finalMarker.release, rel110, '.workflow-storage-v1 must stay at concurrently admitted 1.1.0')

      // 2. Live continuation checkpoint MUST NOT have been overwritten with 1.0.0!
      assert.deepEqual(snapshotDirFiles(contDir), contBefore, 'Live continuation files must remain 100% untouched at 0.9.0')
      const liveSnap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
      assert.deepEqual(liveSnap.state.pluginVersions, rel090.pluginVersions, 'No 1.0.0 checkpoint may be installed')
      assert.equal(liveSnap.state.configHash, checkpointHash)
      const liveHead = JSON.parse(fs.readFileSync(path.join(contDir, 'head.json'), 'utf8'))
      assert.equal(liveHead.record, headChecksum)

      // 3. Staged temporary directory & swap artifacts MUST be cleaned up!
      const attemptEntries = fs.readdirSync(attemptDir)
      assert.equal(attemptEntries.includes('continuation'), true)
      assert.equal(attemptEntries.some(e => e.startsWith('continuation.migrating-')), false, 'Staged dir must be cleaned up')
      assert.equal(attemptEntries.some(e => e.startsWith('continuation.pre-convert-')), false, 'No pre-convert dir may be created')
      assert.equal(attemptEntries.includes('continuation.swap-intent.json'), false, 'No swap-intent marker may be created')
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Case B: Marker already 1.0.0 (Phase 2 skips marker write), checkpoint at 0.9.0, admitWorkflowRelease(1.1.0) at staged
  {
    const { ws, server, validated, paused } = await seedPausedWorkflow('astra-r10-10-files-b-', 'files')
    try {
      const { contDir, snapPath, checkpointHash } = retagFixtureRelease({
        mode: 'files',
        directory: ws.directory,
        storageRoot: ws.storageRoot,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel100,
        checkpointRelease: rel090,
      })
      const contBefore = snapshotDirFiles(contDir)
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const markerPath = path.join(ws.directory, '.workflow-storage-v1')
      const stagesSeen = []

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r10-10b'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            stagesSeen.push(stage)
            if (stage === 'staged') {
              admitWorkflowRelease(
                { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory },
                null,
                rel110,
              )
            }
          },
        }),
        err => err?.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
      )

      assert.deepEqual(stagesSeen, ['staged'])
      const finalMarker = JSON.parse(fs.readFileSync(markerPath, 'utf8').slice(FILE_RELEASE_TAG.length))
      assert.deepEqual(finalMarker.release, rel110)
      assert.deepEqual(snapshotDirFiles(contDir), contBefore)
      const liveSnap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
      assert.deepEqual(liveSnap.state.pluginVersions, rel090.pluginVersions)
      assert.equal(liveSnap.state.configHash, checkpointHash)
      assert.equal(
        fs.readdirSync(attemptDir).some(e => e.startsWith('continuation.migrating-') || e === 'continuation.swap-intent.json'),
        false,
      )
    } finally {
      await server.close()
      ws.cleanup()
    }
  }
})

test('DSH R10 P2 #10 (SQLite mode): concurrent admitWorkflowRelease(1.1.0) before Phase 3 checkpoint publish throws WORKFLOW_PLUGIN_DOWNGRADE BEFORE writing 1.0.0 continuation checkpoint', async t => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')
  const rel110 = makeRelease('1.1.0', '1.1.0')

  const { ws, server, validated, paused } = await seedPausedWorkflow('astra-r10-10-sqlite-', 'sqlite')
  try {
    const { contPrefix, snapRelKey, checkpointHash, headChecksum } = retagFixtureRelease({
      mode: 'sqlite',
      directory: ws.directory,
      storageRoot: ws.storageRoot,
      runPrefix: paused.runPrefix,
      validatedConfig: validated,
      markerRelease: rel090,
      checkpointRelease: rel090,
    })

    const realDir = fs.realpathSync(ws.directory)
    const openLockPath = path.join(realDir, '.workflow-open.lock')
    const origLstat = fs.lstatSync
    let interposed = false
    const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      // Interpose immediately before Phase 3 acquires .workflow-open.lock (AFTER Phase 2 has already updated SQLite release to 1.0.0)
      if (!interposed && path.resolve(String(p)) === openLockPath) {
        interposed = true
        spy.mock.restore()
        const racer = openWorkflowStorage({
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          directory: ws.directory,
          storageFormat: 'sqlite',
        })
        try {
          admitWorkflowRelease(
            { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory },
            racer,
            rel110,
          )
        } finally {
          racer.close()
        }
      }
      return origLstat.call(fs, p, opts)
    })

    try {
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r10-10-sqlite'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
        }),
        err => err?.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
        'SQLite converter targeting 1.0.0 must reject concurrently admitted 1.1.0 BEFORE publishing 1.0.0 checkpoint',
      )
    } finally {
      spy.mock.restore()
    }

    assert.equal(interposed, true, 'Interposition hook must have fired before Phase 3 publish lock')

    const verifyStorage = openWorkflowStorage({
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      storageFormat: 'sqlite',
    })
    try {
      const persistedRelease = JSON.parse(
        verifyStorage.db.q('SELECT workflow_release FROM instance WHERE id=1').get().workflow_release,
      )
      assert.deepEqual(persistedRelease, rel110, 'SQLite instance.workflow_release must remain 1.1.0')
      const liveSnap = JSON.parse(verifyStorage.db.read(snapRelKey).toString('utf8'))
      assert.deepEqual(liveSnap.state.pluginVersions, rel090.pluginVersions, 'SQLite continuation snapshot must remain untouched at 0.9.0')
      assert.equal(liveSnap.state.configHash, checkpointHash)
      const liveHead = JSON.parse(verifyStorage.db.read(`${contPrefix}/head.json`).toString('utf8'))
      assert.equal(liveHead.record, headChecksum)
    } finally {
      verifyStorage.close()
    }
  } finally {
    await server.close()
    ws.cleanup()
  }
})
