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
import { acquireFileLease, readBlobsTxEpoch } from '../platform/store.mjs'
import { admitWorkflowRelease } from '../workflow-io.mjs'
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
      title: 'Astra R11 Converter Fixture',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Paused Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [{ key: 'note', content: 'R11 test task spec.', parents: [] }],
      bindings: [
        {
          task: 'leaf',
          instruction: 'Write r11.txt and finish.',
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
    model: 'mock-r11-model',
    transport: 'direct',
    systemPrompt: 'Astra R11 test worker.',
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
    snapRelKey: `${runPrefix}/continuation/${snapBase}`,
    snapPath,
    checkpointHash,
    headChecksum: newHead.record,
  }
}

async function seedPausedFilesWorkflow(prefix) {
  const ws = createTempWorkspace(prefix)
  const server = await startMockSseServer(() => ({
    id: 'resp_r11_write',
    toolCalls: [
      {
        id: 'call_r11_write',
        name: 'write',
        arguments: { file_path: 'r11.txt', content: 'R11\n' },
      },
    ],
  }))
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
    return { ws, server, config, validated, paused }
  } catch (err) {
    if (host) await host.close()
    await server.close()
    ws.cleanup()
    throw err
  }
}

// ============================================================================
// 1. [DSH R11 P1 #3] Acknowledged storage.blobs.writeBytes() after staging
//    MUST NEVER be overwritten/deleted by files conversion swap; converter
//    MUST hold .blobs-tx.lock across final check + swap, verify unchanged
//    .blobs-tx.epoch AND recursive live continuation/ tree, clean up
//    stagingDir, and fail closed.
// ============================================================================

test('DSH R11 P1 #3: acknowledged storage.blobs.writeBytes(attempt/continuation/annotation.txt) after staging is never deleted, conversion fails closed, and clean retry preserves it', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r11-3-blob-write-')
  const storage = createDshStorageAdapter({
    storageFormat: 'files',
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
  })
  try {
    const { contDir, snapPath, checkpointHash, headChecksum } = retagFilesFixtureRelease({
      directory: ws.directory,
      runPrefix: paused.runPrefix,
      validatedConfig: validated,
      markerRelease: rel090,
    })

    const attemptDir = path.join(ws.directory, paused.runPrefix)
    const annotationKey = `${paused.runPrefix}/continuation/annotation.txt`
    const annotationPath = path.join(contDir, 'annotation.txt')
    const annotationBody = 'acknowledged-after-staging-evidence\n'

    // Verify clean even pre-stage epoch (absent / seq 0)
    const epochBefore = readBlobsTxEpoch(ws.directory)
    assert.equal(epochBefore.seq % 2, 0)

    const stagesSeen = []
    let ackReceipt = null
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r11-3a'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
        _onFilesWriteStep(stage) {
          stagesSeen.push(stage)
          if (stage === 'staged') {
            ackReceipt = storage.blobs.writeBytes(annotationKey, Buffer.from(annotationBody, 'utf8'))
            // Confirm .blobs-tx.epoch returned to an EVEN seq (e.g. 2) after acknowledged write!
            const afterWriteEpoch = readBlobsTxEpoch(ws.directory)
            assert.equal(afterWriteEpoch.seq % 2, 0, 'Acknowledged blob write must leave .blobs-tx.epoch even')
            assert.ok(afterWriteEpoch.seq > epochBefore.seq, 'Acknowledged blob write must advance .blobs-tx.epoch')
          }
        },
      }),
      err => err?.code === 'DIRECT_EXECUTION_LEASE_HELD',
      'Converter must fail closed when an acknowledged blob write completed after staging',
    )

    assert.ok(ackReceipt && ackReceipt.kind === 'artifact', 'Blob write must have been acknowledged')
    assert.deepEqual(stagesSeen, ['staged'], 'Converter must abort BEFORE intent / moved-live / swapped')

    // 1. Acknowledged annotation.txt MUST survive intact!
    assert.equal(fs.existsSync(annotationPath), true, 'annotation.txt must NEVER be deleted by stale swap')
    assert.equal(fs.readFileSync(annotationPath, 'utf8'), annotationBody)
    assert.equal(storage.blobs.readText(annotationKey), annotationBody)

    // 2. Live continuation checkpoint MUST remain untouched at 0.9.0!
    const liveSnap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
    assert.deepEqual(liveSnap.state.pluginVersions, rel090.pluginVersions)
    assert.equal(liveSnap.state.configHash, checkpointHash)
    const liveHead = JSON.parse(fs.readFileSync(path.join(contDir, 'head.json'), 'utf8'))
    assert.equal(liveHead.record, headChecksum)

    // 3. Staged temporary dir and swap artifacts MUST be cleaned up!
    const attemptEntries = fs.readdirSync(attemptDir)
    assert.equal(attemptEntries.includes('continuation'), true)
    assert.equal(attemptEntries.some(n => n.startsWith('continuation.migrating-')), false)
    assert.equal(attemptEntries.some(n => n.startsWith('continuation.pre-convert-')), false)
    assert.equal(attemptEntries.includes('continuation.swap-intent.json'), false)

    // 4. Clean retry (no concurrent write) succeeds and preserves annotation.txt in migrated 1.0.0 continuation!
    const retryRes = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir: path.join(ws.base, 'backups-r11-3a-retry'),
      executionConfig: validated,
      targetRelease: rel100,
      dryRun: false,
    })
    assert.equal(retryRes.ok, true)
    assert.equal(retryRes.verification.ok, true)
    assert.equal(fs.readFileSync(annotationPath, 'utf8'), annotationBody, 'Clean retry must preserve annotation.txt')
    assert.equal(storage.blobs.readText(annotationKey), annotationBody)
    const migratedSnap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
    assert.deepEqual(migratedSnap.state.pluginVersions, rel100.pluginVersions)
  } finally {
    await storage.close()
    await server.close()
    ws.cleanup()
  }
})

test('DSH R11 P1 #3 (edge cases): direct liveDir mutation without epoch bump, nested subdir write after staging, and .blobs-tx.lock fencing during swap', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A: External direct write to liveDir without changing .blobs-tx.epoch -> caught by snapshotDirTree()
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r11-3-direct-mut-')
    try {
      const { contDir, snapPath } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const directFile = path.join(contDir, 'direct-sidecar.txt')
      const epochBefore = readBlobsTxEpoch(ws.directory)

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r11-3b'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'staged') {
              fs.writeFileSync(directFile, 'external-untracked-note\n', { mode: 0o600 })
            }
          },
        }),
        err => err?.code === 'DIRECT_EXECUTION_LEASE_HELD',
        'Direct liveDir mutation without epoch bump must still fail closed via snapshotDirTree()',
      )

      assert.equal(readBlobsTxEpoch(ws.directory).seq, epochBefore.seq, 'Epoch did not change in direct mutation test')
      assert.equal(fs.readFileSync(directFile, 'utf8'), 'external-untracked-note\n')
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel090.pluginVersions)
      assert.equal(fs.readdirSync(attemptDir).some(n => n.startsWith('continuation.migrating-')), false)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: Nested subdirectory blob written after staging -> caught cleanly & preserved!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r11-3-nested-mut-')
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
      const nestedKey = `${paused.runPrefix}/continuation/notes/sub-annotation.txt`
      const nestedPath = path.join(contDir, 'notes', 'sub-annotation.txt')

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r11-3c'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'staged') {
              storage.blobs.writeBytes(nestedKey, Buffer.from('nested-ack\n', 'utf8'))
            }
          },
        }),
        err => err?.code === 'DIRECT_EXECUTION_LEASE_HELD',
      )

      assert.equal(fs.readFileSync(nestedPath, 'utf8'), 'nested-ack\n')
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel090.pluginVersions)
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase C: .blobs-tx.lock is held across intent -> moved-live -> swapped (fencing concurrent blob writers mid-swap),
  //            and externally held .blobs-tx.lock blocks swap cleanly and cleans up stagingDir!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r11-3-tx-lock-')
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
      const blobsLockPath = path.join(ws.directory, '.blobs-tx.lock')

      // Part C1: Held .blobs-tx.lock at staged -> fails closed with DIRECT_EXECUTION_LEASE_HELD & cleans up stagingDir
      let externalLease = null
      try {
        assert.throws(
          () => convertWorkflowInstance(ws.directory, {
            projectRoot: ws.projectRoot,
            storageRoot: ws.storageRoot,
            backupDir: path.join(ws.base, 'backups-r11-3d1'),
            executionConfig: validated,
            targetRelease: rel100,
            dryRun: false,
            _onFilesWriteStep(stage) {
              if (stage === 'staged') {
                externalLease = acquireFileLease(blobsLockPath)
              }
            },
          }),
          err => err?.code === 'DIRECT_EXECUTION_LEASE_HELD',
        )
      } finally {
        externalLease?.release()
      }
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel090.pluginVersions)
      assert.equal(fs.readdirSync(attemptDir).some(n => n.startsWith('continuation.migrating-')), false)

      // Part C2: During intent / moved-live / swapped, converter holds .blobs-tx.lock so concurrent blob writes get EBUSY!
      let midSwapWriteBlocked = false
      let sawBlobsOwnerDuringMovedLive = false
      const swapRes = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r11-3d2'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
        _onFilesWriteStep(stage) {
          if (stage === 'moved-live') {
            sawBlobsOwnerDuringMovedLive = fs.existsSync(blobsLockPath + '.owner')
            assert.throws(
              () => storage.blobs.writeBytes(`${paused.runPrefix}/continuation/mid-swap.txt`, Buffer.from('blocked')),
              err => err?.code === 'EBUSY',
              'Concurrent blob write during moved-live must be fenced by held .blobs-tx.lock',
            )
            midSwapWriteBlocked = true
          }
        },
      })
      assert.equal(sawBlobsOwnerDuringMovedLive, true, '.blobs-tx.lock.owner must be held during moved-live swap')
      assert.equal(midSwapWriteBlocked, true)
      assert.equal(swapRes.ok, true)
      assert.equal(swapRes.verification.ok, true)
      assert.equal(fs.existsSync(blobsLockPath + '.owner'), false, '.blobs-tx.lock.owner must be released after swap')

      // Post-swap blob write succeeds cleanly on the migrated continuation directory!
      storage.blobs.writeBytes(`${paused.runPrefix}/continuation/post-swap.txt`, Buffer.from('after-swap\n'))
      assert.equal(storage.blobs.readText(`${paused.runPrefix}/continuation/post-swap.txt`), 'after-swap\n')
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 2. [DSH R11 P1 #4] Interrupted files conversion recovery (moved-live / intent)
//    MUST acquire .workflow-open.lock, re-read .workflow-storage-v1 fresh,
//    check stagedRelease against fresh.release, NEVER promote stale 1.0.0
//    after 1.1.0 was admitted, roll back backupDir -> liveDir, clean up
//    stagingDir + intent, and throw WORKFLOW_PLUGIN_DOWNGRADE.
// ============================================================================

test('DSH R11 P1 #4: interrupted moved-live conversion + concurrent admitWorkflowRelease(1.1.0) rolls back to backupDir and throws WORKFLOW_PLUGIN_DOWNGRADE without installing 1.0.0', async t => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')
  const rel110 = makeRelease('1.1.0', '1.1.0')

  const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r11-4-moved-live-')
  try {
    const { contDir, snapPath, checkpointHash, headChecksum } = retagFilesFixtureRelease({
      directory: ws.directory,
      runPrefix: paused.runPrefix,
      validatedConfig: validated,
      markerRelease: rel090,
    })

    const attemptDir = path.join(ws.directory, paused.runPrefix)
    const markerPath = path.join(ws.directory, '.workflow-storage-v1')
    const realDir = fs.realpathSync(ws.directory)
    const openLockPath = path.join(realDir, '.workflow-open.lock')

    // 1. Interrupt conversion 0.9.0 -> 1.0.0 right at 'moved-live'
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r11-4-crash'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
        _onFilesWriteStep(stage) {
          if (stage === 'moved-live') {
            throw Object.assign(new Error('CRASH_MOVED_LIVE'), { code: 'CRASH_MOVED_LIVE' })
          }
        },
      }),
      err => err?.code === 'CRASH_MOVED_LIVE',
    )

    // Verify exact moved-live state on disk before rerun
    assert.equal(fs.existsSync(contDir), false, 'live continuation/ must be absent at moved-live crash')
    assert.ok(fs.readdirSync(attemptDir).some(n => n.startsWith('continuation.pre-convert-')))
    assert.ok(fs.readdirSync(attemptDir).some(n => n.startsWith('continuation.migrating-')))
    assert.equal(fs.existsSync(path.join(attemptDir, '.pending-convert-swap-intent.json')), true)
    assert.equal(fs.existsSync(path.join(attemptDir, 'continuation.swap-intent.json')), false)
    const markerAfterCrash = JSON.parse(fs.readFileSync(markerPath, 'utf8').slice(FILE_RELEASE_TAG.length))
    assert.deepEqual(markerAfterCrash.release.pluginVersions, rel100.pluginVersions)

    // 2. On rerun targeting 1.0.0, interpose concurrent admitWorkflowRelease(1.1.0)
    //    right before recoverInterruptedFilesConversions() acquires .workflow-open.lock!
    const origLstat = fs.lstatSync
    let interposed = false
    const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (!interposed && path.resolve(String(p)) === openLockPath) {
        interposed = true
        spy.mock.restore()
        admitWorkflowRelease(
          { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory },
          null,
          rel110,
        )
      }
      return origLstat.call(fs, p, opts)
    })

    try {
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r11-4-rerun'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
        }),
        err => err?.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
        'Rerun targeting 1.0.0 must throw WORKFLOW_PLUGIN_DOWNGRADE when 1.1.0 was admitted before recovery lock',
      )
    } finally {
      spy.mock.restore()
    }

    assert.equal(interposed, true, 'Interposition hook must have admitted 1.1.0 right before recovery lock')

    // 3. Marker MUST stay at 1.1.0
    const finalMarker = JSON.parse(fs.readFileSync(markerPath, 'utf8').slice(FILE_RELEASE_TAG.length))
    assert.deepEqual(finalMarker.release, rel110, '.workflow-storage-v1 must remain at concurrently admitted 1.1.0')

    // 4. Live continuation/ MUST have been rolled back to backupDir (0.9.0), NEVER promoted to stale 1.0.0!
    assert.equal(fs.existsSync(contDir), true, 'backupDir must be rolled back to live continuation/')
    const restoredSnap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
    assert.deepEqual(
      restoredSnap.state.pluginVersions,
      rel090.pluginVersions,
      'Stale 1.0.0 staged checkpoint MUST NOT be installed after 1.1.0 was admitted',
    )
    assert.equal(restoredSnap.state.configHash, checkpointHash)
    const restoredHead = JSON.parse(fs.readFileSync(path.join(contDir, 'head.json'), 'utf8'))
    assert.equal(restoredHead.record, headChecksum)

    // 5. Staging dir, pre-convert backup, and swap-intent MUST all be cleaned up!
    const entriesAfter = fs.readdirSync(attemptDir)
    assert.equal(entriesAfter.includes('continuation'), true)
    assert.equal(entriesAfter.some(n => n.startsWith('continuation.migrating-')), false)
    assert.equal(entriesAfter.some(n => n.startsWith('continuation.pre-convert-')), false)
    assert.equal(entriesAfter.includes('continuation.swap-intent.json'), false)
    assert.equal(entriesAfter.includes('.pending-convert-swap-intent.json'), false)

    // 6. Follow-up conversion targeting 1.1.0 upgrades cleanly from the restored 0.9.0 checkpoint!
    const upgrade110 = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir: path.join(ws.base, 'backups-r11-4-upgrade110'),
      executionConfig: validated,
      targetRelease: rel110,
      dryRun: false,
    })
    assert.equal(upgrade110.ok, true)
    assert.equal(upgrade110.verification.ok, true)
    const upgradedSnap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
    assert.deepEqual(upgradedSnap.state.pluginVersions, rel110.pluginVersions)
  } finally {
    await server.close()
    ws.cleanup()
  }
})

test('DSH R11 P1 #4 (standalone recovery, intent crash, and direct 1.1.0 upgrade): stale 1.0.0 staging is never promoted after 1.1.0 is admitted', async t => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')
  const rel110 = makeRelease('1.1.0', '1.1.0')

  // Subcase A: Direct call to recoverInterruptedFilesConversions(workflowDir) without targetRelease after 1.1.0 admitted
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r11-4-standalone-')
    try {
      const { contDir, snapPath, checkpointHash } = retagFilesFixtureRelease({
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
          backupDir: path.join(ws.base, 'backups-r11-4s-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'moved-live') throw Object.assign(new Error('CRASH_MOVED_LIVE'), { code: 'CRASH_MOVED_LIVE' })
          },
        }),
        err => err?.code === 'CRASH_MOVED_LIVE',
      )

      admitWorkflowRelease(
        { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory },
        null,
        rel110,
      )

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory),
        err => err?.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
        'Standalone recoverInterruptedFilesConversions must roll back and throw WORKFLOW_PLUGIN_DOWNGRADE',
      )

      assert.equal(fs.existsSync(contDir), true)
      const restoredSnap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
      assert.deepEqual(restoredSnap.state.pluginVersions, rel090.pluginVersions)
      assert.equal(restoredSnap.state.configHash, checkpointHash)
      assert.equal(fs.readdirSync(attemptDir).some(n => n.startsWith('continuation.migrating-') || n.startsWith('continuation.pre-convert-') || n === 'continuation.swap-intent.json'), false)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: Crash at 'intent' + concurrent admitWorkflowRelease(1.1.0) right before recovery lock -> keeps 0.9.0, cleans stale 1.0.0 staging, throws WORKFLOW_PLUGIN_DOWNGRADE
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r11-4-intent-')
    try {
      const { contDir, snapPath, checkpointHash } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const realDir = fs.realpathSync(ws.directory)
      const openLockPath = path.join(realDir, '.workflow-open.lock')

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r11-4i-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'intent') throw Object.assign(new Error('CRASH_INTENT'), { code: 'CRASH_INTENT' })
          },
        }),
        err => err?.code === 'CRASH_INTENT',
      )

      const origLstat = fs.lstatSync
      let interposed = false
      const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
        if (!interposed && path.resolve(String(p)) === openLockPath) {
          interposed = true
          spy.mock.restore()
          admitWorkflowRelease(
            { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory },
            null,
            rel110,
          )
        }
        return origLstat.call(fs, p, opts)
      })
      try {
        assert.throws(
          () => convertWorkflowInstance(ws.directory, {
            projectRoot: ws.projectRoot,
            storageRoot: ws.storageRoot,
            backupDir: path.join(ws.base, 'backups-r11-4i-rerun'),
            executionConfig: validated,
            targetRelease: rel100,
            dryRun: false,
          }),
          err => err?.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
        )
      } finally {
        spy.mock.restore()
      }
      assert.equal(interposed, true)
      assert.equal(fs.existsSync(contDir), true)
      const liveSnap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
      assert.deepEqual(liveSnap.state.pluginVersions, rel090.pluginVersions)
      assert.equal(liveSnap.state.configHash, checkpointHash)
      assert.equal(fs.readdirSync(attemptDir).some(n => n.startsWith('continuation.migrating-') || n === 'continuation.swap-intent.json'), false)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase C: Crash at 'moved-live' (1.0.0), admit 1.1.0, then directly convert to 1.1.0 -> rolls back 1.0.0 to 0.9.0 and upgrades straight to 1.1.0!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r11-4-upgrade-')
    try {
      const { snapPath } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r11-4u-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'moved-live') throw Object.assign(new Error('CRASH_MOVED_LIVE'), { code: 'CRASH_MOVED_LIVE' })
          },
        }),
        err => err?.code === 'CRASH_MOVED_LIVE',
      )

      admitWorkflowRelease(
        { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory },
        null,
        rel110,
      )

      const res = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r11-4u-apply'),
        executionConfig: validated,
        targetRelease: rel110,
        dryRun: false,
      })
      assert.equal(res.ok, true)
      assert.equal(res.verification.ok, true)
      assert.deepEqual(res.interruptedRecovery.map(r => r.action), ['restored-from-pre-convert'])
      const upgradedSnap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
      assert.deepEqual(upgradedSnap.state.pluginVersions, rel110.pluginVersions)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 3. [DSH R11 P2 #9] Recursive conversion backup MUST preserve valid nested
//    blobs like reports/.direct-execution.lock (and manifest them in
//    backup-manifest.json) while continuing to exclude root-level workflow
//    lockfiles strictly at depth 0.
// ============================================================================

test('DSH R11 P2 #9: recursive conversion backup preserves nested reports/.direct-execution.lock and manifests it while still excluding root-level lockfiles', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r11-9-nested-lock-')
  const storage = createDshStorageAdapter({
    storageFormat: 'files',
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
  })
  try {
    retagFilesFixtureRelease({
      directory: ws.directory,
      runPrefix: paused.runPrefix,
      validatedConfig: validated,
      markerRelease: rel090,
    })

    // Write valid nested blobs with lockfile-like basenames through the public files adapter!
    const nestedBlobs = new Map([
      ['reports/.direct-execution.lock', 'evidence'],
      ['reports/.direct-execution.lock.owner', 'evidence-owner-note'],
      ['reports/.blobs-tx.lock', 'evidence-blobs-tx-note'],
      ['reports/.workflow-open.lock', 'evidence-open-lock-note'],
      ['reports/.transaction-graph.lock', 'evidence-tx-graph-note'],
      ['reports/.workflow.lease', 'evidence-lease-note'],
      ['reports/custom.lock', 'evidence-custom-lock'],
      ['reports/nested/.direct-execution.lock', 'evidence-deep-lock'],
    ])
    for (const [key, value] of nestedBlobs) {
      storage.blobs.writeBytes(key, Buffer.from(value, 'utf8'))
      assert.equal(storage.blobs.readText(key), value, `Public files adapter must accept & read ${key}`)
    }

    // Confirm root-level lockfiles exist in workflow root before conversion backup runs!
    const rootDirectLock = path.join(ws.directory, '.direct-execution.lock')
    const rootBlobsLock = path.join(ws.directory, '.blobs-tx.lock')
    const rootOpenLock = path.join(ws.directory, '.workflow-open.lock')
    assert.equal(fs.existsSync(rootBlobsLock), true, 'Root .blobs-tx.lock should exist after blob writes')
    assert.equal(fs.existsSync(rootOpenLock), true, 'Root .workflow-open.lock should exist')

    const backupDir = path.join(ws.base, 'backups-r11-9')
    const res = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir,
      executionConfig: validated,
      targetRelease: rel100,
      dryRun: false,
    })

    assert.equal(res.ok, true)
    assert.equal(res.verification.ok, true)
    assert.ok(res.backup?.backupPath, 'Backup must have been created')
    assert.equal(fs.existsSync(rootDirectLock), true, 'Root .direct-execution.lock must exist after conversion')

    const wfName = path.basename(fs.realpathSync(ws.directory))
    const manifestPath = path.join(res.backup.backupPath, 'backup-manifest.json')
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
    const byRel = new Map(manifest.entries.map(entry => [entry.backupRelativePath, entry]))

    // 1. ALL nested lockfile-named user blobs MUST be present in BOTH backup files and backup-manifest.json!
    for (const [key, expectedText] of nestedBlobs) {
      const expectedBuf = Buffer.from(expectedText, 'utf8')
      const relBackupPath = `${wfName}/${key}`
      const diskBackupPath = path.join(res.backup.backupPath, ...relBackupPath.split('/'))
      assert.equal(fs.existsSync(diskBackupPath), true, `Backup must contain nested blob ${relBackupPath}`)
      assert.equal(fs.readFileSync(diskBackupPath, 'utf8'), expectedText)

      const manifestEntry = byRel.get(relBackupPath)
      assert.ok(manifestEntry, `backup-manifest.json must include ${relBackupPath}`)
      assert.equal(manifestEntry.bytes, expectedBuf.length)
      assert.equal(manifestEntry.sha256, sha256(expectedBuf))
    }

    // 2. Root-level workflow lockfiles MUST STILL be excluded at depth 0!
    for (const rootTransient of [
      '.direct-execution.lock',
      '.direct-execution.lock.owner',
      '.blobs-tx.lock',
      '.blobs-tx.lock.owner',
      '.workflow-open.lock',
    ]) {
      const relRootPath = `${wfName}/${rootTransient}`
      const diskRootPath = path.join(res.backup.backupPath, ...relRootPath.split('/'))
      assert.equal(fs.existsSync(diskRootPath), false, `Root lockfile ${relRootPath} must stay excluded from backup`)
      assert.equal(byRel.has(relRootPath), false, `Root lockfile ${relRootPath} must stay excluded from backup-manifest.json`)
    }

    // 3. Symlink safety check still applies to nested lockfile-named entries (depth > 0 is NOT skipped by assertNoSymlinksInTree)!
    const symlinkTarget = path.join(ws.base, 'outside-secret.txt')
    fs.writeFileSync(symlinkTarget, 'secret\n', { mode: 0o600 })
    const badNestedDir = path.join(ws.directory, 'reports', 'evil-dir')
    fs.mkdirSync(badNestedDir, { recursive: true, mode: 0o700 })
    fs.symlinkSync(symlinkTarget, path.join(badNestedDir, '.direct-execution.lock'))
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: true,
      }),
      err => err?.code === 'WORKFLOW_STORAGE_UNSAFE_FILE',
      'Symlink named .direct-execution.lock inside nested directory must be rejected',
    )
  } finally {
    await storage.close()
    await server.close()
    ws.cleanup()
  }
})
