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
import { hasPendingFileLeases, readBlobsTxEpoch } from '../platform/store.mjs'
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
      title: 'Astra R17 Converter Fixture',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Paused Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [{ key: 'note', content: 'R17 test task spec.', parents: [] }],
      bindings: [
        {
          task: 'leaf',
          instruction: 'Write r17.txt and finish.',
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
    model: 'mock-r17-model',
    transport: 'direct',
    systemPrompt: 'Astra R17 test worker.',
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
    timeoutMs: 60000,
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
        id: 'resp_r17_write',
        toolCalls: [
          {
            id: 'call_r17_write',
            name: 'write',
            arguments: { file_path: 'r17.txt', content: 'R17\n' },
          },
        ],
      }
    }
    return { id: 'resp_r17_done', text: 'R17 resumed cleanly.' }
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

function assertNoConverterArtifacts(attemptDir, { allowUserSwapIntent = false, allowUserDirs = [] } = {}) {
  const entries = fs.readdirSync(attemptDir)
  const allowedDirSet = new Set(allowUserDirs)
  assert.equal(
    entries.some(n => n.startsWith('continuation.migrating-') && !allowedDirSet.has(n)),
    false,
    `leftover migrating dir: ${entries}`,
  )
  assert.equal(
    entries.some(n => n.startsWith('continuation.pre-convert-') && !allowedDirSet.has(n)),
    false,
    `leftover pre-convert dir: ${entries}`,
  )
  assert.equal(entries.some(n => n.startsWith('continuation.broken-')), false, `leaked continuation.broken-*: ${entries}`)
  assert.equal(entries.some(n => n.startsWith('.pending-convert-')), false, `leftover .pending-convert-*: ${entries}`)
  if (!allowUserSwapIntent) {
    assert.equal(entries.includes('continuation.swap-intent.json'), false, `leftover swap-intent: ${entries}`)
  }
}

// ============================================================================
// 1. [DSH R17 P1 #1] Cleanup MUST unlink directory ownership markers +
//    syncDirectory STRICTLY BEFORE removing any public-named directory, AND
//    directory markers MUST bind (dev, ino) so stale markers NEVER delete a
//    replacement user directory at a vacated backup/staging name.
// ============================================================================

test('DSH R17 P1 #1 (cleanup order): removeOwnedArtifactDir unlinks owner marker + fsyncs attemptDir strictly BEFORE removing backup directory, preventing dangling markers on interruption', async t => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A: observe exact unlink -> fsync(attemptDir) -> rmdir order during normal conversion cleanup
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r17-1a-order-')
    try {
      retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const attemptStat = fs.lstatSync(attemptDir, { bigint: true })

      let backupName = null
      let backupMarkerName = null
      const events = []
      const origRmSync = fs.rmSync
      const origFsyncSync = fs.fsyncSync
      const rmSpy = t.mock.method(fs, 'rmSync', function mockedRm(target, ...rest) {
        const targetStr = String(target)
        const base = path.basename(targetStr)
        if (backupName && (base === backupName || base === backupMarkerName)) {
          events.push(`rm:${base === backupMarkerName ? 'marker' : 'dir'}`)
        }
        return origRmSync.call(fs, target, ...rest)
      })
      const fsyncSpy = t.mock.method(fs, 'fsyncSync', function mockedFsync(fd) {
        if (backupName && events.length > 0) {
          try {
            const st = fs.fstatSync(fd, { bigint: true })
            if (st.dev === attemptStat.dev && st.ino === attemptStat.ino) {
              events.push('sync:attemptDir')
            }
          } catch {}
        }
        return origFsyncSync.call(fs, fd)
      })
      try {
        const res = convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r17-1a-order'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage, info) {
            if (stage === 'swapped') {
              backupName = path.basename(info.backupOldDir)
              backupMarkerName = `.pending-convert-artifact.${backupName}.json`
            }
          },
        })
        assert.equal(res.ok, true)
      } finally {
        rmSpy.mock.restore()
        fsyncSpy.mock.restore()
      }

      assert.ok(backupName, 'Expected backup directory name at swapped stage')
      const markerIdx = events.indexOf('rm:marker')
      const syncIdx = events.indexOf('sync:attemptDir', markerIdx + 1)
      const dirIdx = events.indexOf('rm:dir')
      assert.ok(markerIdx >= 0, `Expected marker unlink event, got ${JSON.stringify(events)}`)
      if (process.platform !== 'win32') {
        assert.ok(syncIdx > markerIdx, `Expected attemptDir sync after marker unlink, got ${JSON.stringify(events)}`)
        assert.ok(dirIdx > syncIdx, `Expected backup dir removal strictly AFTER marker unlink + attemptDir sync, got ${JSON.stringify(events)}`)
      } else {
        assert.ok(dirIdx > markerIdx, `Expected backup dir removal strictly AFTER marker unlink, got ${JSON.stringify(events)}`)
      }
      assertNoConverterArtifacts(attemptDir)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: interrupt cleanup between marker unlink and directory removal ->
  // NO stale marker remains on disk, and writing notes.txt under the backup name via DshBlobStore survives recovery!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r17-1a-interrupt-')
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
      const attemptDir = path.join(ws.directory, paused.runPrefix)

      let backupName = null
      let backupMarkerName = null
      const origRmSync = fs.rmSync
      const rmSpy = t.mock.method(fs, 'rmSync', function interruptBeforeDirRemoval(target, ...rest) {
        const base = path.basename(String(target))
        if (backupName && base === backupName) {
          throw Object.assign(new Error('INTERRUPT_BEFORE_BACKUP_DIR_RM'), { code: 'INTERRUPT_BEFORE_BACKUP_DIR_RM' })
        }
        return origRmSync.call(fs, target, ...rest)
      })
      try {
        assert.throws(
          () => convertWorkflowInstance(ws.directory, {
            projectRoot: ws.projectRoot,
            storageRoot: ws.storageRoot,
            backupDir: path.join(ws.base, 'backups-r17-1a-interrupt'),
            executionConfig: validated,
            targetRelease: rel100,
            dryRun: false,
            _onFilesWriteStep(stage, info) {
              if (stage === 'swapped') {
                backupName = path.basename(info.backupOldDir)
                backupMarkerName = `.pending-convert-artifact.${backupName}.json`
              }
            },
          }),
          err => err?.code === 'INTERRUPT_BEFORE_BACKUP_DIR_RM',
        )
      } finally {
        rmSpy.mock.restore()
      }

      assert.ok(backupName)
      // Marker AND swap-intent are ALREADY gone before the directory removal was attempted!
      assert.equal(fs.existsSync(path.join(attemptDir, backupMarkerName)), false, 'Ownership marker must already be unlinked')
      assert.equal(fs.existsSync(path.join(attemptDir, '.pending-convert-swap-intent.json')), false, 'Swap intent must already be unlinked')

      // Even if the backup directory is vacated and a user writes notes.txt under the same name via DshBlobStore:
      fs.rmSync(path.join(attemptDir, backupName), { recursive: true, force: true })
      const noteKey = `${paused.runPrefix}/${backupName}/notes.txt`
      storage.blobs.writeBytes(noteKey, Buffer.from('saved', 'utf8'))
      assert.equal(storage.blobs.readText(noteKey), 'saved')

      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.deepEqual(rec, [])
      assert.equal(storage.blobs.exists(noteKey), true, 'User replacement directory must NOT be deleted')
      assert.equal(storage.blobs.readText(noteKey), 'saved')
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})

test('DSH R17 P1 #1 (inode identity binding): newly created directory markers & swap intents record (dev, ino), and stale markers NEVER delete a replacement directory or file at a vacated backup/staging name', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A (exact Codex R17 #1 stale-marker + replacement-dir repro):
  // Real conversion crashes at swapped -> backup marker has (targetDev, targetIno) and intent has (backupDev, backupIno).
  // Even if backup tree is removed leaving BOTH the stale backup marker AND stale swap-intent behind,
  // writing notes.txt under the vacated backup name via DshBlobStore creates a new inode -> recovery
  // cleans ONLY the stale markers and preserves notes.txt ('saved')!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r17-1b-stale-backup-')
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
      const attemptDir = path.join(ws.directory, paused.runPrefix)

      let backupName = null
      let stagingName = null
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r17-1b-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage, info) {
            if (stage === 'swapped') {
              backupName = path.basename(info.backupOldDir)
              stagingName = path.basename(info.stagingDir)
              throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
            }
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      const backupDir = path.join(attemptDir, backupName)
      const backupMarkerPath = path.join(attemptDir, `.pending-convert-artifact.${backupName}.json`)
      const intentPath = path.join(attemptDir, '.pending-convert-swap-intent.json')

      const origBackupStat = fs.lstatSync(backupDir, { bigint: true })
      const liveStat = fs.lstatSync(path.join(attemptDir, 'continuation'), { bigint: true })
      const backupMarkerDoc = JSON.parse(fs.readFileSync(backupMarkerPath, 'utf8'))
      const intentDoc = JSON.parse(fs.readFileSync(intentPath, 'utf8'))

      // Verify exact (dev, ino) recorded in BOTH directory owner marker AND reserved swap-intent!
      assert.equal(backupMarkerDoc.targetDev, String(origBackupStat.dev))
      assert.equal(backupMarkerDoc.targetIno, String(origBackupStat.ino))
      assert.equal(intentDoc.backupDev, String(origBackupStat.dev))
      assert.equal(intentDoc.backupIno, String(origBackupStat.ino))
      assert.equal(intentDoc.stagingDev, String(liveStat.dev))
      assert.equal(intentDoc.stagingIno, String(liveStat.ino))

      // Vacate backup dir while leaving stale marker behind. Pre-create the replacement
      // directory BEFORE removing backupDir so both directories coexist at creation time
      // (mathematically guaranteeing a distinct (dev, ino) even on ext4 LIFO inode reuse).
      const preCreatedBackup = path.join(attemptDir, '.precreated-replacement-' + Date.now())
      fs.mkdirSync(preCreatedBackup, { mode: 0o700 })
      fs.rmSync(backupDir, { recursive: true, force: true })
      fs.renameSync(preCreatedBackup, backupDir)

      const backupNoteKey = `${paused.runPrefix}/${backupName}/notes.txt`
      const stagingNoteKey = `${paused.runPrefix}/${stagingName}/notes.txt`
      storage.blobs.writeBytes(backupNoteKey, Buffer.from('saved', 'utf8'))
      storage.blobs.writeBytes(stagingNoteKey, Buffer.from('saved-staging', 'utf8'))
      assert.equal(storage.blobs.readText(backupNoteKey), 'saved')
      assert.equal(storage.blobs.readText(stagingNoteKey), 'saved-staging')

      // Confirm new backup dir got a distinct inode (if FS reused the exact inode, shift once)
      const newBackupStat = fs.lstatSync(backupDir, { bigint: true })
      assert.notEqual(
        `${newBackupStat.dev}:${newBackupStat.ino}`,
        `${origBackupStat.dev}:${origBackupStat.ino}`,
        'Replacement directory should have a distinct (dev, ino)',
      )

      // 1. Recovery with ONLY the stale backup marker (remove intent first to isolate exact Codex #1 path)
      fs.rmSync(intentPath, { force: true })
      const recMarkerOnly = recoverInterruptedFilesConversions(ws.directory)
      assert.deepEqual(recMarkerOnly, [], 'Stale mismatched directory marker must NOT report cleaned-leftover-artifacts')
      assert.equal(fs.existsSync(backupMarkerPath), false, 'Stale mismatched marker must be removed')
      assert.equal(storage.blobs.exists(backupNoteKey), true, 'Replacement directory under vacated backup name MUST survive')
      assert.equal(storage.blobs.readText(backupNoteKey), 'saved')

      // 2. Also verify stale reserved swap-intent + stale backup marker together STILL preserve BOTH replacement dirs!
      fs.writeFileSync(backupMarkerPath, JSON.stringify(backupMarkerDoc, null, 2) + '\n', { mode: 0o600 })
      fs.writeFileSync(intentPath, JSON.stringify(intentDoc, null, 2) + '\n', { mode: 0o600 })
      const recWithIntent = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(recWithIntent.length, 1)
      assert.equal(recWithIntent[0].action, 'cleaned-leftover-artifacts')
      assert.equal(fs.existsSync(backupMarkerPath), false)
      assert.equal(fs.existsSync(intentPath), false)
      assert.equal(storage.blobs.exists(backupNoteKey), true, 'Replacement backup dir MUST survive stale intent cleanup')
      assert.equal(storage.blobs.readText(backupNoteKey), 'saved')
      assert.equal(storage.blobs.exists(stagingNoteKey), true, 'Replacement staging dir MUST survive stale intent cleanup')
      assert.equal(storage.blobs.readText(stagingNoteKey), 'saved-staging')
      assertNoConverterArtifacts(attemptDir, { allowUserDirs: [backupName, stagingName] })
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: staging marker ALSO records exact (dev, ino) at 'staged' crash, and a stale staging marker
  // NEVER deletes a replacement directory OR regular file written at the vacated staging name!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r17-1b-stale-staging-')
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
      const attemptDir = path.join(ws.directory, paused.runPrefix)

      let stagingName = null
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r17-1b-staged-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage, info) {
            if (stage === 'staged') {
              stagingName = path.basename(info.stagingDir)
              throw Object.assign(new Error('CRASH_STAGED'), { code: 'CRASH_STAGED' })
            }
          },
        }),
        err => err?.code === 'CRASH_STAGED',
      )

      const stagingDir = path.join(attemptDir, stagingName)
      const stagingMarkerPath = path.join(attemptDir, `.pending-convert-artifact.${stagingName}.json`)
      const origStagingStat = fs.lstatSync(stagingDir, { bigint: true })
      const stagingMarkerDoc = JSON.parse(fs.readFileSync(stagingMarkerPath, 'utf8'))
      assert.equal(stagingMarkerDoc.targetDev, String(origStagingStat.dev))
      assert.equal(stagingMarkerDoc.targetIno, String(origStagingStat.ino))

      // Vacate stagingDir and write a regular file directly at stagingName via DshBlobStore
      fs.rmSync(stagingDir, { recursive: true, force: true })
      const plainFileKey = `${paused.runPrefix}/${stagingName}`
      storage.blobs.writeBytes(plainFileKey, Buffer.from('user-plain-file', 'utf8'))
      assert.equal(storage.blobs.readText(plainFileKey), 'user-plain-file')

      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.deepEqual(rec, [])
      assert.equal(fs.existsSync(stagingMarkerPath), false, 'Stale staging marker must be cleaned up')
      assert.equal(storage.blobs.exists(plainFileKey), true, 'User regular file at vacated staging path MUST survive')
      assert.equal(storage.blobs.readText(plainFileKey), 'user-plain-file')
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 2. [DSH R17 P1 #2] Legacy swap marker without file identity MUST require
//    exact match on ALL claimed names (`&&`, NEVER `||`), and recovery MUST
//    NEVER claim or delete any stagingName or backupName from a public
//    descriptor unless that exact name is explicitly authorized by the marker.
// ============================================================================

test('DSH R17 P1 #2: legacy swap marker without file identity requires exact match on BOTH staging and backup (never ||) and never claims unrelated backup B', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A (exact Codex R17 #2 repro): stale legacy swap marker for op A (no file identity),
  // public descriptor names staging=A and backup=B, user blob exists under B ('keep') ->
  // recovery MUST remove ONLY the stale marker, return [], and preserve BOTH descriptor and B!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r17-2a-stagingA-backupB-')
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
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const opA = 'aaaaaaaa-aaa'
      const opB = 'bbbbbbbb-bbb'
      const staleMarkerPath = path.join(attemptDir, '.pending-convert-artifact.continuation.swap-intent.json.json')
      fs.writeFileSync(
        staleMarkerPath,
        JSON.stringify({
          format: 'dsh-conversion-artifact-v1',
          kind: 'swap-intent',
          attempt: paused.runPrefix,
          dirName: 'continuation.swap-intent.json',
          opId: opA,
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )

      const intentKey = `${paused.runPrefix}/continuation.swap-intent.json`
      const intentBody = JSON.stringify({
        schema: 1,
        format: 'dsh-continuation-swap-intent-v1',
        live: 'continuation',
        staging: `continuation.migrating-${opA}`,
        backup: `continuation.pre-convert-${opB}`,
        expectedHeadChecksum: null,
        createdAt: '2026-02-02T00:00:00.000Z',
      })
      const userBKey = `${paused.runPrefix}/continuation.pre-convert-${opB}/notes.txt`
      storage.blobs.writeBytes(intentKey, Buffer.from(intentBody, 'utf8'))
      storage.blobs.writeBytes(userBKey, Buffer.from('keep', 'utf8'))
      assert.equal(storage.blobs.readText(userBKey), 'keep')

      // dry-run must NOT misclassify as interruptedSwapPending
      const dry = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: true,
      })
      assert.equal(dry.ok, true)
      assert.equal(Boolean(dry.interruptedSwapPending), false)

      // Recovery must return [] and preserve BOTH the descriptor AND B's blob!
      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.deepEqual(rec, [], 'Mismatched staging=A / backup=B must NOT trigger cleaned-leftover-artifacts')
      assert.equal(fs.existsSync(staleMarkerPath), false, 'Stale legacy swap marker must be removed')
      assert.equal(storage.blobs.exists(intentKey), true, 'Public descriptor must survive')
      assert.equal(storage.blobs.readText(intentKey), intentBody)
      assert.equal(storage.blobs.exists(userBKey), true, 'Unrelated user blob under B MUST survive')
      assert.equal(storage.blobs.readText(userBKey), 'keep')
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B (symmetric + non-UUID opId + partial identity without sha256):
  // 1) staging=B, backup=A with marker opId=A -> preserves BOTH descriptor and staging B!
  // 2) non-UUID opId='legacy-op' without file identity -> preserves BOTH descriptor and user dirs!
  // 3) marker with ONLY targetDev+targetIno (no targetSha256), opId=A, descriptor staging=A backup=B -> preserves BOTH!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r17-2b-variants-')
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
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const opA = 'aaaaaaaa-aaa'
      const opB = 'bbbbbbbb-bbb'
      const staleMarkerPath = path.join(attemptDir, '.pending-convert-artifact.continuation.swap-intent.json.json')
      const intentKey = `${paused.runPrefix}/continuation.swap-intent.json`
      const userMigBKey = `${paused.runPrefix}/continuation.migrating-${opB}/notes.txt`
      const userBakBKey = `${paused.runPrefix}/continuation.pre-convert-${opB}/notes.txt`
      storage.blobs.writeBytes(userMigBKey, Buffer.from('keep-mig-B', 'utf8'))
      storage.blobs.writeBytes(userBakBKey, Buffer.from('keep-bak-B', 'utf8'))

      // Variant 1: staging=B, backup=A with marker opId=A (no file identity)
      const symIntentBody = JSON.stringify({
        schema: 1,
        format: 'dsh-continuation-swap-intent-v1',
        live: 'continuation',
        staging: `continuation.migrating-${opB}`,
        backup: `continuation.pre-convert-${opA}`,
        expectedHeadChecksum: null,
        createdAt: '2026-02-02T00:00:00.000Z',
      })
      storage.blobs.writeBytes(intentKey, Buffer.from(symIntentBody, 'utf8'))
      fs.writeFileSync(
        staleMarkerPath,
        JSON.stringify({
          format: 'dsh-conversion-artifact-v1',
          kind: 'swap-intent',
          attempt: paused.runPrefix,
          dirName: 'continuation.swap-intent.json',
          opId: opA,
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )
      assert.deepEqual(recoverInterruptedFilesConversions(ws.directory), [])
      assert.equal(fs.existsSync(staleMarkerPath), false)
      assert.equal(storage.blobs.readText(intentKey), symIntentBody)
      assert.equal(storage.blobs.readText(userMigBKey), 'keep-mig-B')

      // Variant 2: non-UUID opId='legacy-op' without file identity
      fs.writeFileSync(
        staleMarkerPath,
        JSON.stringify({
          format: 'dsh-conversion-artifact-v1',
          kind: 'swap-intent',
          attempt: paused.runPrefix,
          dirName: 'continuation.swap-intent.json',
          opId: 'legacy-op',
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )
      assert.deepEqual(recoverInterruptedFilesConversions(ws.directory), [])
      assert.equal(fs.existsSync(staleMarkerPath), false)
      assert.equal(storage.blobs.readText(intentKey), symIntentBody)
      assert.equal(storage.blobs.readText(userMigBKey), 'keep-mig-B')

      // Variant 3: partial identity (targetDev+targetIno WITHOUT targetSha256), opId=A, descriptor staging=A backup=B
      const partialBody = JSON.stringify({
        schema: 1,
        format: 'dsh-continuation-swap-intent-v1',
        live: 'continuation',
        staging: `continuation.migrating-${opA}`,
        backup: `continuation.pre-convert-${opB}`,
        expectedHeadChecksum: null,
        createdAt: '2026-02-02T00:00:00.000Z',
      })
      storage.blobs.writeBytes(intentKey, Buffer.from(partialBody, 'utf8'))
      const intentStat = fs.lstatSync(path.join(attemptDir, 'continuation.swap-intent.json'), { bigint: true })
      fs.writeFileSync(
        staleMarkerPath,
        JSON.stringify({
          format: 'dsh-conversion-artifact-v1',
          kind: 'swap-intent',
          attempt: paused.runPrefix,
          dirName: 'continuation.swap-intent.json',
          opId: opA,
          targetDev: String(intentStat.dev),
          targetIno: String(intentStat.ino),
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )
      assert.deepEqual(recoverInterruptedFilesConversions(ws.directory), [])
      assert.equal(fs.existsSync(staleMarkerPath), false)
      assert.equal(storage.blobs.readText(intentKey), partialBody)
      assert.equal(storage.blobs.readText(userBakBKey), 'keep-bak-B')

      // Variant 4: even with FULL file identity (targetDev+targetIno+targetSha256) on op A's marker,
      // step 4 MUST NEVER claim or delete unrecorded backup B from the public descriptor!
      const rawPartialBytes = fs.readFileSync(path.join(attemptDir, 'continuation.swap-intent.json'))
      fs.writeFileSync(
        staleMarkerPath,
        JSON.stringify({
          format: 'dsh-conversion-artifact-v1',
          kind: 'swap-intent',
          attempt: paused.runPrefix,
          dirName: 'continuation.swap-intent.json',
          opId: opA,
          targetDev: String(intentStat.dev),
          targetIno: String(intentStat.ino),
          targetSha256: sha256(rawPartialBytes),
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )
      const recFullId = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(recFullId.length, 1)
      assert.equal(recFullId[0].action, 'cleaned-leftover-artifacts')
      assert.equal(fs.existsSync(staleMarkerPath), false)
      assert.equal(storage.blobs.exists(intentKey), false, 'Hash-verified descriptor itself was removed')
      assert.equal(storage.blobs.exists(userBakBKey), true, 'Unrecorded backup B MUST NOT be claimed or deleted even when descriptor hash matched')
      assert.equal(storage.blobs.readText(userBakBKey), 'keep-bak-B')
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase C (control): genuine legacy marker for op A where BOTH staging=A AND backup=A match ->
  // recovery cleans the legacy descriptor & marker!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r17-2c-control-')
    try {
      retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const opA = 'aaaaaaaa-aaa'
      const legacyIntentPath = path.join(attemptDir, 'continuation.swap-intent.json')
      const legacyMarkerPath = path.join(attemptDir, '.pending-convert-artifact.continuation.swap-intent.json.json')
      fs.writeFileSync(
        legacyIntentPath,
        JSON.stringify({
          schema: 1,
          format: 'dsh-continuation-swap-intent-v1',
          live: 'continuation',
          staging: `continuation.migrating-${opA}`,
          backup: `continuation.pre-convert-${opA}`,
          expectedHeadChecksum: null,
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )
      fs.writeFileSync(
        legacyMarkerPath,
        JSON.stringify({
          format: 'dsh-conversion-artifact-v1',
          kind: 'swap-intent',
          attempt: paused.runPrefix,
          dirName: 'continuation.swap-intent.json',
          opId: opA,
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )
      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'cleaned-leftover-artifacts')
      assertNoConverterArtifacts(attemptDir)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 3. [DSH R17 P2 #5] Converter MUST retain `.blobs-tx.lock` and register
//    `rollbackStrandedBeginEpoch` via `deferRelease` when `beginBlobsTxEpoch`
//    throws an error carrying `error.strandedEpochToken`, so once the I/O
//    fault clears, an ordinary `DshBlobStore` read transparently rolls back
//    the odd epoch and succeeds!
// ============================================================================

test('DSH R17 P2 #5: converter defers .blobs-tx.lock release on stranded beginBlobsTxEpoch so an ordinary DshBlobStore read transparently rolls back the odd epoch once EIO clears', { skip: process.platform === 'win32' ? 'Requires POSIX post-rename directory fsync EIO injection (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A (exact Codex R17 #5 repro on convertWorkflowInstance):
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r17-5a-convert-')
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
      const noteKey = `${paused.runPrefix}/continuation/user-note.txt`
      storage.blobs.writeBytes(noteKey, Buffer.from('first\n', 'utf8'))
      storage.blobs.writeBytes(noteKey, Buffer.from('stable-payload\n', 'utf8'))

      const epochBefore = readBlobsTxEpoch(ws.directory)
      assert.equal(epochBefore.exists, true)
      assert.equal(epochBefore.seq % 2, 0)
      assert.ok(epochBefore.seq >= 4, `Expected even epoch >= 4, got ${epochBefore.seq}`)

      const rootStat = fs.lstatSync(ws.directory, { bigint: true })
      const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
      const ownerPath = path.join(ws.directory, '.blobs-tx.lock.owner')

      let sawOddEpochRename = false
      let injectedSyncEio = false
      let injectedRollbackRenameEio = false
      const origRenameSync = fs.renameSync
      const origFsyncSync = fs.fsyncSync

      const renameSpy = t.mock.method(fs, 'renameSync', function faultRename(src, dst) {
        if (path.resolve(String(dst)) === path.resolve(epochPath)) {
          if (!sawOddEpochRename) {
            // Allow the odd-epoch rename to land, then fail the post-rename directory sync!
            const res = origRenameSync.call(fs, src, dst)
            sawOddEpochRename = true
            return res
          }
          if (injectedSyncEio && !injectedRollbackRenameEio) {
            // Fail the immediate rollback rename inside beginBlobsTxEpoch so error.strandedEpochToken is attached!
            injectedRollbackRenameEio = true
            throw Object.assign(new Error('EIO: simulated rollback rename failure'), { code: 'EIO' })
          }
        }
        return origRenameSync.call(fs, src, dst)
      })
      const fsyncSpy = t.mock.method(fs, 'fsyncSync', function faultDirSync(fd) {
        if (sawOddEpochRename && !injectedSyncEio) {
          try {
            const st = fs.fstatSync(fd, { bigint: true })
            if (st.dev === rootStat.dev && st.ino === rootStat.ino) {
              injectedSyncEio = true
              throw Object.assign(new Error('EIO: simulated post-odd-epoch dir sync failure'), { code: 'EIO' })
            }
          } catch (err) {
            if (err?.code === 'EIO') throw err
          }
        }
        return origFsyncSync.call(fs, fd)
      })

      let caughtError = null
      try {
        convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r17-5a-fault'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
        })
        assert.fail('Expected convertWorkflowInstance to throw EIO on stranded beginBlobsTxEpoch')
      } catch (err) {
        caughtError = err
      } finally {
        renameSpy.mock.restore()
        fsyncSpy.mock.restore()
      }

      assert.equal(caughtError?.code, 'EIO')
      assert.ok(caughtError?.strandedEpochToken, 'Thrown EIO must carry strandedEpochToken')
      assert.equal(injectedSyncEio, true)
      assert.equal(injectedRollbackRenameEio, true)

      // Immediately after the stranded begin:
      // 1) Epoch is odd (epochBefore.seq + 1),
      // 2) .blobs-tx.lock.owner is STILL HELD by converter (NOT released!),
      // 3) pendingFileLeaseReleases tracks the deferred rollback lease!
      const strandedEpoch = readBlobsTxEpoch(ws.directory)
      assert.equal(strandedEpoch.seq, epochBefore.seq + 1, 'Epoch should be stranded at odd seq+1 before repair')
      assert.equal(strandedEpoch.seq % 2, 1)
      assert.ok(strandedEpoch.txId.startsWith('convert-swap-'))
      assert.equal(fs.existsSync(ownerPath), true, 'Converter MUST keep .blobs-tx.lock.owner held after stranded epoch begin')
      assert.equal(hasPendingFileLeases(ws.directory), true, 'Deferred rollback lease MUST be registered in pendingFileLeaseReleases')

      // Now that the I/O fault has cleared, an ORDINARY DshBlobStore read MUST transparently
      // roll back the odd epoch back to epochBefore.seq, release .blobs-tx.lock.owner, and succeed!
      assert.equal(storage.blobs.readText(noteKey), 'stable-payload\n')

      const repairedEpoch = readBlobsTxEpoch(ws.directory)
      assert.equal(repairedEpoch.seq, epochBefore.seq, 'Ordinary DshBlobStore read must transparently restore prior even epoch')
      assert.equal(repairedEpoch.txId, epochBefore.txId)
      assert.equal(fs.existsSync(ownerPath), false, '.blobs-tx.lock.owner must be released after transparent rollback')
      assert.equal(hasPendingFileLeases(ws.directory), false, 'pendingFileLeaseReleases must be empty after transparent rollback')

      // Full conversion retry now succeeds cleanly!
      const retried = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r17-5a-retry'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      })
      assert.equal(retried.ok, true)
      assert.equal(retried.verification.ok, true)
      assert.equal(storage.blobs.readText(noteKey), 'stable-payload\n')
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
      assertNoConverterArtifacts(path.join(ws.directory, paused.runPrefix))
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: stranded beginBlobsTxEpoch inside recoverInterruptedFilesConversions() rollback path
  // ALSO defers .blobs-tx.lock release so an ordinary DshBlobStore read repairs the odd rollback epoch!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r17-5b-recovery-')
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
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      storage.blobs.writeBytes(reportKey, Buffer.from('complete-r17\n', 'utf8'))

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r17-5b-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      const evenBefore = readBlobsTxEpoch(ws.directory)
      assert.equal(evenBefore.seq % 2, 0)
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      const rootStat = fs.lstatSync(ws.directory, { bigint: true })
      const epochPath = path.join(ws.directory, '.blobs-tx.epoch')
      const ownerPath = path.join(ws.directory, '.blobs-tx.lock.owner')
      let sawOddRename = false
      let injectedSyncEio = false
      let injectedRollbackRenameEio = false
      const origRenameSync = fs.renameSync
      const origFsyncSync = fs.fsyncSync
      const renameSpy = t.mock.method(fs, 'renameSync', function faultRename(src, dst) {
        if (path.resolve(String(dst)) === path.resolve(epochPath)) {
          if (!sawOddRename) {
            const res = origRenameSync.call(fs, src, dst)
            sawOddRename = true
            return res
          }
          if (injectedSyncEio && !injectedRollbackRenameEio) {
            injectedRollbackRenameEio = true
            throw Object.assign(new Error('EIO: rollback rename fault'), { code: 'EIO' })
          }
        }
        return origRenameSync.call(fs, src, dst)
      })
      const fsyncSpy = t.mock.method(fs, 'fsyncSync', function faultSync(fd) {
        if (sawOddRename && !injectedSyncEio) {
          try {
            const st = fs.fstatSync(fd, { bigint: true })
            if (st.dev === rootStat.dev && st.ino === rootStat.ino) {
              injectedSyncEio = true
              throw Object.assign(new Error('EIO: rollback begin dir sync fault'), { code: 'EIO' })
            }
          } catch (err) {
            if (err?.code === 'EIO') throw err
          }
        }
        return origFsyncSync.call(fs, fd)
      })

      let caughtError = null
      try {
        recoverInterruptedFilesConversions(ws.directory)
        assert.fail('Expected recoverInterruptedFilesConversions to throw EIO on stranded beginBlobsTxEpoch')
      } catch (err) {
        caughtError = err
      } finally {
        renameSpy.mock.restore()
        fsyncSpy.mock.restore()
      }

      assert.equal(caughtError?.code, 'EIO')
      assert.ok(caughtError?.strandedEpochToken)
      assert.equal(readBlobsTxEpoch(ws.directory).seq, evenBefore.seq + 1)
      assert.equal(fs.existsSync(ownerPath), true)
      assert.equal(hasPendingFileLeases(ws.directory), true)

      // Ordinary DshBlobStore read repairs the stranded odd rollback-begin epoch cleanly!
      assert.equal(storage.blobs.readText(reportKey), 'complete-r17\n')
      assert.equal(readBlobsTxEpoch(ws.directory).seq, evenBefore.seq)
      assert.equal(fs.existsSync(ownerPath), false)
      assert.equal(hasPendingFileLeases(ws.directory), false)

      // Re-running recovery now completes the corrupt-live rollback cleanly!
      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'replaced-corrupt-live-from-pre-convert')
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)
      assert.equal(storage.blobs.readText(reportKey), 'complete-r17\n')
      assert.equal(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.configHash, checkpointHash)
      assertNoConverterArtifacts(path.join(ws.directory, paused.runPrefix))
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})
