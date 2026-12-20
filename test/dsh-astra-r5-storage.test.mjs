// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomBytes, randomUUID } from 'node:crypto'
import { Worker } from 'node:worker_threads'
import { MemoryFlowJournalStore } from 'unitflow-core/engine/workflow/memory-journal-store.mjs'
import { WorkflowDatabase, sha256 } from '../workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../workflow-backup.mjs'
import {
  graphView,
  hasStored,
  namesStored,
  openWorkflowStorage,
  readStored,
  statStored,
  storageBinding,
  unlinkStored,
  writeStored,
} from '../workflow-io.mjs'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { DshBlobStore } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { TrackedGraphStore, graphWitnessBinding } from '../graph-presence.mjs'
import { FileGraphStore } from '../platform/store.mjs'
import { readArtifactIdentity, artifactProof } from '../artifacts.mjs'
import { ExecutionOutput } from '../execution-output.mjs'
import { convertWorkflowInstance } from '../scripts/convert.mjs'

function __ufWinSafeRm(target) {
  if (process.platform !== 'win32') {
    fs.rmSync(target, { recursive: true, force: true })
    return
  }
  const removeNow = () => {
    const walk = dir => {
      try { fs.chmodSync(dir, 0o700) } catch {}
      let entries = []
      try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
      for (const e of entries) {
        if (e.isSymbolicLink()) continue
        const p = path.join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else { try { fs.chmodSync(p, 0o600) } catch {} }
      }
    }
    const st = fs.lstatSync(target, { throwIfNoEntry: false })
    if (st && !st.isSymbolicLink()) {
      if (st.isDirectory()) walk(target)
      else { try { fs.chmodSync(target, 0o600) } catch {} }
    }
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  }
  try {
    removeNow()
  } catch (err) {
    if (err && (err.code === 'EPERM' || err.code === 'EBUSY')) {
      setTimeout(() => { try { removeNow() } catch {} }, 25).unref()
      process.once('exit', () => { try { removeNow() } catch {} })
      return
    }
    throw err
  }
}


function makeFixture(t, prefix = 'dsh-astra-r5-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const projectRoot = path.join(base, 'project')
  const storageRoot = path.join(base, 'storage')
  const directory = path.join(storageRoot, 'workflow')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  t.after(() => __ufWinSafeRm(base))
  return { base, projectRoot, storageRoot, directory }
}

const genericValidate = doc => {
  if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
    throw Object.assign(new Error('INVALID_DOC'), { code: 'INVALID_DOC' })
  }
}

const genericUpdateValidate = (before, after) => {
  if (after.revision !== (before?.revision ?? 0) + 1) {
    throw Object.assign(new Error('BAD_REV'), { code: 'BAD_REV' })
  }
}

// ---------------------------------------------------------------------------
// 1. [R5 P1 #1] Backup compaction verifies every compacted block before publish/clean
// ---------------------------------------------------------------------------
test('R5 P1 #1: backupWorkflow compaction aborts before publish/clean if compacted segment verification fails, preserving original segment and both retained generations', t => {
  const fx = makeFixture(t, 'dsh-astra-r5-compact-')
  const binding = 'r5-compact-verify'
  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  const recoveryDir = path.join(fx.directory, 'recovery')

  try {
    // Generation 1: multi-block DB with incompressible payloads so segment 1 has several blocks
    db.put('chunk-keep.bin', randomBytes(90 * 1024))
    db.put('chunk-drop-1.bin', randomBytes(160 * 1024))
    const gen1 = backupWorkflow(db)

    // Generation 2: remove drop-1 and add drop-2 -> gen2 retains chunk-keep + drop-2
    db.remove('chunk-drop-1.bin')
    db.put('chunk-drop-2.bin', randomBytes(160 * 1024))
    const gen2 = backupWorkflow(db)

    // Snapshot manifest before Gen 3 (which evicts Gen 1 and triggers compaction on segment 1!)
    const manifestBefore = JSON.parse(fs.readFileSync(path.join(recoveryDir, 'manifest.json'), 'utf8'))
    const originalParts = new Set(Object.values(manifestBefore.content.objects).map(o => o.part))

    // Generation 3: modify drop-2 -> evicts Gen 1; some blocks in original segment become dead,
    // triggering compaction on that segment AFTER publishing Gen 3.
    db.remove('chunk-drop-2.bin')
    db.put('chunk-gen3.bin', randomBytes(160 * 1024))

    // Intercept compaction: right when compact.close() fsyncs the newly created compacted
    // segment, corrupt 1 byte inside that compacted segment on disk BEFORE publish/clean!
    const origOpenSync = fs.openSync
    const origFsyncSync = fs.fsyncSync
    const partFdToPath = new Map()
    let sawFirstPublish = false
    let corruptedCompactPath = null

    t.mock.method(fs, 'openSync', (filePath, ...rest) => {
      const fd = origOpenSync(filePath, ...rest)
      if (typeof filePath === 'string' && filePath.startsWith(recoveryDir)) {
        const base = path.basename(filePath)
        if (base.startsWith('.manifest-')) {
          sawFirstPublish = true
        } else if (sawFirstPublish && /^part-[a-f0-9-]{36}$/.test(base) && !originalParts.has(base)) {
          partFdToPath.set(fd, filePath)
        }
      }
      return fd
    })

    t.mock.method(fs, 'fsyncSync', fd => {
      const res = origFsyncSync(fd)
      const compactPath = partFdToPath.get(fd)
      if (compactPath && !corruptedCompactPath) {
        corruptedCompactPath = compactPath
        const buf = fs.readFileSync(compactPath)
        assert.ok(buf.length > 0, 'compacted segment must be non-empty')
        buf[0] ^= 0xff
        fs.writeFileSync(compactPath, buf, { mode: 0o600 })
      }
      return res
    })

    // Compaction MUST fail verification BEFORE publish() / clean()!
    assert.throws(
      () => backupWorkflow(db),
      err => Boolean(err),
      'corrupted compacted segment must abort compaction before publish',
    )
    assert.ok(corruptedCompactPath, 'compaction path must have been exercised')
    assert.equal(fs.existsSync(corruptedCompactPath), false, 'failed compacted segment must be cleaned up')

    // Original manifest & original healthy segment MUST remain intact and untouched!
    const manifestAfter = JSON.parse(fs.readFileSync(path.join(recoveryDir, 'manifest.json'), 'utf8'))
    const referencedParts = new Set(Object.values(manifestAfter.content.objects).map(o => o.part))
    assert.equal(referencedParts.has(path.basename(corruptedCompactPath)), false, 'manifest must NOT point to broken compacted segment')
    for (const part of referencedParts) {
      assert.equal(fs.existsSync(path.join(recoveryDir, part)), true, `original healthy segment ${part} must NOT be deleted`)
    }
    assert.equal(manifestAfter.content.generations.length, 2)
    assert.equal(manifestAfter.content.generations[1].id, gen2.generation)
    const gen3Id = manifestAfter.content.generations[0].id
    assert.notEqual(gen3Id, gen1.generation)

    // Restore BOTH retained generations (gen2 and gen3) — both MUST restore 100% cleanly!
    const restoreGen2Dir = path.join(fx.base, 'restore-gen2')
    const restoreGen3Dir = path.join(fx.base, 'restore-gen3')
    fs.mkdirSync(restoreGen2Dir, { mode: 0o700 })
    fs.mkdirSync(restoreGen3Dir, { mode: 0o700 })

    restoreWorkflow(recoveryDir, path.join(restoreGen2Dir, 'workflow.sqlite'), gen2.generation)
    restoreWorkflow(recoveryDir, path.join(restoreGen3Dir, 'workflow.sqlite'), gen3Id)

    const db2 = new WorkflowDatabase(restoreGen2Dir, binding, { readOnly: true })
    const db3 = new WorkflowDatabase(restoreGen3Dir, binding, { readOnly: true })
    try {
      assert.ok(db2.info('chunk-keep.bin'))
      assert.ok(db2.info('chunk-drop-2.bin'))
      assert.ok(db3.info('chunk-keep.bin'))
      assert.ok(db3.info('chunk-gen3.bin'))
    } finally {
      db2.close()
      db3.close()
    }
  } finally {
    db.close()
  }

  // Healthy compaction (without fault injection) succeeds and remains 100% restorable!
  const fxOk = makeFixture(t, 'dsh-astra-r5-compact-ok-')
  const dbOk = new WorkflowDatabase(fxOk.directory, 'r5-compact-ok', { create: true })
  try {
    dbOk.put('keep.bin', randomBytes(90 * 1024))
    dbOk.put('drop1.bin', randomBytes(160 * 1024))
    backupWorkflow(dbOk)
    dbOk.remove('drop1.bin')
    dbOk.put('drop2.bin', randomBytes(160 * 1024))
    const g2 = backupWorkflow(dbOk)
    dbOk.remove('drop2.bin')
    dbOk.put('keep3.bin', randomBytes(160 * 1024))
    const g3 = backupWorkflow(dbOk)

    const outDir = path.join(fxOk.base, 'restore-ok')
    fs.mkdirSync(outDir, { mode: 0o700 })
    restoreWorkflow(path.join(fxOk.directory, 'recovery'), path.join(outDir, 'workflow.sqlite'), g3.generation)
    const restored = new WorkflowDatabase(outDir, 'r5-compact-ok', { readOnly: true })
    try {
      assert.ok(restored.info('keep.bin'))
      assert.ok(restored.info('keep3.bin'))
    } finally {
      restored.close()
    }
    assert.ok(g2.generation)
  } finally {
    dbOk.close()
  }
})

// ---------------------------------------------------------------------------
// 2. [R5 P1 #2] Two concurrent exclusive POSIX writes strictly serialize across linkSync & fallback
// ---------------------------------------------------------------------------
test('R5 P1 #2: concurrent exclusive POSIX blob writes strictly serialize even when Writer A hits EPERM fallback and Writer B uses linkSync', async t => {
  const fx = makeFixture(t, 'dsh-astra-r5-posix-excl-')
  const blobs = new DshBlobStore({ directory: fx.directory })
  const blobStoreUrl = new URL('../adapter/blob-store.mjs', import.meta.url).href

  // Coordinate via SharedArrayBuffer:
  // Writer A (in worker, hits EPERM on linkSync -> acquires publish lease -> pauses before rename)
  // Writer B (in worker, normal linkSync -> MUST wait on the same publish lease, NEVER bypass it!)
  const sab = new SharedArrayBuffer(16)
  const ctrl = new Int32Array(sab)

  const workerA = new Worker(
    `
      import { workerData, parentPort } from 'node:worker_threads'
      import fs from 'node:fs'
      import { DshBlobStore } from ${JSON.stringify(blobStoreUrl)}

      const ctrl = new Int32Array(workerData.sab)
      const origLink = fs.linkSync
      const origRename = fs.renameSync
      fs.linkSync = () => {
        throw Object.assign(new Error('EPERM simulated'), { code: 'EPERM' })
      }
      fs.renameSync = (from, to) => {
        // Signal that Writer A is inside the critical section (holding publish lease) right before rename
        Atomics.store(ctrl, 0, 1)
        Atomics.notify(ctrl, 0, 1)
        // Give Writer B plenty of time to race in and attempt linkSync!
        Atomics.wait(ctrl, 1, 0, 120)
        return origRename(from, to)
      }
      const store = new DshBlobStore({ directory: workerData.dir })
      try {
        store.writeBytes('exclusive-target.txt', Buffer.from('writer-A-winner'), { exclusive: true })
        parentPort.postMessage({ ok: true, writer: 'A' })
      } catch (err) {
        parentPort.postMessage({ ok: false, writer: 'A', code: err?.code, message: err?.message })
      } finally {
        fs.linkSync = origLink
        fs.renameSync = origRename
      }
    `,
    { eval: true, workerData: { dir: fx.directory, sab } },
  )

  const workerB = new Worker(
    `
      import { workerData, parentPort } from 'node:worker_threads'
      import { DshBlobStore } from ${JSON.stringify(blobStoreUrl)}

      const ctrl = new Int32Array(workerData.sab)
      // Wait until Writer A has hit EPERM and entered the fallback publish lease
      Atomics.wait(ctrl, 0, 0, 5000)
      const store = new DshBlobStore({ directory: workerData.dir })
      try {
        store.writeBytes('exclusive-target.txt', Buffer.from('writer-B-racer'), { exclusive: true })
        parentPort.postMessage({ ok: true, writer: 'B' })
      } catch (err) {
        parentPort.postMessage({ ok: false, writer: 'B', code: err?.code, message: err?.message })
      }
    `,
    { eval: true, workerData: { dir: fx.directory, sab } },
  )

  const waitMsg = w => new Promise((resolve, reject) => {
    w.once('message', resolve)
    w.once('error', reject)
  })
  const [resA, resB] = await Promise.all([waitMsg(workerA), waitMsg(workerB)])
  await Promise.all([workerA.terminate(), workerB.terminate()])

  assert.equal(resA.ok, true, `Writer A must succeed cleanly, got: ${JSON.stringify(resA)}`)
  assert.equal(resB.ok, false, `Writer B must NOT also succeed via unleased linkSync, got: ${JSON.stringify(resB)}`)
  assert.equal(resB.code, 'EEXIST', `Writer B must fail with EEXIST after Writer A commits, got: ${JSON.stringify(resB)}`)
  assert.equal(blobs.readText('exclusive-target.txt'), 'writer-A-winner', 'Writer A content must not be clobbered')
})

// ---------------------------------------------------------------------------
// 3 & 10. [R5 P1 #3 & P2 #10] Transactional SQLite replace & delete of physical blobs
// ---------------------------------------------------------------------------
test('R5 P1 #3 & P2 #10: physical-only delete and replace+delete inside SQLite transactions are savepoint/rollback-safe and never resurrect old physical bytes on commit', async t => {
  const fx = makeFixture(t, 'dsh-astra-r5-tx-phys-')
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    const db = adapter._storage.db
    const blobs = adapter.blobs

    // --- R5 P1 #3 Case A: Physical-only delete inside blobs.tx() followed by ROLLBACK ---
    const physRollback = path.join(fx.directory, 'phys-rollback.txt')
    fs.writeFileSync(physRollback, 'original-physical-data', { mode: 0o600 })

    let seenInsideTx = {}
    assert.throws(
      () => blobs.tx(() => {
        blobs.delete('phys-rollback.txt')
        seenInsideTx = {
          exists: blobs.exists('phys-rollback.txt'),
          stat: blobs.stat('phys-rollback.txt'),
          listed: blobs.list('').includes('phys-rollback.txt'),
          hasStored: hasStored(physRollback),
          namesStored: namesStored(fx.directory).includes('phys-rollback.txt'),
          diskStillPresentBeforeCommit: fs.existsSync(physRollback),
        }
        assert.throws(() => blobs.readText('phys-rollback.txt'), { code: 'ENOENT' })
        assert.throws(() => blobs.readRange('phys-rollback.txt', 0, 4), { code: 'ENOENT' })
        assert.throws(() => readStored(physRollback, 'utf8'), { code: 'ENOENT' })
        assert.throws(() => statStored(physRollback), { code: 'ENOENT' })
        throw new Error('abort-physical-delete')
      }),
      /abort-physical-delete/,
    )
    assert.equal(seenInsideTx.exists, false, 'deleted physical-only blob must appear deleted inside uncommitted tx')
    assert.equal(seenInsideTx.stat, null)
    assert.equal(seenInsideTx.listed, false)
    assert.equal(seenInsideTx.hasStored, false)
    assert.equal(seenInsideTx.namesStored, false)
    assert.equal(seenInsideTx.diskStillPresentBeforeCommit, true, 'physical file must NOT be unlinked before commit')

    // After rollback, physical file MUST be 100% preserved!
    assert.equal(fs.existsSync(physRollback), true)
    assert.equal(blobs.exists('phys-rollback.txt'), true)
    assert.equal(blobs.readText('phys-rollback.txt'), 'original-physical-data')

    // --- R5 P1 #3 Case B: Nested savepoint rollback preserves physical file while outer tx commits ---
    let innerVisible = null
    let afterInnerCatchVisible = null
    blobs.tx(() => {
      blobs.writeBytes('outer-committed.txt', Buffer.from('kept'))
      try {
        blobs.tx(() => {
          blobs.delete('phys-rollback.txt')
          innerVisible = blobs.exists('phys-rollback.txt')
          throw new Error('rollback-inner-sp')
        })
      } catch (err) {
        assert.match(err.message, /rollback-inner-sp/)
      }
      afterInnerCatchVisible = blobs.exists('phys-rollback.txt')
    })
    assert.equal(innerVisible, false)
    assert.equal(afterInnerCatchVisible, true, 'savepoint rollback must restore pending physical visibility inside outer tx')
    assert.equal(fs.existsSync(physRollback), true, 'savepoint rollback must discard deferred physical unlink hook')
    assert.equal(blobs.readText('phys-rollback.txt'), 'original-physical-data')
    assert.equal(blobs.readText('outer-committed.txt'), 'kept')

    // --- R5 P1 #3 Case C: Committed physical-only delete unlinks file after commit ---
    blobs.tx(() => {
      blobs.delete('phys-rollback.txt')
    })
    assert.equal(fs.existsSync(physRollback), false)
    assert.equal(blobs.exists('phys-rollback.txt'), false)

    // --- R5 P1 #3 Case D: Direct unlinkStored inside db.transaction() is rollback-safe ---
    const directPhys = path.join(fx.directory, 'direct-unlink.txt')
    fs.writeFileSync(directPhys, 'direct-bytes', { mode: 0o600 })
    assert.throws(
      () => db.transaction(() => {
        unlinkStored(directPhys)
        assert.equal(hasStored(directPhys), false)
        assert.equal(fs.existsSync(directPhys), true)
        throw new Error('abort-direct')
      }),
      /abort-direct/,
    )
    assert.equal(fs.existsSync(directPhys), true)
    assert.equal(readStored(directPhys, 'utf8'), 'direct-bytes')

    db.transaction(() => {
      unlinkStored(directPhys)
    })
    assert.equal(fs.existsSync(directPhys), false)

    // --- R5 P1 #3 Case E: Delete + exclusive recreate of physical-only file inside ONE tx ---
    const recreatePhys = path.join(fx.directory, 'recreate-in-tx.txt')
    fs.writeFileSync(recreatePhys, 'stale-v1', { mode: 0o600 })
    blobs.tx(() => {
      blobs.delete('recreate-in-tx.txt')
      blobs.writeBytes('recreate-in-tx.txt', Buffer.from('fresh-v2'), { exclusive: true })
    })
    assert.equal(fs.existsSync(recreatePhys), false, 'stale physical file must be unlinked on commit')
    assert.equal(blobs.readText('recreate-in-tx.txt'), 'fresh-v2')

    // --- R5 P2 #10 Case A: Replace + delete inside tx -> commits cleanly without resurrecting old bytes ---
    const physResurrect = path.join(fx.directory, 'tx-replace-delete.txt')
    fs.writeFileSync(physResurrect, 'zombie-old-bytes', { mode: 0o600 })
    blobs.tx(() => {
      blobs.writeBytes('tx-replace-delete.txt', Buffer.from('temporary-new-bytes'))
      assert.equal(blobs.readText('tx-replace-delete.txt'), 'temporary-new-bytes')
      blobs.delete('tx-replace-delete.txt')
      assert.equal(blobs.exists('tx-replace-delete.txt'), false, 'must be deleted inside tx after replace+delete')
      assert.throws(() => blobs.readText('tx-replace-delete.txt'), { code: 'ENOENT' })
      assert.equal(fs.existsSync(physResurrect), true, 'must not unlink physical file before commit')
    })
    assert.equal(fs.existsSync(physResurrect), false, 'onCommit must unlink shadowed physical file after commit')
    assert.equal(blobs.exists('tx-replace-delete.txt'), false)
    assert.throws(() => blobs.readText('tx-replace-delete.txt'), { code: 'ENOENT' })

    // --- R5 P2 #10 Case B: Replace + delete inside tx followed by ROLLBACK preserves original physical bytes ---
    const physKeep = path.join(fx.directory, 'tx-replace-delete-rb.txt')
    fs.writeFileSync(physKeep, 'must-stay-intact', { mode: 0o600 })
    assert.throws(
      () => blobs.tx(() => {
        blobs.writeBytes('tx-replace-delete-rb.txt', Buffer.from('temp-v2'))
        blobs.delete('tx-replace-delete-rb.txt')
        throw new Error('rollback-replace-delete')
      }),
      /rollback-replace-delete/,
    )
    assert.equal(fs.existsSync(physKeep), true)
    assert.equal(blobs.readText('tx-replace-delete-rb.txt'), 'must-stay-intact')

    // --- R5 P2 #10 Case C: Replace inside nested savepoint promoted to outer commit ---
    const physSp = path.join(fx.directory, 'tx-sp-promote.txt')
    fs.writeFileSync(physSp, 'old-sp-bytes', { mode: 0o600 })
    blobs.tx(() => {
      blobs.tx(() => {
        blobs.writeBytes('tx-sp-promote.txt', Buffer.from('new-sp-bytes'))
        blobs.delete('tx-sp-promote.txt')
      })
    })
    assert.equal(fs.existsSync(physSp), false)
    assert.equal(blobs.exists('tx-sp-promote.txt'), false)
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 4. [R5 P1 #4] Windows converter and runtime agree on durable workflow identity
// ---------------------------------------------------------------------------
test('R5 P1 #4: convertWorkflowInstance uses storageBinding so Windows converter and runtime agree 100% on SQLite and files-mode bindings', t => {
  const fx = makeFixture(t, 'dsh-astra-r5-win-convert-')
  const mixedRoot = path.join(fx.base, 'MixedCaseRoot')
  const sqliteDir = path.join(mixedRoot, 'MixedCaseSqliteFlow')
  const filesDir = path.join(mixedRoot, 'MixedCaseFilesFlow')
  fs.mkdirSync(sqliteDir, { recursive: true, mode: 0o700 })
  fs.mkdirSync(filesDir, { recursive: true, mode: 0o700 })

  const realRoot = fs.realpathSync(mixedRoot)
  const realSqliteDir = fs.realpathSync(sqliteDir)
  const realFilesDir = fs.realpathSync(filesDir)

  // Part A: SQLite workflow created with Windows runtime storageBinding
  const winSqliteBinding = storageBinding(realRoot, realSqliteDir, 'win32')
  const rawCaseBinding = sha256(JSON.stringify([realRoot, realSqliteDir]))
  assert.notEqual(winSqliteBinding, rawCaseBinding, 'test fixture must exercise case-folded win32 binding divergence')

  const db = new WorkflowDatabase(realSqliteDir, winSqliteBinding, { create: true })
  db.close()
  fs.writeFileSync(path.join(realSqliteDir, '.workflow-storage-v1'), winSqliteBinding + '\n', { mode: 0o600 })

  const dryRes = convertWorkflowInstance(realSqliteDir, {
    storageRoot: realRoot,
    dryRun: true,
    _platform: 'win32',
  })
  assert.equal(dryRes.ok, true)
  assert.equal(dryRes.binding, winSqliteBinding)

  const backupDir = path.join(fx.base, 'backups-sqlite')
  const liveRes = convertWorkflowInstance(realSqliteDir, {
    storageRoot: realRoot,
    backupDir,
    dryRun: false,
    _platform: 'win32',
  })
  assert.equal(liveRes.ok, true)
  assert.equal(liveRes.binding, winSqliteBinding)

  // Part B: Unfrozen legacy files workflow converted under win32 writes runtime-compatible storageBinding into marker
  const winFilesBinding = storageBinding(realRoot, realFilesDir, 'win32')
  const filesBackupDir = path.join(fx.base, 'backups-files')
  const filesRes = convertWorkflowInstance(realFilesDir, {
    storageRoot: realRoot,
    backupDir: filesBackupDir,
    dryRun: false,
    _platform: 'win32',
  })
  assert.equal(filesRes.ok, true)
  assert.equal(filesRes.binding, winFilesBinding)

  const markerBody = fs.readFileSync(path.join(realFilesDir, '.workflow-storage-v1'), 'utf8')
  assert.ok(markerBody.startsWith('files-compatibility-v1\n'))
  const markerPayload = JSON.parse(markerBody.slice('files-compatibility-v1\n'.length))
  assert.equal(markerPayload.binding, winFilesBinding, 'converted files marker binding must match runtime storageBinding on win32')
})

// ---------------------------------------------------------------------------
// 5. [R5 P2 #7] Evidence and display readers read from ONE consistent SQLite snapshot
// ---------------------------------------------------------------------------
test('R5 P2 #7: artifacts.mjs readArtifactIdentity and ExecutionOutput.row observe ONE consistent SQLite snapshot under concurrent replacement', async t => {
  const fx = makeFixture(t, 'dsh-astra-r5-snap-')
  const storage = openWorkflowStorage({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  const writerDb = new WorkflowDatabase(fx.directory, storage.binding)
  try {
    // Part A: artifacts.mjs readArtifactIdentity / artifactProof
    const file = path.join(fx.directory, 'evidence.txt')
    const rev1Bytes = Buffer.from('rev-1-short') // 11 bytes
    const rev1Sha = sha256(rev1Bytes)
    const rev2Bytes = Buffer.from('rev-2-much-longer-replacement-payload-0123456789') // 48 bytes
    writeStored(file, rev1Bytes)

    let replacedDuringProof = false
    const origRange = storage.db.range.bind(storage.db)
    const rangeSpy = t.mock.method(storage.db, 'range', (row, ...rest) => {
      if (!replacedDuringProof) {
        replacedDuringProof = true
        // Concurrent second connection replaces evidence.txt, deleting rev1's doc while reader is mid-proof!
        writerDb.put('evidence.txt', rev2Bytes, { publicBlob: true })
      }
      return origRange(row, ...rest)
    })

    const identity = readArtifactIdentity(fx.directory, { kind: 'artifact', ref: 'evidence.txt', sha256: rev1Sha })
    rangeSpy.mock.restore()

    assert.equal(replacedDuringProof, true)
    assert.equal(identity.sha256, rev1Sha, 'snapshot must keep rev1 SHA-256')
    assert.equal(identity.stat.size, String(rev1Bytes.length), 'stat.size MUST match rev1 (11), NEVER mixed with rev2 (48)')

    // Next read (new snapshot) sees rev2 cleanly and passes artifactProof
    const rev2Sha = sha256(rev2Bytes)
    const proof2 = artifactProof(fx.directory, { kind: 'artifact', ref: 'evidence.txt', sha256: rev2Sha })
    assert.equal(proof2.sha256, rev2Sha)
    assert.equal(proof2.stat.size, String(rev2Bytes.length))

    // Part B: execution-output.mjs ExecutionOutput.row(id)
    const output = new ExecutionOutput(fx.directory)
    output.load()
    const itemId = randomUUID()
    const keyName = `execution-view-v1/${itemId}.json`
    const rowRev1 = {
      id: itemId,
      key: 'disp-key-1',
      sequence: 1,
      revision: 1,
      at: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      stage: 'EXECUTING',
      step: 1,
      taskId: null,
      sessionId: null,
      kind: 'message',
      title: 'rev-1',
      state: 'complete',
      bytes: 0,
    }
    const rowRev2 = { ...rowRev1, revision: 2, title: 'rev-2-concurrent' }
    storage.db.put(keyName, JSON.stringify(rowRev1))

    let replacedDuringRow = false
    const origInfo = storage.db.info.bind(storage.db)
    const infoSpy = t.mock.method(storage.db, 'info', name => {
      const info = origInfo(name)
      if (!replacedDuringRow && name === keyName && info) {
        replacedDuringRow = true
        // Concurrent second connection replaces display row and releases rev1's doc!
        writerDb.put(keyName, JSON.stringify(rowRev2))
      }
      return info
    })

    const observed = output.row(itemId)
    infoSpy.mock.restore()

    assert.equal(replacedDuringRow, true)
    assert.equal(observed.title, 'rev-1', 'ExecutionOutput.row() must read info + range from ONE consistent SQLite snapshot without WORKFLOW_STORAGE_CONTENT_MISSING')
    assert.equal(output.row(itemId).title, 'rev-2-concurrent')
  } finally {
    writerDb.close()
    storage.close()
  }
})

// ---------------------------------------------------------------------------
// 6. [R5 P2 #8] hasLegacy requires matching directory/file entry types
// ---------------------------------------------------------------------------
test('R5 P2 #8: hasLegacy does not mistake a plain regular file named runs (or directory named graph.json) for a legacy workflow', t => {
  // Case A: Plain regular files with directory-only legacy names + empty directory named graph.json -> SQLite mode!
  const fxPlain = makeFixture(t, 'dsh-astra-r5-legacy-plain-')
  for (const dirOnlyName of ['runs', 'plans', 'attempts', 'revisions', 'attempt_notes', 'native-sessions']) {
    fs.writeFileSync(path.join(fxPlain.directory, dirOnlyName), 'plain user text file\n', { mode: 0o600 })
  }
  fs.mkdirSync(path.join(fxPlain.directory, 'graph.json'), { mode: 0o700 })
  fs.mkdirSync(path.join(fxPlain.directory, 'dynamic-context.json'), { mode: 0o700 })

  const storageAuto = openWorkflowStorage({
    projectRoot: fxPlain.projectRoot,
    storageRoot: fxPlain.storageRoot,
    directory: fxPlain.directory,
    storageFormat: 'auto',
  })
  try {
    assert.ok(storageAuto, 'plain regular file named `runs` must NOT trigger files mode')
    assert.ok(storageAuto.db)
  } finally {
    storageAuto?.close()
  }

  // Case B: Explicit storageFormat:'sqlite' with plain file `runs` also opens cleanly
  const fxSqlite = makeFixture(t, 'dsh-astra-r5-legacy-sqlite-')
  fs.writeFileSync(path.join(fxSqlite.directory, 'runs'), 'not a directory\n', { mode: 0o600 })
  const storageExplicit = openWorkflowStorage({
    projectRoot: fxSqlite.projectRoot,
    storageRoot: fxSqlite.storageRoot,
    directory: fxSqlite.directory,
    storageFormat: 'sqlite',
  })
  try {
    assert.ok(storageExplicit, 'storageFormat:"sqlite" must succeed when `runs` is a plain regular file')
  } finally {
    storageExplicit?.close()
  }

  // Case C: Real directory named `runs/` IS a legacy workflow -> stays files mode in auto, conflicts in sqlite
  const fxRealDir = makeFixture(t, 'dsh-astra-r5-legacy-realdir-')
  fs.mkdirSync(path.join(fxRealDir.directory, 'runs'), { mode: 0o700 })
  assert.equal(
    openWorkflowStorage({
      projectRoot: fxRealDir.projectRoot,
      storageRoot: fxRealDir.storageRoot,
      directory: fxRealDir.directory,
      storageFormat: 'auto',
    }),
    null,
    'real directory `runs/` must trigger legacy files mode',
  )
  assert.throws(
    () => openWorkflowStorage({
      projectRoot: fxRealDir.projectRoot,
      storageRoot: fxRealDir.storageRoot,
      directory: fxRealDir.directory,
      storageFormat: 'sqlite',
    }),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )

  // Case D: Real regular file named `dynamic-context.json` IS a legacy workflow
  const fxRealFile = makeFixture(t, 'dsh-astra-r5-legacy-realfile-')
  fs.writeFileSync(path.join(fxRealFile.directory, 'dynamic-context.json'), '{}\n', { mode: 0o600 })
  assert.equal(
    openWorkflowStorage({
      projectRoot: fxRealFile.projectRoot,
      storageRoot: fxRealFile.storageRoot,
      directory: fxRealFile.directory,
      storageFormat: 'auto',
    }),
    null,
  )
})

// ---------------------------------------------------------------------------
// 7. [R5 P2 #9] Five healthy concurrent file-ledger commits never trigger false GRAPH_WITNESS_CONFLICT
// ---------------------------------------------------------------------------
test('R5 P2 #9: five healthy concurrent file-ledger commits never trigger false GRAPH_WITNESS_CONFLICT or GRAPH_RECOVERY_REQUIRED', t => {
  const fx = makeFixture(t, 'dsh-astra-r5-five-commits-')
  const opts = {
    projectRoot: fx.storageRoot,
    directory: fx.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  }
  const writer = new TrackedGraphStore(opts)
  const reader = new TrackedGraphStore(opts)
  const readerRO = new TrackedGraphStore({ ...opts, readOnly: true })

  // Commit initial rev 1
  writer.compareAndSwap(0, () => ({ revision: 1, tag: 'v1' }))

  // Subcase A: Exactly 5 live commits happen while reader.inspect() runs (exhausting all 5 optimistic attempts!)
  let commitsRemaining = 5
  let currentRev = 1
  const origRead = reader.raw.read.bind(reader.raw)
  reader.raw.read = () => {
    if (commitsRemaining > 0) {
      commitsRemaining--
      const expected = currentRev
      currentRev++
      writer.compareAndSwap(expected, prev => ({ revision: prev.revision + 1, tag: `v${prev.revision + 1}` }))
    }
    return origRead()
  }

  const inspected = reader.inspect()
  assert.equal(inspected.presence.state, 'READY', '5 concurrent commits must fall back cleanly to serialized read and return READY, NEVER GRAPH_WITNESS_CONFLICT')
  assert.equal(inspected.state.revision, 6)
  assert.equal(commitsRemaining, 0)

  // Repeat for reader.read() with 5 MORE concurrent commits!
  commitsRemaining = 5
  const readDoc = reader.read()
  assert.equal(readDoc.revision, 11)
  assert.equal(readDoc.tag, 'v11')

  // Subcase B: Read-only reader under perpetual live contention fails with transient STORE_CHANGED_DURING_READ, NEVER GRAPH_WITNESS_CONFLICT / GRAPH_RECOVERY_REQUIRED!
  const origRoRead = readerRO.raw.read.bind(readerRO.raw)
  readerRO.raw.read = () => {
    const expected = currentRev
    currentRev++
    writer.compareAndSwap(expected, prev => ({ revision: prev.revision + 1, tag: `ro-v${prev.revision + 1}` }))
    return origRoRead()
  }
  assert.throws(() => readerRO.inspect(), { code: 'STORE_CHANGED_DURING_READ' })
  assert.throws(() => readerRO.read(), { code: 'STORE_CHANGED_DURING_READ' })

  // Subcase C: Genuine non-moving tamper STILL fails closed with GRAPH_WITNESS_CONFLICT immediately!
  reader.raw.read = origRead
  fs.writeFileSync(reader.file, JSON.stringify({ revision: currentRev, tag: 'TAMPERED' }) + '\n', { mode: 0o600 })
  assert.equal(reader.inspect().presence.state, 'GRAPH_WITNESS_CONFLICT')
  assert.throws(() => reader.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })
})

// ---------------------------------------------------------------------------
// 8. [R5 P2 #11] Rejected async transactions block ALL delayed writes (outer db/journal & captured tx.q())
// ---------------------------------------------------------------------------
test('R5 P2 #11: AsyncLocalStorage blocks delayed writes from rejected async transactions via captured tx.q(), outer db/journal methods, and db.db.exec() with zero unhandledRejection', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  // Part A: WorkflowDatabase
  const fxDb = makeFixture(t, 'dsh-astra-r5-als-db-')
  const db = new WorkflowDatabase(fxDb.directory, 'r5-als-db', { create: true })
  try {
    let errCapturedTxQ = null
    let errOuterPut = null
    let errOuterDbQ = null
    let errRawExec = null
    let errTimerPut = null

    // Vector 1: Captured tx.q() statement invoked after Promise.resolve().then(...)
    assert.throws(
      () => db.transaction(tx => {
        const stmt = tx.q('INSERT INTO documents(sha,size) VALUES(?,?)')
        return Promise.resolve().then(() => {
          try {
            stmt.run('a'.repeat(64), 1)
          } catch (err) {
            errCapturedTxQ = err
            throw err
          }
        })
      }),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )

    // Vector 2: Outer db.put() invoked after Promise.resolve().then(...)
    assert.throws(
      () => db.transaction(() => Promise.resolve().then(() => {
        try {
          db.put('sneaky-outer', 'bad')
        } catch (err) {
          errOuterPut = err
          throw err
        }
      })),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )

    // Vector 3: Captured outer db.q() statement invoked after await
    assert.throws(
      () => db.transaction(() => {
        const stmt = db.q('INSERT INTO documents(sha,size) VALUES(?,?)')
        return Promise.resolve().then(() => {
          try {
            stmt.run('b'.repeat(64), 1)
          } catch (err) {
            errOuterDbQ = err
            throw err
          }
        })
      }),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )

    // Vector 4: db.db.exec(...) invoked after await
    assert.throws(
      () => db.transaction(() => Promise.resolve().then(() => {
        try {
          db.db.exec("INSERT INTO documents(sha,size) VALUES('cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 1)")
        } catch (err) {
          errRawExec = err
          throw err
        }
      })),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )

    // Vector 5: Delayed setTimeout continuation inside rejected async tx
    assert.throws(
      () => db.transaction(() => new Promise(resolve => {
        setTimeout(() => {
          try {
            db.put('sneaky-timer', 'bad')
          } catch (err) {
            errTimerPut = err
          }
          resolve()
        }, 10)
      })),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )

    // Vector 6: Leaked statement from a completed normal sync tx -> WORKFLOW_STORAGE_TRANSACTION_CLOSED
    let leakedStmt
    db.transaction(tx => {
      leakedStmt = tx.q('SELECT 1 AS ok')
      assert.equal(leakedStmt.get().ok, 1)
    })
    assert.throws(() => leakedStmt.get(), { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })

    await new Promise(resolve => setTimeout(resolve, 40))

    assert.equal(errCapturedTxQ?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    assert.equal(errOuterPut?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    assert.equal(errOuterDbQ?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    assert.equal(errRawExec?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    assert.equal(errTimerPut?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    assert.equal(db.info('sneaky-outer'), undefined)
    assert.equal(db.info('sneaky-timer'), undefined)
    assert.equal(db.q('SELECT COUNT(*) AS n FROM documents').get().n, 0)

    // Subsequent valid synchronous transaction still commits cleanly
    db.transaction(() => db.put('legit', 'good'))
    assert.equal(db.read('legit').toString('utf8'), 'good')
  } finally {
    db.close()
  }

  // Part B: SqliteFlowJournalStore (BOTH hosted AND standalone)
  for (const mode of ['hosted', 'standalone']) {
    const fxJ = makeFixture(t, `dsh-astra-r5-als-journal-${mode}-`)
    const hostDb = mode === 'hosted' ? new WorkflowDatabase(fxJ.directory, 'r5-als-jhost', { create: true }) : null
    const journal = mode === 'hosted'
      ? new SqliteFlowJournalStore({ workflowDatabase: hostDb })
      : new SqliteFlowJournalStore({ directory: fxJ.directory })
    try {
      let errOuterOwner = null
      let errOuterEvent = null
      let errCrossHostPut = null

      // Outer journal.setOwner() inside Promise continuation spawned from rejected journal.tx()
      assert.throws(
        () => journal.tx(() => Promise.resolve().then(() => {
          try {
            journal.setOwner('outer-scope', 'evil-owner', 99)
          } catch (err) {
            errOuterOwner = err
            throw err
          }
        })),
        { code: 'FLOW_ASYNC_TRANSACTION' },
      )

      // Outer journal.appendEvent() inside setTimeout continuation spawned from rejected journal.tx()
      assert.throws(
        () => journal.tx(() => new Promise(resolve => {
          setTimeout(() => {
            try {
              journal.appendEvent('ev-evil', 'outer-scope', 'test', { bad: true })
            } catch (err) {
              errOuterEvent = err
            }
            resolve()
          }, 10)
        })),
        { code: 'FLOW_ASYNC_TRANSACTION' },
      )

      if (hostDb) {
        // Cross-object: rejected journal.tx() spawning delayed hostDb.put() MUST ALSO be blocked!
        assert.throws(
          () => journal.tx(() => Promise.resolve().then(() => {
            try {
              hostDb.put('cross-host-evil', 'bad')
            } catch (err) {
              errCrossHostPut = err
              throw err
            }
          })),
          { code: 'FLOW_ASYNC_TRANSACTION' },
        )
      }

      await new Promise(resolve => setTimeout(resolve, 40))

      assert.equal(errOuterOwner?.code, 'FLOW_ASYNC_TRANSACTION', `${mode}: outer journal.setOwner after await must throw FLOW_ASYNC_TRANSACTION`)
      assert.equal(errOuterEvent?.code, 'FLOW_ASYNC_TRANSACTION', `${mode}: outer journal.appendEvent in timer must throw FLOW_ASYNC_TRANSACTION`)
      assert.equal(journal.getOwner('outer-scope'), undefined)
      assert.equal(journal.queryEntries('event', ['outer-scope']).rows.length, 0)
      if (hostDb) {
        assert.equal(errCrossHostPut?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        assert.equal(hostDb.info('cross-host-evil'), undefined)
      }

      // Subsequent normal sync tx still works
      journal.tx(() => journal.setOwner('valid-scope', 'ok-owner', 1))
      assert.equal(journal.getOwner('valid-scope')?.owner, 'ok-owner')
    } finally {
      journal.close()
      hostDb?.close()
    }
  }

  assert.deepEqual(unhandled, [], 'no unhandledRejection may be emitted')
})

// ---------------------------------------------------------------------------
// 9. [R5 P2 #12] Windows path aliases produce identical graph witness bindings
// ---------------------------------------------------------------------------
test('R5 P2 #12: graphWitnessBinding and TrackedGraphStore normalize Windows path aliases while keeping Linux case-sensitive', () => {
  const canonical = graphWitnessBinding('C:\\Store', 'C:\\Store\\Flow', 'dynamic-context.json', 'win32')
  const aliases = [
    ['c:\\store', 'c:\\store\\flow'],
    ['C:/Store', 'C:/Store/Flow'],
    ['\\\\?\\C:\\Store', '\\\\?\\C:\\Store\\Flow'],
    ['\\\\?\\c:\\store\\', '\\\\?\\C:\\STORE\\FLOW\\'],
  ]
  for (const [rootAlias, dirAlias] of aliases) {
    assert.equal(
      graphWitnessBinding(rootAlias, dirAlias, 'dynamic-context.json', 'win32'),
      canonical,
      `Windows alias (${rootAlias}, ${dirAlias}) must produce identical graph witness binding`,
    )
  }

  // Linux remains case-sensitive
  assert.notEqual(
    graphWitnessBinding('/Store', '/Store/Flow', 'dynamic-context.json', 'linux'),
    graphWitnessBinding('/store', '/store/flow', 'dynamic-context.json', 'linux'),
  )

  // End-to-end TrackedGraphStore validation across uppercase/lowercase Windows path aliases
  const shared = { graph: null, witness: null }
  const makeMemStore = fields => {
    const isWitness = fields.fileName === 'witness.json'
    const slot = isWitness ? 'witness' : 'graph'
    return {
      projectRoot: fields.projectRoot,
      directory: fields.directory,
      file: path.win32.join(fields.directory, fields.fileName),
      read() {
        const val = shared[slot] ? structuredClone(shared[slot]) : null
        if (val) fields.validator(val)
        return val
      },
      compareAndSwap(expected, update) {
        const prev = this.read()
        if ((prev?.revision ?? 0) !== expected) throw Object.assign(new Error('CAS_CONFLICT'), { code: 'CAS_CONFLICT' })
        const next = update(prev ? structuredClone(prev) : null)
        fields.validator(next)
        fields.updateValidator(prev, next)
        shared[slot] = structuredClone(next)
        return structuredClone(next)
      },
    }
  }

  const writerStore = new TrackedGraphStore(
    {
      projectRoot: 'C:\\Store',
      directory: 'C:\\Store\\Flow',
      fileName: 'dynamic-context.json',
      platform: 'win32',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    },
    makeMemStore,
  )
  const readerStore = new TrackedGraphStore(
    {
      projectRoot: 'c:\\store',
      directory: '\\\\?\\c:\\store\\flow',
      fileName: 'dynamic-context.json',
      platform: 'win32',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    },
    makeMemStore,
  )

  assert.equal(writerStore.binding, readerStore.binding)
  writerStore.compareAndSwap(0, () => ({ revision: 1, ok: true }))
  const inspected = readerStore.inspect()
  assert.equal(inspected.presence.state, 'READY', 'Windows case/extended path alias must validate witness cleanly')
  assert.deepEqual(readerStore.read(), { revision: 1, ok: true })
})

// ---------------------------------------------------------------------------
// 10. [R5 P2 #20] SQLite journal field lookup matches MemoryFlowJournalStore for array elements (parts.0)
// ---------------------------------------------------------------------------
test('R5 P2 #20: SqliteFlowJournalStore findInvocationByField and findLatestInvocationWithField match MemoryFlowJournalStore for array elements (parts.0), nested array paths, object numeric keys, hyphens, null, and undefined', t => {
  for (const mode of ['hosted', 'standalone']) {
    const fx = makeFixture(t, `dsh-astra-r5-jfield-${mode}-`)
    const hostDb = mode === 'hosted' ? new WorkflowDatabase(fx.directory, 'r5-jfield', { create: true }) : null
    const sqlite = mode === 'hosted'
      ? new SqliteFlowJournalStore({ workflowDatabase: hostDb })
      : new SqliteFlowJournalStore({ directory: fx.directory })
    const memory = new MemoryFlowJournalStore()

    const rows = [
      { id: 'inv-missing', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'done' },
      { id: 'inv-empty-arr', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'done', parts: [] },
      { id: 'inv-null-elem', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'done', parts: [null] },
      { id: 'inv-arr-str', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'done', parts: ['alpha', 'beta'] },
      { id: 'inv-arr-obj', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'done', parts: [{ tag: 'x', count: 0, flag: false }] },
      { id: 'inv-obj-zero', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'done', map: { '0': 'obj-zero' }, meta: { 'hyphen-key': 'hv' } },
    ]
    try {
      for (const row of rows) {
        sqlite.bindInvocation(row, { v: 1 })
        memory.bindInvocation(row, { v: 1 })
      }

      const queries = [
        ['parts.0', 'alpha', 'inv-arr-str'],
        ['parts.1', 'beta', 'inv-arr-str'],
        ['parts.0', null, 'inv-null-elem'],
        ['parts.0', undefined, 'inv-obj-zero'], // inv-obj-zero is latest without parts.0!
        ['parts.0.tag', 'x', 'inv-arr-obj'],
        ['parts.0.count', 0, 'inv-arr-obj'],
        ['parts.0.count', false, undefined],
        ['parts.0.flag', false, 'inv-arr-obj'],
        ['parts.0.flag', 0, undefined],
        ['map.0', 'obj-zero', 'inv-obj-zero'],
        ['meta.hyphen-key', 'hv', 'inv-obj-zero'],
      ]
      for (const [field, value, expectedId] of queries) {
        const memRes = memory.findInvocationByField('betweenUnits', 's1', field, value)
        const sqlRes = sqlite.findInvocationByField('betweenUnits', 's1', field, value)
        assert.equal(memRes?.id, expectedId, `Memory baseline mismatch for ${field}=${String(value)}`)
        assert.deepEqual(sqlRes, memRes, `${mode}: SQLite must match MemoryFlowJournalStore for ${field}=${String(value)}`)
      }

      // Verify when ONLY array-containing invocation exists, parts.0 === undefined returns undefined!
      const soloRow = { id: 'solo-arr', hook: 'onBlockage', scope: 'solo', profile: 'p1', status: 'done', parts: ['only'] }
      sqlite.bindInvocation(soloRow, { v: 1 })
      memory.bindInvocation(soloRow, { v: 1 })
      assert.equal(sqlite.findInvocationByField('onBlockage', 'solo', 'parts.0', undefined), undefined)
      assert.equal(memory.findInvocationByField('onBlockage', 'solo', 'parts.0', undefined), undefined)
      assert.equal(sqlite.findInvocationByField('onBlockage', 'solo', 'parts.0', 'only')?.id, 'solo-arr')

      // findLatestInvocationWithField parity
      for (const field of ['parts.0', 'parts.1', 'parts.0.tag', 'parts.0.count', 'parts.0.flag', 'map.0', 'meta.hyphen-key']) {
        const memLatest = memory.findLatestInvocationWithField('betweenUnits', 's1', field)
        const sqlLatest = sqlite.findLatestInvocationWithField('betweenUnits', 's1', field)
        assert.deepEqual(sqlLatest, memLatest, `${mode}: findLatestInvocationWithField must match for ${field}`)
      }
    } finally {
      sqlite.close()
      hostDb?.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 11. [R5 P2 #21] SQLite file cannot shadow a nonempty physical directory
// ---------------------------------------------------------------------------
test('R5 P2 #21: SQLite writeBytes, writeStored, and db.put reject shadowing a physical directory with EISDIR and physical regular file ancestors with ENOTDIR', async t => {
  const fx = makeFixture(t, 'dsh-astra-r5-phys-dir-')
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    const db = adapter._storage.db
    const blobs = adapter.blobs

    // Nonempty physical directory on disk
    const physDir = path.join(fx.directory, 'assets')
    fs.mkdirSync(physDir, { mode: 0o700 })
    const childFile = path.join(physDir, 'keep.txt')
    fs.writeFileSync(childFile, 'important-asset', { mode: 0o600 })

    assert.throws(() => blobs.writeBytes('assets', Buffer.from('shadow')), { code: 'EISDIR' })
    assert.throws(() => blobs.writeBytes('assets', Buffer.from('shadow'), { exclusive: true }), { code: 'EEXIST' })
    assert.throws(() => writeStored(physDir, Buffer.from('shadow')), { code: 'EISDIR' })
    assert.throws(() => db.put('assets', Buffer.from('shadow')), { code: 'EISDIR' })

    assert.equal(db.info('assets'), undefined, 'SQLite must NOT contain a file row shadowing physical directory')
    assert.equal(blobs.readText('assets/keep.txt'), 'important-asset')
    assert.equal(fs.readFileSync(childFile, 'utf8'), 'important-asset')

    // Physical regular file as ancestor -> ENOTDIR
    const physFile = path.join(fx.directory, 'plain-file')
    fs.writeFileSync(physFile, 'regular-content', { mode: 0o600 })

    assert.throws(() => blobs.writeBytes('plain-file/child.txt', Buffer.from('x')), { code: 'ENOTDIR' })
    assert.throws(() => writeStored(path.join(fx.directory, 'plain-file', 'child.txt'), Buffer.from('x')), { code: 'ENOTDIR' })
    assert.throws(() => db.put('plain-file/child.txt', Buffer.from('x')), { code: 'ENOTDIR' })
    assert.equal(fs.readFileSync(physFile, 'utf8'), 'regular-content')

    // Failed ENOTDIR against a SQLite-only file must NOT leak a stray physical directory on disk
    blobs.writeBytes('sql-only', Buffer.from('v1'))
    assert.throws(() => blobs.writeBytes('sql-only/child.txt', Buffer.from('nope')), { code: 'ENOTDIR' })
    assert.equal(fs.existsSync(path.join(fx.directory, 'sql-only')), false, 'failed ENOTDIR must not create stray physical dir')
    blobs.writeBytes('sql-only', Buffer.from('v2'))
    assert.equal(blobs.readText('sql-only'), 'v2')
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 12. [R5 P2 #22] Public blob key 'graph' never prevents creation of workflow ledger
// ---------------------------------------------------------------------------
test('R5 P2 #22: public blob key "graph" (and "graph/state") and physical file "graph" never block or interfere with workflow ledger creation, commits, or reads', async t => {
  // Subcase A: Public blob 'graph' written BEFORE openLedger() & first commit
  const fxA = makeFixture(t, 'dsh-astra-r5-ledger-before-')
  const adapterA = createDshStorageAdapter({
    projectRoot: fxA.projectRoot,
    storageRoot: fxA.storageRoot,
    directory: fxA.directory,
    storageFormat: 'sqlite',
  })
  try {
    adapterA.blobs.writeBytes('graph', Buffer.from('user-blob-named-graph'))
    assert.equal(adapterA.blobs.readText('graph'), 'user-blob-named-graph')

    const ledger = adapterA.openLedger({
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
      codec: null,
    })
    const c1 = ledger.compareAndSwap(0, () => ({ revision: 1, title: 'rev1' }))
    const c2 = ledger.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'rev2' }))
    assert.equal(c1.revision, 1)
    assert.equal(c2.revision, 2)
    assert.deepEqual(ledger.read(), { revision: 2, title: 'rev2' })
    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.equal(adapterA.blobs.readText('graph'), 'user-blob-named-graph')
  } finally {
    await adapterA.close()
  }

  // Subcase B: Ledger created FIRST, then public blobs 'graph' and 'graph/state' written & deleted
  const fxB = makeFixture(t, 'dsh-astra-r5-ledger-after-')
  const adapterB = createDshStorageAdapter({
    projectRoot: fxB.projectRoot,
    storageRoot: fxB.storageRoot,
    directory: fxB.directory,
    storageFormat: 'sqlite',
  })
  try {
    const ledger = adapterB.openLedger({
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
      codec: null,
    })
    ledger.compareAndSwap(0, () => ({ revision: 1, title: 'authentic-ledger' }))

    // Public blob 'graph' succeeds (no EISDIR) and is isolated from ledger
    adapterB.blobs.writeBytes('graph', Buffer.from('public-graph-file'))
    assert.equal(adapterB.blobs.readText('graph'), 'public-graph-file')
    assert.deepEqual(ledger.read(), { revision: 1, title: 'authentic-ledger' })

    // Public blobs must NOT see or touch internal .unitflow-ledger namespace
    assert.equal(adapterB.blobs.list('').includes('.unitflow-ledger'), false)
    assert.throws(() => adapterB.blobs.readBytes('.unitflow-ledger/state'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapterB.blobs.writeBytes('.unitflow-ledger/state', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

    // Deleting public blob 'graph' leaves ledger completely untouched, then writing 'graph/state' also stays isolated
    adapterB.blobs.delete('graph')
    assert.equal(adapterB.blobs.exists('graph'), false)
    adapterB.blobs.writeBytes('graph/state', Buffer.from('public-graph-state-blob'))
    assert.equal(adapterB.blobs.readText('graph/state'), 'public-graph-state-blob')
    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.deepEqual(ledger.read(), { revision: 1, title: 'authentic-ledger' })

    adapterB.blobs.delete('graph/state')
    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.deepEqual(ledger.read(), { revision: 1, title: 'authentic-ledger' })
  } finally {
    await adapterB.close()
  }

  // Subcase C: Physical file named 'graph' on disk before openLedger()
  const fxC = makeFixture(t, 'dsh-astra-r5-ledger-phys-')
  fs.writeFileSync(path.join(fxC.directory, 'graph'), 'physical-graph-file', { mode: 0o600 })
  const adapterC = createDshStorageAdapter({
    projectRoot: fxC.projectRoot,
    storageRoot: fxC.storageRoot,
    directory: fxC.directory,
    storageFormat: 'sqlite',
  })
  try {
    const ledger = adapterC.openLedger({
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
      codec: null,
    })
    ledger.compareAndSwap(0, () => ({ revision: 1, title: 'coexists-with-physical-graph' }))
    assert.deepEqual(ledger.read(), { revision: 1, title: 'coexists-with-physical-graph' })
    assert.equal(adapterC.blobs.readText('graph'), 'physical-graph-file')
  } finally {
    await adapterC.close()
  }

  // Subcase D: Pre-R5 persisted SQLite database with legacy 'graph/state' & 'graph/witness' reads and migrates seamlessly
  const fxLegacy = makeFixture(t, 'dsh-astra-r5-ledger-legacy-')
  const db = new WorkflowDatabase(fxLegacy.directory, 'r5-legacy-ledger', { create: true })
  try {
    const legacyFields = {
      projectRoot: fxLegacy.storageRoot,
      directory: fxLegacy.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    }
    const store = new TrackedGraphStore(
      legacyFields,
      fields => graphView(new FileGraphStore(fields), fields, db),
    )
    // Simulate a pre-R5 SQLite database that wrote directly to 'graph/state' and 'graph/witness'
    const doc1 = { revision: 1, title: 'pre-r5-v1' }
    const binding = store.binding
    store.compareAndSwap(0, () => doc1)
    // Manually relocate rows back to pre-R5 keys to simulate opening an older DB
    const stateBytes = db.read('.unitflow-ledger/state')
    const witnessBytes = db.read('.unitflow-ledger/witness')
    db.transaction(() => {
      db.remove('.unitflow-ledger/state')
      db.remove('.unitflow-ledger/witness')
      db.put('graph/state', stateBytes, { revision: 1 })
      db.put('graph/witness', witnessBytes)
    })
    assert.equal(db.info('.unitflow-ledger/state'), undefined)
    assert.ok(db.info('graph/state'))
    assert.ok(db.info('graph/witness'))

    // Fresh TrackedGraphStore over that legacy DB must read READY and migrate atomically on next CAS
    const reopened = new TrackedGraphStore(
      legacyFields,
      fields => graphView(new FileGraphStore(fields), fields, db),
    )
    assert.equal(reopened.binding, binding)
    assert.equal(reopened.inspect().presence.state, 'READY')
    assert.deepEqual(reopened.read(), doc1)

    const doc2 = reopened.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'post-r5-v2' }))
    assert.equal(doc2.revision, 2)
    assert.ok(db.info('.unitflow-ledger/state'))
    assert.ok(db.info('.unitflow-ledger/witness'))
    assert.equal(db.info('graph/state'), undefined, 'legacy graph/state must be cleaned on atomic migration')
    assert.equal(db.info('graph/witness'), undefined, 'legacy graph/witness must be cleaned on atomic migration')
    assert.deepEqual(reopened.read(), doc2)
  } finally {
    db.close()
  }
})
