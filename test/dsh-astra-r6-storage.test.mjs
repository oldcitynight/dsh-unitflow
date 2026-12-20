// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomBytes } from 'node:crypto'
import { Worker } from 'node:worker_threads'
import { DatabaseSync } from 'node:sqlite'
import { digest } from 'unitflow-core/graph'
import { MemoryFlowJournalStore } from 'unitflow-core/engine/workflow/memory-journal-store.mjs'
import { WorkflowDatabase, sha256 } from '../workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../workflow-backup.mjs'
import {
  graphView,
  isLegacyLedgerRow,
  isReservedPhysicalStorageKey,
  namesStored,
  storePathKey,
  unlinkStored,
  writeStored,
} from '../workflow-io.mjs'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { DshBlobStore } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import {
  artifactCurrentIdentity,
  artifactProof,
  readArtifactIdentity,
  realProjectPath,
} from '../artifacts.mjs'
import {
  TrackedGraphStore,
  graphWitnessBinding,
  legacyGraphWitnessBinding,
} from '../graph-presence.mjs'
import { FileGraphStore } from '../platform/store.mjs'
import { atomicPublishExclusive } from '../platform/fs.mjs'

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


function makeFixture(t, prefix = 'dsh-astra-r6-') {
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
// 1. [R6 #1] Post-rename directorySync EIO never deletes newly published backup segments
// ---------------------------------------------------------------------------
test('R6 #1: backup post-rename directorySync EIO never deletes newly published segments in capture() or compaction', { skip: process.platform === 'win32' ? 'Requires POSIX post-rename directory fsync EIO injection (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const fx = makeFixture(t, 'dsh-r6-backup-eio-')
  const binding = 'r6-backup-post-rename-eio'
  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  const recoveryDir = path.join(fx.directory, 'recovery')
  const manifestPath = path.join(recoveryDir, 'manifest.json')
  try {
    // Generation 1 (baseline)
    db.put('g1.bin', randomBytes(96 * 1024))
    const g1 = backupWorkflow(db)
    assert.ok(g1.generation)

    // Generation 2: inject EIO on directory fsync immediately AFTER manifest rename in capture()
    db.put('g2.bin', randomBytes(96 * 1024))
    const origRename = fs.renameSync
    const origFsync = fs.fsyncSync
    let manifestRenamed = false
    let injectedCaptureEio = false
    const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
      const res = origRename(from, to)
      if (path.resolve(String(to)) === manifestPath) manifestRenamed = true
      return res
    })
    const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
      if (manifestRenamed && !injectedCaptureEio) {
        injectedCaptureEio = true
        throw Object.assign(new Error('EIO: simulated post-rename directory sync failure'), { code: 'EIO' })
      }
      return origFsync(fd)
    })
    try {
      assert.throws(() => backupWorkflow(db), { code: 'EIO' })
    } finally {
      renameSpy.mock.restore()
      fsyncSpy.mock.restore()
    }
    assert.equal(injectedCaptureEio, true)

    // The newly published manifest is visible; EVERY segment it references MUST still exist and restore cleanly!
    const publishedAfterG2 = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content
    assert.equal(publishedAfterG2.generations.length, 2)
    const g2Id = publishedAfterG2.generations[0].id
    for (const obj of Object.values(publishedAfterG2.objects)) {
      assert.equal(fs.existsSync(path.join(recoveryDir, obj.part)), true, `published segment ${obj.part} must NOT be deleted`)
    }
    const restoreG2Dir = path.join(fx.base, 'restore-g2')
    fs.mkdirSync(restoreG2Dir, { mode: 0o700 })
    restoreWorkflow(recoveryDir, path.join(restoreG2Dir, 'workflow.sqlite'), g2Id)
    const restoredG2 = new WorkflowDatabase(restoreG2Dir, binding, { readOnly: true })
    try {
      assert.ok(restoredG2.info('g2.bin'))
      assert.ok(restoredG2.info('g1.bin'))
    } finally {
      restoredG2.close()
    }

    // Generation 3: remove g1.bin and g2.bin, write g3.bin so G3 drops G1's blocks and triggers compaction!
    // Inject EIO on directory fsync immediately AFTER the SECOND manifest rename (compaction publish).
    db.remove('g1.bin')
    db.put('g3.bin', randomBytes(96 * 1024))
    let renameCount = 0
    let armedCompactEio = false
    let injectedCompactEio = false
    const renameSpy2 = t.mock.method(fs, 'renameSync', (from, to) => {
      const res = origRename(from, to)
      if (path.resolve(String(to)) === manifestPath) {
        renameCount++
        if (renameCount >= 2) armedCompactEio = true
      }
      return res
    })
    const fsyncSpy2 = t.mock.method(fs, 'fsyncSync', fd => {
      if (armedCompactEio && !injectedCompactEio) {
        injectedCompactEio = true
        throw Object.assign(new Error('EIO: simulated post-compaction manifest sync failure'), { code: 'EIO' })
      }
      return origFsync(fd)
    })
    try {
      assert.throws(() => backupWorkflow(db), { code: 'EIO' })
    } finally {
      renameSpy2.mock.restore()
      fsyncSpy2.mock.restore()
    }
    assert.equal(injectedCompactEio, true, 'compaction publish post-rename EIO must have fired')

    const publishedAfterCompact = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content
    for (const obj of Object.values(publishedAfterCompact.objects)) {
      assert.equal(fs.existsSync(path.join(recoveryDir, obj.part)), true, `compacted segment ${obj.part} must NOT be deleted`)
    }
    for (const gen of publishedAfterCompact.generations) {
      const dest = path.join(fx.base, `restore-compact-${gen.id}`)
      fs.mkdirSync(dest, { mode: 0o700 })
      restoreWorkflow(recoveryDir, path.join(dest, 'workflow.sqlite'), gen.id)
      const check = new WorkflowDatabase(dest, binding, { readOnly: true })
      try {
        assert.equal(check.q('PRAGMA integrity_check').get().integrity_check, 'ok')
      } finally {
        check.close()
      }
    }
  } finally {
    db.close()
  }
})

// ---------------------------------------------------------------------------
// 2. [R6 #6 + Pi R3 #6 + OpenCode R4 #7] Backup rotation preserves healthy G1 over broken G2 & never evicts on transient EIO
// ---------------------------------------------------------------------------
test('R6 #6 & OpenCode R4 #7: backup never evicts healthy G1 while retaining G2 with missing/corrupted media, and rethrows transient EIO without eviction', t => {
  const fx = makeFixture(t, 'dsh-r6-backup-pins-')
  const binding = 'r6-backup-retained-pins'
  const recoveryDir = path.join(fx.directory, 'recovery')
  const manifestPath = path.join(recoveryDir, 'manifest.json')
  const media = Buffer.alloc(6144, 0x62)
  const mediaSha = sha256(media)
  const mediaSrc = path.join(fx.base, 'media-g2.bin')
  fs.writeFileSync(mediaSrc, media)
  const mediaPayload = 'data:image/png;base64,' + media.toString('base64')
  const pinPath = path.join(fx.directory, 'media-pins', mediaSha)

  const db = new WorkflowDatabase(fx.directory, binding, { create: true, mediaLookup: () => mediaSrc })
  try {
    // G1: healthy baseline (no media pins)
    db.put('state', 'healthy-g1')
    const g1 = backupWorkflow(db)

    // G2: references media pin
    db.put('photo', mediaPayload)
    db.put('state', 'media-g2')
    const g2 = backupWorkflow(db)
    assert.equal(fs.existsSync(pinPath), true)

    // Remove last live reference in DB for G3
    db.remove('photo')
    db.put('state', 'clean-g3')

    // Subcase A [OpenCode R4 #7]: Transient EIO during prior-generation pin verification MUST propagate EIO
    // and MUST NOT drop G2 or mutate manifest.json!
    const manifestBeforeEio = fs.readFileSync(manifestPath, 'utf8')
    const origReadFile = fs.readFileSync
    let injectedPinEio = false
    const readFileSpy = t.mock.method(fs, 'readFileSync', (target, ...rest) => {
      if (typeof target === 'number' && !injectedPinEio) {
        injectedPinEio = true
        throw Object.assign(new Error('EIO: transient pin read error'), { code: 'EIO' })
      }
      return origReadFile(target, ...rest)
    })
    try {
      assert.throws(() => backupWorkflow(db), { code: 'EIO' })
    } finally {
      readFileSpy.mock.restore()
    }
    assert.equal(injectedPinEio, true)
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), manifestBeforeEio, 'transient EIO must not mutate manifest or drop G2')

    // Subcase B [OpenCode R4 #7]: Transient EIO during prior-generation block verification MUST propagate EIO
    // (NOT WORKFLOW_BACKUP_BLOCK_CHANGED) and leave manifest untouched!
    const origReadSync = fs.readSync
    let readSyncCalls = 0
    let injectedBlockEio = false
    const readSyncSpy = t.mock.method(fs, 'readSync', (fd, ...rest) => {
      readSyncCalls++
      // Trigger after initial snapshot reads when reading backup segment blocks
      if (readSyncCalls > 4 && !injectedBlockEio) {
        injectedBlockEio = true
        throw Object.assign(new Error('EIO: transient block read error'), { code: 'EIO' })
      }
      return origReadSync(fd, ...rest)
    })
    try {
      assert.throws(() => backupWorkflow(db), { code: 'EIO' })
    } finally {
      readSyncSpy.mock.restore()
    }
    assert.equal(injectedBlockEio, true)
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), manifestBeforeEio, 'transient block EIO must not mutate manifest')

    // Subcase C: Corrupted/symlinked pin on prior G2 fails closed before publishing (G1 NOT evicted)
    fs.writeFileSync(pinPath, Buffer.alloc(media.length, 0xaa), { mode: 0o600 })
    assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_PIN_CHANGED' })
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), manifestBeforeEio)

    // Subcase D [R6 #6 & Pi R3 #6]: Delete physical pin referenced ONLY by G2, then capture G3!
    // Must NEVER evict healthy G1 while retaining broken G2!
    fs.unlinkSync(pinPath)
    const g3 = backupWorkflow(db)
    const afterG3 = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content
    const retainedIds = afterG3.generations.map(gen => gen.id)
    assert.deepEqual(retainedIds, [g3.generation, g1.generation], 'must retain [G3, G1] and drop unrestorable G2 instead of evicting healthy G1')
    assert.equal(retainedIds.includes(g2.generation), false)

    // Both G1 and G3 MUST restore 100% cleanly with zero ENOENT!
    for (const [id, expectedState] of [[g1.generation, 'healthy-g1'], [g3.generation, 'clean-g3']]) {
      const destDir = path.join(fx.base, `restore-${expectedState}`)
      fs.mkdirSync(destDir, { mode: 0o700 })
      restoreWorkflow(recoveryDir, path.join(destDir, 'workflow.sqlite'), id)
      const opened = new WorkflowDatabase(destDir, binding, { readOnly: true })
      try {
        assert.equal(opened.read('state').toString('utf8'), expectedState)
      } finally {
        opened.close()
      }
    }
  } finally {
    db.close()
  }
})

// ---------------------------------------------------------------------------
// 3. [R6 #2 + R6 #9 + Pi R3 #1/#2] Files-mode blobs.tx() isolation, pre-mutation journaling, & file->dir rollback
// ---------------------------------------------------------------------------
test('R6 #2, R6 #9 & Pi R3 #1/#2: files-mode blobs.tx() isolates concurrent stores, rolls back after post-rename EIO, and restores file->dir morph cleanly', async t => {
  const fx = makeFixture(t, 'dsh-r6-files-tx-')
  const storeA = new DshBlobStore({ directory: fx.directory })
  const storeB = new DshBlobStore({ directory: fx.directory })

  // .blobs-tx.lock is reserved and hidden from public blobs API
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx.lock'), true)
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx.lock.owner'), true)
  assert.throws(() => storeA.writeBytes('.blobs-tx.lock', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

  // Seed initial state
  storeA.writeBytes('shared.txt', Buffer.from('before'))
  assert.equal(storeA.list('').includes('.blobs-tx.lock'), false)

  // Subcase A [R6 #2 & Pi R3 #2 same-thread two instances]: B cannot read uncommitted state or interleave a write
  assert.throws(
    () => storeA.tx(() => {
      storeA.writeBytes('shared.txt', Buffer.from('A-uncommitted'))
      assert.equal(storeA.readText('shared.txt'), 'A-uncommitted')
      assert.throws(() => storeB.readText('shared.txt'), { code: 'EBUSY' }, 'storeB must not dirty-read A uncommitted bytes')
      assert.throws(() => storeB.writeBytes('shared.txt', Buffer.from('second-committed')), { code: 'EBUSY' }, 'storeB must not interleave write during A tx')
      assert.throws(() => storeB.delete('shared.txt'), { code: 'EBUSY' })
      throw new Error('abort-A')
    }),
    /abort-A/,
  )
  assert.equal(storeB.readText('shared.txt'), 'before')

  // Subcase B [R6 #2 & Pi R3 #2 cross-thread Workers]: Worker B blocks until Worker A rolls back, never reads uncommitted,
  // and Worker B's subsequent commit is NEVER clobbered by Worker A's rollback!
  const blobStoreUrl = new URL('../adapter/blob-store.mjs', import.meta.url).href
  const sab = new SharedArrayBuffer(16)
  const ctrl = new Int32Array(sab)
  const workerA = new Worker(
    `
      import { workerData, parentPort } from 'node:worker_threads'
      import { DshBlobStore } from ${JSON.stringify(blobStoreUrl)}
      const ctrl = new Int32Array(workerData.sab)
      const store = new DshBlobStore({ directory: workerData.dir })
      let aborted = false
      try {
        store.tx(() => {
          store.writeBytes('shared.txt', Buffer.from('A-worker-uncommitted'))
          Atomics.store(ctrl, 0, 1)
          Atomics.notify(ctrl, 0, 1)
          Atomics.wait(ctrl, 1, 0, 140)
          throw new Error('worker-A-abort')
        })
      } catch (err) {
        aborted = /worker-A-abort/.test(err.message)
      }
      parentPort.postMessage({ aborted })
    `,
    { eval: true, workerData: { dir: fx.directory, sab } },
  )
  const workerB = new Worker(
    `
      import { workerData, parentPort } from 'node:worker_threads'
      import { DshBlobStore } from ${JSON.stringify(blobStoreUrl)}
      const ctrl = new Int32Array(workerData.sab)
      Atomics.wait(ctrl, 0, 0, 5000)
      const store = new DshBlobStore({ directory: workerData.dir })
      const observedBeforeWrite = store.readText('shared.txt')
      store.writeBytes('shared.txt', Buffer.from('second-committed'))
      const observedAfterWrite = store.readText('shared.txt')
      parentPort.postMessage({ observedBeforeWrite, observedAfterWrite })
    `,
    { eval: true, workerData: { dir: fx.directory, sab } },
  )
  const waitMsg = w => new Promise((resolve, reject) => {
    w.once('message', resolve)
    w.once('error', reject)
  })
  const [resA, resB] = await Promise.all([waitMsg(workerA), waitMsg(workerB)])
  await Promise.all([workerA.terminate(), workerB.terminate()])
  assert.equal(resA.aborted, true)
  assert.equal(resB.observedBeforeWrite, 'before', 'Worker B must NEVER observe A uncommitted value')
  assert.equal(resB.observedAfterWrite, 'second-committed')
  assert.equal(storeA.readText('shared.txt'), 'second-committed', 'Worker B committed value must survive A rollback')

  // Subcase C [R6 #9]: Post-rename directorySync EIO still rolls back key to pre-transaction bytes & mode
  // (POSIX directory fsync path; Windows uses MoveFileExW MOVEFILE_WRITE_THROUGH).
  if (process.platform !== 'win32') {
    const keyPath = path.join(fx.directory, 'eio-target.txt')
    fs.writeFileSync(keyPath, 'before-eio', { mode: 0o640 })
    fs.chmodSync(keyPath, 0o640)
    const origRename = fs.renameSync
    const origFsync = fs.fsyncSync
    let renamedTarget = false
    let injectedEio = false
    const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
      const res = origRename(from, to)
      if (path.resolve(String(to)) === keyPath) renamedTarget = true
      return res
    })
    const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
      if (renamedTarget && !injectedEio) {
        injectedEio = true
        throw Object.assign(new Error('EIO: post-rename dir sync failed'), { code: 'EIO' })
      }
      return origFsync(fd)
    })
    try {
      assert.throws(
        () => storeA.tx(() => {
          storeA.writeBytes('eio-target.txt', Buffer.from('after-error'))
        }),
        { code: 'EIO' },
      )
    } finally {
      renameSpy.mock.restore()
      fsyncSpy.mock.restore()
    }
    assert.equal(injectedEio, true)
    assert.equal(storeA.readText('eio-target.txt'), 'before-eio', 'rollback MUST restore original bytes after post-rename EIO')
    assert.equal(fs.statSync(keyPath).mode & 0o777, 0o640)
  }

  // Subcase D [Pi R3 #1]: Start with file 'a' = 'original', delete 'a', write 'a/b', abort -> 'a' restored without EISDIR!
  const aPath = path.join(fx.directory, 'a')
  fs.writeFileSync(aPath, 'original', { mode: 0o640 })
  fs.chmodSync(aPath, 0o640)
  assert.throws(
    () => storeA.tx(() => {
      storeA.delete('a')
      storeA.writeBytes('a/b', Buffer.from('nested-child'))
      assert.equal(storeA.readText('a/b'), 'nested-child')
      throw new Error('abort-file-to-dir')
    }),
    /abort-file-to-dir/,
    'rollback must not throw EISDIR or mask original abort exception',
  )
  assert.equal(fs.lstatSync(aPath).isFile(), true, "'a' must be restored as regular file")
  assert.equal(storeA.readText('a'), 'original')
  if (process.platform !== 'win32') assert.equal(fs.statSync(aPath).mode & 0o777, 0o640)
  assert.equal(storeA.exists('a/b'), false)
})

// ---------------------------------------------------------------------------
// 4. [R6 #3] artifacts.mjs & evidence port respect durable SQLite tombstones
// ---------------------------------------------------------------------------
test('R6 #3: artifacts.mjs and evidence port reject durably tombstoned artifacts even when physical file survives EBUSY', async t => {
  const fx = makeFixture(t, 'dsh-r6-artifacts-tombstone-')
  let adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    const content = Buffer.from('evidence-payload-v1\n')
    const expectedSha = sha256(content)
    const filePath = path.join(fx.directory, 'deliverable.txt')
    fs.writeFileSync(filePath, content, { mode: 0o600 })
    adapter._storage.db.put('deliverable.txt', content, { publicBlob: true })

    const ref = { kind: 'artifact', ref: 'deliverable.txt', sha256: expectedSha }
    assert.equal(adapter.evidence.current('ledger', ref).status, 'UNCHANGED')
    assert.equal(adapter.evidence.verify('ledger', ref).sha256, expectedSha)

    // Simulate EBUSY during physical unlink on delete
    const origUnlink = fs.unlinkSync
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === filePath) {
        throw Object.assign(new Error('EBUSY: locked'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      adapter.blobs.delete('deliverable.txt')
    } finally {
      unlinkSpy.mock.restore()
    }

    assert.equal(fs.existsSync(filePath), true, 'physical file must still remain on disk due to EBUSY')
    assert.equal(adapter.blobs.exists('deliverable.txt'), false)

    const assertEvidenceMissing = activeAdapter => {
      const current = activeAdapter.evidence.current('ledger', ref)
      assert.equal(current.status, 'MISSING', 'evidence.current() must return MISSING for tombstoned artifact')
      assert.equal(current.currentSha256, null)
      assert.throws(
        () => activeAdapter.evidence.verify('ledger', ref),
        { code: 'ENOENT' },
        'evidence.verify() must throw ENOENT for tombstoned artifact',
      )
      assert.throws(
        () => readArtifactIdentity(fx.directory, { kind: 'artifact', ref: filePath }),
        { code: 'ENOENT' },
      )
      assert.throws(
        () => artifactProof(fx.directory, { kind: 'artifact', ref: filePath, sha256: expectedSha }),
        { code: 'ENOENT' },
      )
      assert.equal(
        artifactCurrentIdentity(fx.directory, { kind: 'artifact', ref: filePath, sha256: expectedSha }).status,
        'MISSING',
      )
      assert.throws(
        () => realProjectPath(fx.directory, filePath, { directory: false }),
        { code: 'ENOENT' },
      )
    }

    assertEvidenceMissing(adapter)

    // Reopen fresh adapter while physical shadow still sits on disk -> STILL reports MISSING / ENOENT!
    await adapter.close()
    adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
    })
    assertEvidenceMissing(adapter)
  } finally {
    if (adapter) await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 5. [R6 #4 & R6 #5] Kernel-atomic non-replacing exclusive publish (Tier 2 renameat2 + Tier 3 fail-closed)
// ---------------------------------------------------------------------------
test('R6 #4 & R6 #5: atomicPublishExclusive uses kernel-atomic renameat2(RENAME_NOREPLACE) under linkSync ENOTSUP, blocks independent wx racers, exposes zero partial restore bytes, and fails closed on Tier 3', t => {
  const fx = makeFixture(t, 'dsh-r6-atomic-excl-')

  // Part A [R6 #4]: Exclusive blob write under linkSync ENOTSUP rejects an independently wx-created file without overwriting it!
  const blobs = new DshBlobStore({ directory: fx.directory })
  const key = 'raced-excl.txt'
  const fullPath = path.join(fx.directory, key)
  const origLink = fs.linkSync
  const origLstat = fs.lstatSync
  const origRename = fs.renameSync
  let racerCreated = false
  let usedReplaceRename = false

  const linkSpyA = t.mock.method(fs, 'linkSync', (src, dst) => {
    if (path.resolve(String(dst)) === fullPath) {
      throw Object.assign(new Error('ENOTSUP: hard links disabled'), { code: 'ENOTSUP' })
    }
    return origLink(src, dst)
  })
  const lstatSpyA = t.mock.method(fs, 'lstatSync', (target, opts) => {
    const res = origLstat(target, opts)
    // Right after the adapter's absence check INSIDE the publish lease, an independent editor
    // creates fullPath via O_CREAT|O_EXCL without holding any UnitFlow lock!
    if (!racerCreated && path.resolve(String(target)) === fullPath && res === undefined) {
      const hasTemp = fs.readdirSync(fx.directory).some(name => name.startsWith('.tmp-'))
      if (hasTemp) {
        racerCreated = true
        const fd = fs.openSync(fullPath, 'wx', 0o600)
        try { fs.writeFileSync(fd, 'from-editor') } finally { fs.closeSync(fd) }
      }
    }
    return res
  })
  const renameSpyA = t.mock.method(fs, 'renameSync', (from, to) => {
    if (path.resolve(String(to)) === fullPath) usedReplaceRename = true
    return origRename(from, to)
  })
  try {
    assert.throws(
      () => blobs.writeBytes(key, Buffer.from('from-adapter'), { exclusive: true }),
      { code: 'EEXIST' },
      'kernel-atomic renameat2(RENAME_NOREPLACE) must reject independently wx-created destination with EEXIST',
    )
  } finally {
    linkSpyA.mock.restore()
    lstatSpyA.mock.restore()
    renameSpyA.mock.restore()
  }
  assert.equal(racerCreated, true)
  assert.equal(usedReplaceRename, false, 'exclusive write must NEVER fall back to replace-existing fs.renameSync')
  assert.equal(fs.readFileSync(fullPath, 'utf8'), 'from-editor', 'independent wx creator bytes must remain untouched')
  assert.equal(fs.readdirSync(fx.directory).some(name => name.startsWith('.tmp-')), false, 'temp file must be cleaned up')

  // Part B [R6 #5]: restoreWorkflow under linkSync ENOTSUP publishes a 220KB+ DB atomically via renameat2
  // with ZERO direct open/write on destination (never exposing a 0-byte or partial DB)!
  const srcDir = path.join(fx.base, 'restore-src')
  const dstDir = path.join(fx.base, 'restore-dst')
  fs.mkdirSync(srcDir, { mode: 0o700 })
  fs.mkdirSync(dstDir, { mode: 0o700 })
  const binding = 'r6-atomic-restore'
  const db = new WorkflowDatabase(srcDir, binding, { create: true })
  let genId
  try {
    db.put('large.bin', randomBytes(220 * 1024))
    genId = backupWorkflow(db).generation
  } finally {
    db.close()
  }
  const destFile = path.join(dstDir, 'workflow.sqlite')
  const origOpen = fs.openSync
  let openedDestDirectly = false
  let sawPartialDest = false
  const linkSpyB = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(new Error('ENOTSUP: no hard links'), { code: 'ENOTSUP' })
  })
  const openSpyB = t.mock.method(fs, 'openSync', (target, flags, ...rest) => {
    if (typeof target === 'string' && path.resolve(target) === destFile) {
      openedDestDirectly = true
    }
    const st = origLstat(destFile, { throwIfNoEntry: false })
    if (st && st.size === 0) sawPartialDest = true
    return origOpen(target, flags, ...rest)
  })
  try {
    restoreWorkflow(path.join(srcDir, 'recovery'), destFile, genId)
  } finally {
    linkSpyB.mock.restore()
    openSpyB.mock.restore()
  }
  assert.equal(openedDestDirectly, false, 'restoreWorkflow fallback must NEVER open destination directly for byte-by-byte copy')
  assert.equal(sawPartialDest, false, 'restoreWorkflow must NEVER expose a 0-byte destination')
  const destStat = fs.lstatSync(destFile)
  assert.equal(destStat.nlink, 1)
  assert.ok(destStat.size >= 220 * 1024)
  const restored = new WorkflowDatabase(dstDir, binding, { readOnly: true })
  try {
    assert.equal(restored.q('PRAGMA integrity_check').get().integrity_check, 'ok')
    assert.equal(restored.read('large.bin').length, 220 * 1024)
  } finally {
    restored.close()
  }

  // Part C [Tier 3 fail-closed]: When BOTH linkSync AND renameNoReplace are unsupported -> ENOTSUP, staged removed, no dest!
  const tier3Dir = path.join(fx.base, 'tier3')
  fs.mkdirSync(tier3Dir, { mode: 0o700 })
  const staged = path.join(tier3Dir, '.staged-t3')
  const tier3Dest = path.join(tier3Dir, 'target.bin')
  fs.writeFileSync(staged, 'must-not-publish', { mode: 0o600 })
  assert.throws(
    () => atomicPublishExclusive(staged, tier3Dest, {
      link: () => { throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' }) },
      renameNoReplace: () => { throw Object.assign(new Error('ENOSYS'), { code: 'ENOSYS' }) },
    }),
    { code: 'ENOTSUP' },
  )
  assert.equal(fs.existsSync(staged), false, 'Tier 3 fail-closed must remove staged temp file')
  assert.equal(fs.existsSync(tier3Dest), false, 'Tier 3 fail-closed must NEVER create destination')
})

// ---------------------------------------------------------------------------
// 6. [R6 #10] Aborted SQLite blob tx creates ZERO physical parent directories
// ---------------------------------------------------------------------------
test('R6 #10: aborted SQLite blob tx leaves zero physical parent dirs blocking subsequent writes, and virtual nested blobs work end-to-end', async t => {
  const fx = makeFixture(t, 'dsh-r6-sqlite-nodir-')
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    const blobs = adapter.blobs
    assert.throws(
      () => blobs.tx(() => {
        blobs.writeBytes('scratch/part', Buffer.from('transient'))
        assert.equal(fs.existsSync(path.join(fx.directory, 'scratch')), false, 'SQLite mode must not create physical parent dir')
        throw new Error('abort-scratch')
      }),
      /abort-scratch/,
    )
    assert.equal(fs.existsSync(path.join(fx.directory, 'scratch')), false)
    assert.equal(blobs.exists('scratch'), false)
    assert.equal(blobs.stat('scratch'), null)

    // Subsequent write to 'scratch' itself MUST succeed (no EISDIR!)
    blobs.writeBytes('scratch', Buffer.from('now-a-blob'))
    assert.equal(blobs.readText('scratch'), 'now-a-blob')

    // Committed nested virtual blob works cleanly across blobs, namesStored, and evidence without physical parent dir!
    const nestedBytes = Buffer.from('virtual-nested-evidence\n')
    const written = blobs.writeBytes('virtual/deep/report.txt', nestedBytes)
    assert.equal(fs.existsSync(path.join(fx.directory, 'virtual')), false)
    assert.equal(blobs.readText('virtual/deep/report.txt'), 'virtual-nested-evidence\n')
    assert.deepEqual(blobs.list('virtual'), ['deep'])
    assert.deepEqual(namesStored(path.join(fx.directory, 'virtual', 'deep')), ['report.txt'])
    const proof = adapter.evidence.verify('ledger', {
      kind: 'artifact',
      ref: 'virtual/deep/report.txt',
      sha256: written.sha256,
    })
    assert.equal(proof.sha256, written.sha256)
    assert.equal(
      adapter.evidence.current('ledger', {
        kind: 'artifact',
        ref: 'virtual/deep/report.txt',
        sha256: written.sha256,
      }).status,
      'UNCHANGED',
    )
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 7. [R6 #11 + Pi R3 #5] Nested savepoint ancestor async-tx fence & tx.db.createTagStore() fence
// ---------------------------------------------------------------------------
test('R6 #11 & Pi R3 #5: nested savepoint deferred writes are blocked by outer async rejection AND tx.db.createTagStore() is strictly fenced', async t => {
  const fx = makeFixture(t, 'dsh-r6-async-fence-')
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  // Part A [R6 #11 WorkflowDatabase]: Inner savepoint succeeds & queues write; outer returns Promise -> deferred write blocked!
  const db = new WorkflowDatabase(fx.directory, 'r6-async-fence', { create: true })
  try {
    let deferredDbErr = null
    assert.throws(
      () => db.transaction(() => {
        let pending = null
        db.transaction(() => {
          pending = Promise.resolve().then(() => {
            try {
              db.put('escaped-from-savepoint.txt', Buffer.from('should-fail'))
            } catch (err) {
              deferredDbErr = err
            }
          })
        })
        return pending
      }),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )
    await new Promise(resolve => setTimeout(resolve, 25))
    assert.equal(deferredDbErr?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    assert.equal(db.info('escaped-from-savepoint.txt'), undefined)

    // Part B [Pi R3 #5]: tx.db.createTagStore() AND tag.db are fenced after async rejection AND after normal tx close!
    db.db.exec('CREATE TABLE IF NOT EXISTS tag_fence_probe(v TEXT)')
    let leakedTag = null
    let tagAsyncErr = null
    let tagDbAsyncErr = null
    assert.throws(
      () => db.transaction(tx => {
        leakedTag = tx.db.createTagStore()
        return Promise.resolve().then(() => {
          try {
            leakedTag.run`INSERT INTO tag_fence_probe(v) VALUES (${'after abort'})`
          } catch (err) {
            tagAsyncErr = err
          }
          try {
            leakedTag.db.exec("INSERT INTO tag_fence_probe(v) VALUES ('via tag.db')")
          } catch (err) {
            tagDbAsyncErr = err
          }
        })
      }),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )
    await new Promise(resolve => setTimeout(resolve, 25))
    assert.equal(tagAsyncErr?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    assert.equal(tagDbAsyncErr?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    assert.throws(
      () => leakedTag.run`INSERT INTO tag_fence_probe(v) VALUES (${'outside'})`,
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )
    assert.throws(
      () => leakedTag.all`SELECT v FROM tag_fence_probe`,
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )
    assert.throws(
      () => leakedTag.get`SELECT v FROM tag_fence_probe`,
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )
    assert.throws(
      () => leakedTag.iterate`SELECT v FROM tag_fence_probe`,
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )
    assert.deepEqual(db.q('SELECT v FROM tag_fence_probe').all(), [])

    // Also verify tag store captured inside a normal committed tx is fenced with WORKFLOW_STORAGE_TRANSACTION_CLOSED after tx ends!
    let closedTag = null
    db.transaction(tx => {
      closedTag = tx.db.createTagStore()
      closedTag.run`INSERT INTO tag_fence_probe(v) VALUES (${'inside-ok'})`
    })
    assert.throws(
      () => closedTag.run`INSERT INTO tag_fence_probe(v) VALUES (${'after-close'})`,
      { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' },
    )
    assert.deepEqual(db.q('SELECT v FROM tag_fence_probe').all().map(r => r.v), ['inside-ok'])

    // Part C [R6 #11 Hosted + Standalone SqliteFlowJournalStore]: inner savepoint queues write, outer returns Promise -> blocked!
    const hostedJournal = new SqliteFlowJournalStore({ workflowDatabase: db })
    const standaloneDir = path.join(fx.base, 'standalone-journal')
    const standaloneJournal = new SqliteFlowJournalStore({ directory: standaloneDir })
    try {
      for (const [label, journal] of [['hosted', hostedJournal], ['standalone', standaloneJournal]]) {
        let deferredJournalErr = null
        assert.throws(
          () => journal.tx(() => {
            let pending = null
            journal.tx(() => {
              pending = Promise.resolve().then(() => {
                try {
                  journal.setOwner(`escaped-${label}`, 'bad-owner', 1)
                } catch (err) {
                  deferredJournalErr = err
                }
              })
            })
            return pending
          }),
          { code: 'FLOW_ASYNC_TRANSACTION' },
        )
        await new Promise(resolve => setTimeout(resolve, 25))
        assert.equal(deferredJournalErr?.code, 'FLOW_ASYNC_TRANSACTION', `${label}: deferred savepoint write must fail FLOW_ASYNC_TRANSACTION`)
        assert.equal(journal.getOwner(`escaped-${label}`), undefined, `${label}: deferred write must never commit`)
      }
    } finally {
      hostedJournal.close()
      standaloneJournal.close()
    }
  } finally {
    db.close()
  }
  assert.deepEqual(unhandled, [], 'zero unhandledRejection may be emitted')
})

// ---------------------------------------------------------------------------
// 8. [R6 #12 + Pi R3 #3/#4] Explicit SQLite files.origin column + files-mode ledger protection
// ---------------------------------------------------------------------------
test('R6 #12 & Pi R3 #3/#4: explicit SQLite files.origin isolates public graph/state from ledgers, auto-migrates/hides legacy ledgers, and protects files-mode ledgers', async t => {
  // Part A [R6 #12]: Identical bytes in named ledger second.json + public 'graph/state' never disable default ledger!
  const fxA = makeFixture(t, 'dsh-r6-origin-a-')
  const adapterA = createDshStorageAdapter({
    projectRoot: fxA.projectRoot,
    storageRoot: fxA.storageRoot,
    directory: fxA.directory,
    storageFormat: 'sqlite',
  })
  try {
    const db = adapterA._storage.db
    const defaultLedger = adapterA.openLedger({ codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate })
    const secondLedger = adapterA.openLedger({ fileName: 'second.json', codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate })

    assert.equal(defaultLedger.inspect().presence.state, 'NEVER_CREATED')
    const doc = { revision: 1, label: 'shared-bytes-doc' }
    secondLedger.compareAndSwap(0, () => doc)
    const exactBytes = Buffer.from(JSON.stringify(doc) + '\n')

    // Write IDENTICAL bytes to public blob key 'graph/state'
    adapterA.blobs.writeBytes('graph/state', exactBytes)
    assert.equal(db.info('graph/state').origin, 'public')
    assert.equal(db.info('.unitflow-ledger/by-name/f-second.json/state').origin, 'ledger')
    assert.equal(isLegacyLedgerRow(db, 'graph/state'), false)
    assert.equal(isLegacyLedgerRow(db, '.unitflow-ledger/by-name/f-second.json/state'), true)

    // Untouched default ledger MUST remain NEVER_CREATED (never COMMIT_WITNESS_MISSING / GRAPH_RECOVERY_REQUIRED!)
    assert.equal(defaultLedger.inspect().presence.state, 'NEVER_CREATED')
    assert.equal(defaultLedger.read(), null)
    assert.deepEqual(secondLedger.read(), doc)

    // Plain artifact bytes at public 'graph/state' also report isLegacyLedgerRow === false
    adapterA.blobs.writeBytes('graph/state', Buffer.from('plain artifact bytes'))
    assert.equal(isLegacyLedgerRow(db, 'graph/state'), false)
  } finally {
    await adapterA.close()
  }

  // Part B [Pi R3 #4]: Legacy SQLite ledger is hidden from public blobs & auto-migrated without exposure
  const fxB = makeFixture(t, 'dsh-r6-origin-b-')
  const bindingB = 'r6-legacy-origin-upgrade'
  const dbSetup = new WorkflowDatabase(fxB.directory, bindingB, { create: true })
  const legacyDoc = { revision: 1, title: 'legacy-ready-doc' }
  try {
    const legacyFields = {
      projectRoot: fxB.storageRoot,
      directory: fxB.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    }
    const store = new TrackedGraphStore(legacyFields, fields => graphView(new FileGraphStore(fields), fields, dbSetup))
    store.compareAndSwap(0, () => legacyDoc)
    const stateBytes = dbSetup.read('.unitflow-ledger/state')
    const witnessBytes = dbSetup.read('.unitflow-ledger/witness')
    dbSetup.transaction(() => {
      dbSetup.remove('.unitflow-ledger/state')
      dbSetup.remove('.unitflow-ledger/witness')
      dbSetup.put('graph/state', stateBytes, { revision: 1 })
      dbSetup.put('graph/witness', witnessBytes)
    })

    // Subcase B1 (hot in-memory legacy rows before reopen or CAS):
    // Hidden from public blobs API AND public write to 'graph/state' atomically migrates ledger first!
    const blobsHot = new DshBlobStore({ directory: fxB.directory }, dbSetup)
    assert.equal(dbSetup.info('graph/state').origin, 'legacy_ledger')
    assert.equal(isLegacyLedgerRow(dbSetup, 'graph/state'), true)
    assert.deepEqual(blobsHot.list('graph'), [], 'legacy ledger rows must NOT appear in blobs.list("graph")')
    assert.equal(blobsHot.exists('graph/state'), false)
    assert.equal(blobsHot.exists('graph'), false)
    assert.equal(blobsHot.stat('graph/state'), null)
    assert.throws(() => blobsHot.readBytes('graph/state'), { code: 'ENOENT' })
    blobsHot.delete('graph/state') // must be no-op for legacy_ledger row
    assert.equal(store.inspect().presence.state, 'READY')

    // Writing public 'graph/state' migrates legacy ledger cleanly and keeps ledger READY!
    blobsHot.writeBytes('graph/state', Buffer.from('public-user-data'))
    assert.equal(blobsHot.readText('graph/state'), 'public-user-data')
    assert.equal(dbSetup.info('graph/state').origin, 'public')
    assert.equal(dbSetup.info('.unitflow-ledger/state').origin, 'ledger')
    assert.equal(store.inspect().presence.state, 'READY')
    assert.deepEqual(store.read(), legacyDoc)

    // Subcase B2 (pre-upgrade DB missing `origin` column entirely -> readOnly detects legacy, writable migrates on open!):
    const stateBytes2 = dbSetup.read('.unitflow-ledger/state')
    const witnessBytes2 = dbSetup.read('.unitflow-ledger/witness')
    dbSetup.close()

    const raw = new DatabaseSync(path.join(fxB.directory, 'workflow.sqlite'))
    try {
      raw.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
      raw.exec('DELETE FROM files')
      const stateDocId = raw.prepare('SELECT id FROM documents WHERE sha=?').get(sha256(stateBytes2)).id
      const witnessDocId = raw.prepare('SELECT id FROM documents WHERE sha=?').get(sha256(witnessBytes2)).id
      raw.exec('CREATE TABLE files_old(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents, generation INTEGER NOT NULL, updated INTEGER NOT NULL) WITHOUT ROWID')
      raw.prepare("INSERT INTO files_old VALUES('graph/state','graph',?,1,1000)").run(stateDocId)
      raw.prepare("INSERT INTO files_old VALUES('graph/witness','graph',?,1,1000)").run(witnessDocId)
      raw.exec('DROP TABLE files; ALTER TABLE files_old RENAME TO files; CREATE INDEX file_directory ON files(parent,name); CREATE INDEX files_doc ON files(doc); COMMIT')
    } finally {
      raw.close()
    }

    const roDb = new WorkflowDatabase(fxB.directory, bindingB, { readOnly: true })
    try {
      assert.equal(roDb.hasOriginColumn, false)
      assert.equal(roDb.info('graph/state').origin, 'legacy_ledger')
      assert.equal(isLegacyLedgerRow(roDb, 'graph/state'), true)
      assert.deepEqual(roDb.list('graph', { publicOnly: true }), [])
    } finally {
      roDb.close()
    }

    const upgradedDb = new WorkflowDatabase(fxB.directory, bindingB)
    try {
      assert.equal(upgradedDb.hasOriginColumn, true)
      assert.equal(upgradedDb.info('graph/state'), undefined, 'writable open must auto-migrate legacy graph/state')
      assert.equal(upgradedDb.info('graph/witness'), undefined, 'writable open must auto-migrate legacy graph/witness')
      assert.equal(upgradedDb.info('.unitflow-ledger/state').origin, 'ledger')
      assert.equal(upgradedDb.info('.unitflow-ledger/witness').origin, 'ledger')
      const upgradedBlobs = new DshBlobStore({ directory: fxB.directory }, upgradedDb)
      assert.deepEqual(upgradedBlobs.list('graph'), [])
      const upgradedStore = new TrackedGraphStore(legacyFields, fields => graphView(new FileGraphStore(fields), fields, upgradedDb))
      assert.equal(upgradedStore.inspect().presence.state, 'READY')
      assert.deepEqual(upgradedStore.read(), legacyDoc)
    } finally {
      upgradedDb.close()
    }
  } finally {
    try { dbSetup.close() } catch {}
  }

  // Part C [Pi R3 #3]: Files-mode ledgers (default dynamic-context.json, task-graph.json, AND opened named first.json)
  // are protected against public blob writes/deletes and excluded from public listings!
  const fxC = makeFixture(t, 'dsh-r6-files-ledger-protect-')
  const adapterC = createDshStorageAdapter({
    projectRoot: fxC.projectRoot,
    storageRoot: fxC.storageRoot,
    directory: fxC.directory,
    storageFormat: 'files',
  })
  try {
    const defLedger = adapterC.openLedger({ codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate })
    const firstLedger = adapterC.openLedger({ fileName: 'first.json', codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate })
    defLedger.compareAndSwap(0, () => ({ revision: 1, kind: 'default' }))
    firstLedger.compareAndSwap(0, () => ({ revision: 1, kind: 'first' }))
    assert.equal(defLedger.inspect().presence.state, 'READY')
    assert.equal(firstLedger.inspect().presence.state, 'READY')

    for (const protectedName of ['dynamic-context.json', 'task-graph.json', 'transaction-graph.json', 'first.json', 'FIRST.JSON']) {
      assert.throws(
        () => adapterC.blobs.writeBytes(protectedName, Buffer.from('corrupt-attempt')),
        { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
        `files-mode blobs.writeBytes(${protectedName}) must be blocked`,
      )
      assert.throws(
        () => adapterC.blobs.delete(protectedName),
        { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
        `files-mode blobs.delete(${protectedName}) must be blocked`,
      )
    }
    adapterC.blobs.writeBytes('ordinary.txt', Buffer.from('ok'))
    assert.deepEqual(adapterC.blobs.list(''), ['ordinary.txt'])
    assert.equal(defLedger.inspect().presence.state, 'READY')
    assert.equal(firstLedger.inspect().presence.state, 'READY')
    assert.deepEqual(defLedger.read(), { revision: 1, kind: 'default' })
    assert.deepEqual(firstLedger.read(), { revision: 1, kind: 'first' })
  } finally {
    await adapterC.close()
  }
})

// ---------------------------------------------------------------------------
// 9. [R6 #16, R6 #17, Pi R3 #12, Pi R3 #13] 100% MemoryFlowJournalStore parity
// ---------------------------------------------------------------------------
test('R6 #16, R6 #17 & Pi R3 #12/#13: SqliteFlowJournalStore matches MemoryFlowJournalStore for listStepsOrdered, spaced/Unicode field names, and parts.length', t => {
  for (const mode of ['hosted', 'standalone']) {
    const fx = makeFixture(t, `dsh-r6-journal-${mode}-`)
    const hostDb = mode === 'hosted' ? new WorkflowDatabase(fx.directory, 'r6-journal', { create: true }) : null
    const sqlite = mode === 'hosted'
      ? new SqliteFlowJournalStore({ workflowDatabase: hostDb })
      : new SqliteFlowJournalStore({ directory: fx.directory })
    const memory = new MemoryFlowJournalStore()
    try {
      // listStepsOrdered exact parity on signed/leading-zero/mixed-case keys!
      const cases = [
        ['-1', '02', '10', 'a', 'B'],
        ['B', 'a', '10', '02', '-1'],
        ['alpha', '2', '10', '01', '-1', '2a', '99999999999999999999', '0', 'b', 'A'],
      ]
      for (const [idx, keys] of cases.entries()) {
        const inv = `inv-order-${idx}`
        for (const k of keys) {
          sqlite.startStep(inv, k, `h-${k}`)
          memory.startStep(inv, k, `h-${k}`)
        }
        assert.deepEqual(
          sqlite.listStepsOrdered(inv).map(r => r.k),
          memory.listStepsOrdered(inv).map(r => r.k),
          `${mode}: listStepsOrdered case ${idx} must match Core MemoryFlowJournalStore`,
        )
      }
      assert.deepEqual(
        sqlite.listStepsOrdered('inv-order-1').map(r => r.k),
        ['-1', '02', '10', 'a', 'B'],
      )

      // findInvocationByField & findLatestInvocationWithField exact parity
      const invocations = [
        {
          id: 'inv-1',
          hook: 'betweenUnits',
          scope: 's1',
          profile: 'p1',
          status: 'running',
          fields: { 'display name': 'Draft', '标题': '草稿' },
          parts: ['only'],
          nullable: null,
        },
        {
          id: 'inv-2',
          hook: 'betweenUnits',
          scope: 's1',
          profile: 'p1',
          status: 'running',
          fields: { 'display name': 'Review', '标题': '审核' },
          parts: ['a', 'b'],
          nullable: 'present',
        },
      ]
      for (const inv of invocations) {
        sqlite.bindInvocation(inv, { name: 'prof' })
        memory.bindInvocation(inv, { name: 'prof' })
      }

      const queries = [
        ['fields.display name', 'Review'],
        ['fields.display name', 'Draft'],
        ['fields.标题', '审核'],
        ['parts.length', 2],
        ['parts.length', 1],
        ['parts.0', 'a'],
        ['nullable', null],
        ['missing.key', undefined],
      ]
      for (const [field, value] of queries) {
        assert.deepEqual(
          sqlite.findInvocationByField('betweenUnits', 's1', field, value),
          memory.findInvocationByField('betweenUnits', 's1', field, value),
          `${mode}: findInvocationByField(${field}, ${String(value)}) must match Core`,
        )
      }
      for (const field of ['fields.display name', 'fields.标题', 'parts.length', 'parts.0', 'nullable']) {
        assert.deepEqual(
          sqlite.findLatestInvocationWithField('betweenUnits', 's1', field),
          memory.findLatestInvocationWithField('betweenUnits', 's1', field),
          `${mode}: findLatestInvocationWithField(${field}) must match Core`,
        )
      }

      // Non-string / prototype-pollution field paths still fail with FLOW_INVALID_FIELD
      // (empty JSON member segments like '', '.a', 'a.', 'a..b' are valid JSON keys matching Core!)
      for (const bad of ['__proto__', 'a.constructor.b', 'prototype', null, 123]) {
        assert.throws(
          () => sqlite.findInvocationByField('betweenUnits', 's1', bad, 'x'),
          { code: 'FLOW_INVALID_FIELD' },
        )
      }
    } finally {
      sqlite.close()
      hostDb?.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 10. [OpenCode R4 #2] Legacy Windows ledger binding upgrade (raw-case -> normalized)
// ---------------------------------------------------------------------------
test('OpenCode R4 #2: pre-upgrade Windows raw-case ledger binding reads READY, restores cleanly, and migrates to normalized binding on commit', t => {
  // Part A: Virtual Windows paths (C:\Data, C:\Data\Work) with separate directory-keyed witness slots
  const rawRoot = 'C:\\Data'
  const rawDir = 'C:\\Data\\Work'
  const fileName = 'dynamic-context.json'
  const normalizedBinding = graphWitnessBinding(rawRoot, rawDir, fileName, 'win32')
  const legacyBinding = legacyGraphWitnessBinding(rawRoot, rawDir, fileName)
  assert.notEqual(normalizedBinding, legacyBinding)

  const slots = new Map()
  const ntfsKey = p => storePathKey(p, 'win32')
  const makeDirKeyedMemStore = fields => {
    const file = path.win32.join(fields.directory, fields.fileName)
    const slotKey = ntfsKey(file)
    return {
      projectRoot: fields.projectRoot,
      directory: fields.directory,
      file,
      read() {
        const val = slots.get(slotKey) ? structuredClone(slots.get(slotKey)) : null
        if (val) fields.validator(val)
        return val
      },
      compareAndSwap(expected, update) {
        const prev = this.read()
        if ((prev?.revision ?? 0) !== expected) throw Object.assign(new Error('CAS_CONFLICT'), { code: 'CAS_CONFLICT' })
        const next = update(prev ? structuredClone(prev) : null)
        fields.validator(next)
        fields.updateValidator(prev, next)
        slots.set(slotKey, structuredClone(next))
        return structuredClone(next)
      },
    }
  }

  // Seed pre-upgrade Windows ledger & witness under legacy raw-case binding!
  const doc1 = { revision: 1, title: 'win-legacy-v1' }
  const legacyWitnessBody = {
    revision: 2,
    binding: legacyBinding,
    phase: 'COMMITTED',
    digestVersion: 2,
    committed: doc1,
    candidateChecksum: digest(doc1),
  }
  const legacyWitness = { ...legacyWitnessBody, checksum: digest(legacyWitnessBody) }
  const graphSlot = ntfsKey(path.win32.join(rawDir, fileName))
  const legacyWitnessSlot = ntfsKey(path.win32.join(rawRoot, '.dsh', 'workflow-witnesses-v1', legacyBinding, 'witness.json'))
  const normalizedWitnessSlot = ntfsKey(path.win32.join(rawRoot, '.dsh', 'workflow-witnesses-v1', normalizedBinding, 'witness.json'))
  slots.set(graphSlot, doc1)
  slots.set(legacyWitnessSlot, legacyWitness)

  const upgraded = new TrackedGraphStore(
    {
      projectRoot: rawRoot,
      directory: rawDir,
      fileName,
      platform: 'win32',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    },
    makeDirKeyedMemStore,
  )
  assert.equal(upgraded.binding, normalizedBinding)
  assert.equal(upgraded.legacyBinding, legacyBinding)
  assert.equal(upgraded.inspect().presence.state, 'READY', 'must read legacy raw-case Windows binding as READY, not NEVER_CREATED')
  assert.deepEqual(upgraded.read(), doc1)

  // Next commit migrates witness to normalized binding slot!
  const doc2 = upgraded.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'win-migrated-v2' }))
  assert.equal(doc2.revision, 2)
  assert.ok(slots.get(normalizedWitnessSlot), 'normalized witness slot must be populated on commit')
  assert.equal(slots.get(normalizedWitnessSlot).binding, normalizedBinding)
  assert.equal(slots.get(normalizedWitnessSlot).phase, 'COMMITTED')

  // Lowercase / extended Windows alias opens cleanly as READY!
  const aliasReader = new TrackedGraphStore(
    {
      projectRoot: 'c:\\data',
      directory: '\\\\?\\c:\\data\\work',
      fileName,
      platform: 'win32',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    },
    makeDirKeyedMemStore,
  )
  assert.equal(aliasReader.inspect().presence.state, 'READY')
  assert.deepEqual(aliasReader.read(), doc2)

  // Part B: Real disk FileGraphStore (mixed-case path on Linux with platform:'win32') including BOTH_GRAPHS_LOST restore from legacy witness!
  const fx = makeFixture(t, 'dsh-r6-WinLegacy-')
  const mixedRoot = path.join(fx.base, 'MixedStore')
  const mixedDir = path.join(mixedRoot, 'WorkFlow')
  fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })
  const diskLegacyBinding = legacyGraphWitnessBinding(mixedRoot, mixedDir, fileName)
  const diskNormBinding = graphWitnessBinding(mixedRoot, mixedDir, fileName, 'win32')
  assert.notEqual(diskLegacyBinding, diskNormBinding)

  const diskLegacyWitnessDir = path.join(mixedRoot, '.dsh', 'workflow-witnesses-v1', diskLegacyBinding)
  fs.mkdirSync(diskLegacyWitnessDir, { recursive: true, mode: 0o700 })
  const diskDoc = { revision: 1, title: 'disk-legacy-doc' }
  const diskWitnessBody = {
    revision: 2,
    binding: diskLegacyBinding,
    phase: 'COMMITTED',
    digestVersion: 2,
    committed: diskDoc,
    candidateChecksum: digest(diskDoc),
  }
  const diskWitness = { ...diskWitnessBody, checksum: digest(diskWitnessBody) }
  fs.writeFileSync(path.join(diskLegacyWitnessDir, 'witness.json'), JSON.stringify(diskWitness) + '\n', { mode: 0o600 })

  // Graph file missing -> MUST detect BOTH_GRAPHS_LOST (NOT NEVER_CREATED!) and restore cleanly from legacy witness!
  const diskStore = new TrackedGraphStore({
    projectRoot: mixedRoot,
    directory: mixedDir,
    fileName,
    platform: 'win32',
    codec: null,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  const lost = diskStore.inspect()
  assert.equal(lost.presence.state, 'BOTH_GRAPHS_LOST')
  const plan = diskStore.recoveryPlan(lost)
  assert.equal(plan.canRestore, true)
  const restored = diskStore.restore(plan.expectedWitnessChecksum)
  assert.equal(restored.restored, true)
  assert.deepEqual(diskStore.read(), diskDoc)
  diskStore.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'disk-upgraded-v2' }))
  assert.equal(diskStore.witness.read().binding, diskNormBinding)
})

// ---------------------------------------------------------------------------
// 11. [OpenCode R4 #9] Retry physical cleanup on already-tombstoned key & tombstoned ancestor on writeBytes('x/y')
// ---------------------------------------------------------------------------
test('OpenCode R4 #9: delete/unlinkStored retry physical cleanup on already-tombstoned key, and writeBytes("x/y") unlinks tombstoned physical ancestor "x"', async t => {
  const fx = makeFixture(t, 'dsh-r6-tombstone-retry-')
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    const blobs = adapter.blobs
    const db = adapter._storage.db
    const staleA = path.join(fx.directory, 'stale-a.txt')
    const staleB = path.join(fx.directory, 'stale-b.txt')
    const ancestorX = path.join(fx.directory, 'x')
    fs.writeFileSync(staleA, 'stale-a', { mode: 0o600 })
    fs.writeFileSync(staleB, 'stale-b', { mode: 0o600 })
    fs.writeFileSync(ancestorX, 'old-file-x', { mode: 0o600 })

    // First delete hits EBUSY -> tombstones committed, physical files survive on disk
    const origUnlink = fs.unlinkSync
    let blockUnlink = true
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', target => {
      if (blockUnlink && [staleA, staleB, ancestorX].includes(path.resolve(String(target)))) {
        throw Object.assign(new Error('EBUSY: busy'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      blobs.delete('stale-a.txt')
      blobs.delete('stale-b.txt')
      blobs.delete('x')
      assert.equal(fs.existsSync(staleA), true)
      assert.equal(fs.existsSync(staleB), true)
      assert.equal(fs.existsSync(ancestorX), true)
      assert.equal(db.hasCommittedTombstone('x'), true)

      // While EBUSY still blocks unlinking committed-tombstoned 'x', OC R5 #11 treats
      // tombstoned physical regular-file ancestor 'x' as logically absent (no ENOTDIR),
      // while physical 'x' remains until EBUSY clears.
      blobs.writeBytes('x/y', Buffer.from('while-ebusy'))
      assert.equal(blobs.readText('x/y'), 'while-ebusy')
      assert.equal(fs.existsSync(ancestorX), true)

      // Now EBUSY clears!
      blockUnlink = false

      // 1. Retrying blobs.delete('stale-a.txt') on ALREADY-tombstoned key unlinks surviving physical file!
      blobs.delete('stale-a.txt')
      assert.equal(fs.existsSync(staleA), false, 'retry blobs.delete() must unlink surviving physical shadow')

      // 2. Retrying unlinkStored(staleB) on ALREADY-tombstoned key unlinks surviving physical file (and still throws ENOENT)!
      assert.throws(() => unlinkStored(staleB), { code: 'ENOENT' })
      assert.equal(fs.existsSync(staleB), false, 'retry unlinkStored() must unlink surviving physical shadow')

      // 3. writeBytes('x/y') retries unlinking tombstoned physical ancestor 'x' and SUCCEEDS!
      blobs.writeBytes('x/y', Buffer.from('child-after-ebusy'))
      assert.equal(fs.existsSync(ancestorX), false, 'tombstoned physical ancestor x must be unlinked')
      assert.equal(blobs.readText('x/y'), 'child-after-ebusy')
    } finally {
      unlinkSpy.mock.restore()
    }

    // 4. Uncommitted tombstone inside an aborted tx must NEVER prematurely unlink physical ancestor!
    const keepFile = path.join(fx.directory, 'keep-anc')
    fs.writeFileSync(keepFile, 'must-survive', { mode: 0o600 })
    assert.throws(
      () => blobs.tx(() => {
        blobs.delete('keep-anc')
        assert.equal(db.hasTombstone('keep-anc'), true)
        assert.equal(db.hasCommittedTombstone('keep-anc'), false)
        // OC R5 #11: pending-deleted physical ancestor is logically absent inside the tx,
        // yet MUST NOT be physically unlinked before COMMIT!
        writeStored(path.join(fx.directory, 'keep-anc', 'child'), Buffer.from('x'))
        assert.equal(fs.existsSync(keepFile), true, 'uncommitted tombstone must NOT unlink physical file before commit')
        throw new Error('rollback-keep')
      }),
      /rollback-keep/,
    )
    assert.equal(fs.existsSync(keepFile), true)
    assert.equal(blobs.readText('keep-anc'), 'must-survive')
  } finally {
    await adapter.close()
  }
})
