// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { DshBlobStore } from '../adapter/blob-store.mjs'
import { TrackedGraphStore } from '../graph-presence.mjs'
import { isOwnerRecordLive, isOwnerRecordStale } from '../platform/lease.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  beginBlobsTxEpoch,
  flushPendingFileLeases,
  hasLiveBlobsTxWriter,
  hasPendingFileLeases,
  readBlobsTxEpoch,
} from '../platform/store.mjs'
import { WorkflowDatabase } from '../workflow-database.mjs'
import { storageBinding } from '../workflow-io.mjs'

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


function makeFixture(t, prefix = 'dsh-r16-storage-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const projectRoot = path.join(base, 'project')
  const storageRoot = path.join(base, 'storage')
  const directory = path.join(storageRoot, 'workflow')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  t.after(() => __ufWinSafeRm(base))
  return { base, projectRoot, storageRoot, directory }
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex')
}

function getDeadPid() {
  const res = spawnSync(process.execPath, ['-e', 'process.exit(0)'], { encoding: 'utf8' })
  assert.equal(res.status, 0)
  assert.ok(Number.isSafeInteger(res.pid) && res.pid > 0)
  return res.pid
}

function hideFlock(t) {
  const origExists = fs.existsSync
  return t.mock.method(fs, 'existsSync', p => {
    if (typeof p === 'string' && p.endsWith('/flock')) return false
    return origExists(p)
  })
}

function genericValidate(doc) {
  if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
    throw Object.assign(new Error('INVALID_DOC'), { code: 'INVALID_DOC' })
  }
}

function genericUpdateValidate(prev, next) {
  genericValidate(next)
  if (next.revision !== (prev?.revision ?? 0) + 1) {
    throw Object.assign(new Error('BAD_REVISION'), { code: 'BAD_REVISION' })
  }
}

// Helper: inject EIO on `syncDirectory` right after odd epoch `expectedOddSeq`
// is renamed into place AND on every subsequent `fsyncSync` until `failBudget`
// expires, forcing `beginBlobsTxEpoch`'s immediate rollback to ALSO fail while
// leaving `.blobs-tx.epoch` stranded at `expectedOddSeq`.
function injectBeginAndRollbackFsyncEio(t, directory, expectedOddSeq, { failBudget = 2 } = {}) {
  const origFsync = fs.fsyncSync
  let triggered = false
  let remaining = failBudget
  const spy = t.mock.method(fs, 'fsyncSync', fd => {
    if (remaining > 0) {
      if (!triggered) {
        let isDir = false
        try { isDir = fs.fstatSync(fd).isDirectory() } catch {}
        if (isDir) {
          let cur = null
          try { cur = readBlobsTxEpoch(directory) } catch {}
          if (cur && cur.seq === expectedOddSeq) {
            triggered = true
            remaining--
            throw Object.assign(new Error(`EIO: syncDirectory after odd epoch ${expectedOddSeq}`), { code: 'EIO' })
          }
        }
      } else {
        remaining--
        throw Object.assign(new Error(`EIO: rollback fsync for odd epoch ${expectedOddSeq}`), { code: 'EIO' })
      }
    }
    return origFsync(fd)
  })
  return {
    spy,
    wasTriggered: () => triggered,
    remaining: () => remaining,
  }
}

// ---------------------------------------------------------------------------
// 1. [DSH R16 #4 (P1)]
//    `beginBlobsTxEpoch` rollback failure MUST NOT swallow the rollback error
//    and strand an odd epoch without a pending repair callback!
//    EVERY caller holding `.blobs-tx.lock` (`DshBlobStore` writeBytes/delete/tx,
//    `FileGraphStore.#commit()`, `TrackedGraphStore.restore()`) MUST defer
//    `.blobs-tx.lock` release so `.blobs-tx.lock.owner` stays held in
//    `pendingFileLeaseReleases`, read-only sees `WORKFLOW_STORAGE_BUSY` (never
//    `WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION`), and the next retry OR
//    `adapter.close()` restores epoch `2` cleanly BEFORE releasing `.blobs-tx.lock`!
// ---------------------------------------------------------------------------
test('DSH R16 #4 (P1): beginBlobsTxEpoch rollback failure attaches strandedEpochToken and defers .blobs-tx.lock release across DshBlobStore, FileGraphStore.#commit, and TrackedGraphStore.restore', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, async t => {
  if (process.platform === 'win32') return

  // Part A: Direct `beginBlobsTxEpoch` exposes `strandedEpochToken` and `restorePreviousEpoch()`
  {
    const fx = makeFixture(t, 'dsh-r16-4-direct-')
    const rw = new DshBlobStore({ directory: fx.directory, filesMode: true })
    rw.writeBytes('seed.txt', Buffer.from('v1'))
    const before = readBlobsTxEpoch(fx.directory)
    assert.equal(before.seq, 2)

    const inj = injectBeginAndRollbackFsyncEio(t, fx.directory, 3, { failBudget: 2 })
    let caught = null
    try {
      beginBlobsTxEpoch(fx.directory)
    } catch (err) {
      caught = err
    } finally {
      inj.spy.mock.restore()
    }
    assert.equal(inj.wasTriggered(), true)
    assert.equal(caught?.code, 'EIO')
    assert.ok(caught?.strandedEpochToken, 'error must attach strandedEpochToken when rollback fails')
    assert.equal(caught.strandedEpochToken.oddSeq, 3)
    assert.equal(caught.strandedEpochToken.previous.seq, 2)
    assert.equal(typeof caught.restorePreviousEpoch, 'function')
    assert.equal(readBlobsTxEpoch(fx.directory).seq, 3, 'epoch 3 remains on disk until recovery runs')

    caught.restorePreviousEpoch()
    const restored = readBlobsTxEpoch(fx.directory)
    assert.equal(restored.seq, 2)
    assert.equal(restored.txId, before.txId)
  }

  // Part A2: First-epoch (`!current.exists`, seq 0 -> 1) unlink rollback failure on raw DshBlobStore
  {
    const fx = makeFixture(t, 'dsh-r16-4-first-epoch-')
    const store = new DshBlobStore({ directory: fx.directory, filesMode: true })
    const roStore = new DshBlobStore({ directory: fx.directory, filesMode: true, readOnly: true })
    const epochPath = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)
    const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
    const flockSpy = hideFlock(t)
    try {
      const origFsync = fs.fsyncSync
      const origUnlink = fs.unlinkSync
      let syncFailed = false
      let unlinkFailed = false
      const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
        if (!syncFailed && fs.existsSync(epochPath) && fs.fstatSync(fd).isDirectory()) {
          syncFailed = true
          throw Object.assign(new Error('EIO: first-epoch dir sync'), { code: 'EIO' })
        }
        return origFsync(fd)
      })
      const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
        if (!unlinkFailed && path.resolve(String(p)) === epochPath) {
          unlinkFailed = true
          throw Object.assign(new Error('EIO: first-epoch rollback unlink'), { code: 'EIO' })
        }
        return origUnlink(p)
      })
      try {
        assert.throws(() => store.writeBytes('first.txt', Buffer.from('hello')), { code: 'EIO' })
      } finally {
        fsyncSpy.mock.restore()
        unlinkSpy.mock.restore()
      }
      assert.equal(syncFailed, true)
      assert.equal(unlinkFailed, true)
      assert.equal(readBlobsTxEpoch(fx.directory).seq, 1)
      assert.equal(fs.existsSync(ownerPath), true)
      assert.equal(store.hasPendingLeaseRelease(), true)
      assert.throws(() => roStore.list(''), { code: 'WORKFLOW_STORAGE_BUSY' })

      // `store.close()` unlinks stranded seq-1 epoch back to absent BEFORE releasing `.blobs-tx.lock`!
      store.close()
      assert.equal(fs.existsSync(epochPath), false, 'first-epoch rollback must remove stranded .blobs-tx.epoch')
      assert.equal(fs.existsSync(ownerPath), false)
      assert.equal(store.hasPendingLeaseRelease(), false)
      assert.deepEqual(roStore.list(''), [])
    } finally {
      flockSpy.mock.restore()
      flushPendingFileLeases(fx.directory)
    }
  }

  // Part B: DshBlobStore (`writeBytes`, `tx`, `delete`) — verify BOTH retry recovery AND `adapter.close()` recovery
  for (const opKind of ['writeBytes', 'tx', 'delete']) {
    for (const recovery of ['retry', 'close']) {
      const fx = makeFixture(t, `dsh-r16-4-blob-${opKind}-${recovery}-`)
      const adapter = createDshStorageAdapter({
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'files',
      })
      const roBlobs = new DshBlobStore({ directory: fx.directory, filesMode: true, readOnly: true })
      const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
      const flockSpy = hideFlock(t)
      try {
        // Seed committed epoch 2
        adapter.blobs.writeBytes('seed.txt', Buffer.from('v1'))
        const epochBefore = readBlobsTxEpoch(fx.directory)
        assert.equal(epochBefore.seq, 2)

        const inj = injectBeginAndRollbackFsyncEio(t, fx.directory, 3, { failBudget: 2 })
        try {
          assert.throws(() => {
            if (opKind === 'writeBytes') {
              adapter.blobs.writeBytes('next.txt', Buffer.from('v2'))
            } else if (opKind === 'tx') {
              adapter.blobs.tx(() => {
                adapter.blobs.writeBytes('next.txt', Buffer.from('v2'))
              })
            } else {
              adapter.blobs.delete('seed.txt')
            }
          }, { code: 'EIO' })
        } finally {
          inj.spy.mock.restore()
        }
        assert.equal(inj.wasTriggered(), true, `${opKind}/${recovery}: injection must trigger`)

        // Odd epoch 3 is on disk, BUT `.blobs-tx.lock.owner` MUST stay held in pendingFileLeaseReleases!
        assert.equal(readBlobsTxEpoch(fx.directory).seq, 3)
        assert.equal(fs.existsSync(ownerPath), true, `${opKind}/${recovery}: .blobs-tx.lock.owner must remain held`)
        assert.equal(hasPendingFileLeases(fx.directory), true)

        // Read-only reader MUST observe WORKFLOW_STORAGE_BUSY (NEVER WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!)
        assert.throws(() => roBlobs.list(''), { code: 'WORKFLOW_STORAGE_BUSY' })
        assert.throws(() => roBlobs.readText('seed.txt'), { code: 'WORKFLOW_STORAGE_BUSY' })

        if (recovery === 'close') {
          // Even a transient EIO during 1st close() must keep `.blobs-tx.lock` held and adapter open!
          const origFsync = fs.fsyncSync
          let closeFail = 1
          const closeSpy = t.mock.method(fs, 'fsyncSync', fd => {
            if (closeFail > 0) {
              closeFail--
              throw Object.assign(new Error('EIO: transient close rollback'), { code: 'EIO' })
            }
            return origFsync(fd)
          })
          try {
            await assert.rejects(() => adapter.close(), { code: 'EIO' })
            assert.equal(fs.existsSync(ownerPath), true)
            assert.equal(readBlobsTxEpoch(fx.directory).seq, 3)
          } finally {
            closeSpy.mock.restore()
          }

          // 2nd adapter.close() restores epoch 2 cleanly BEFORE releasing `.blobs-tx.lock`!
          await adapter.close()
          const afterClose = readBlobsTxEpoch(fx.directory)
          assert.equal(afterClose.seq, 2)
          assert.equal(afterClose.txId, epochBefore.txId)
          assert.equal(fs.existsSync(ownerPath), false)
          assert.equal(hasPendingFileLeases(fx.directory), false)
          assert.deepEqual(roBlobs.list(''), ['seed.txt'])
          assert.equal(roBlobs.readText('seed.txt'), 'v1')
        } else {
          // Same-adapter retry drains rollback (3 -> 2), then runs cleanly (3 -> 4)!
          adapter.blobs.writeBytes('recovered.txt', Buffer.from('ok'))
          assert.equal(readBlobsTxEpoch(fx.directory).seq, 4)
          assert.equal(fs.existsSync(ownerPath), false)
          assert.equal(hasPendingFileLeases(fx.directory), false)
          assert.equal(roBlobs.readText('recovered.txt'), 'ok')
          assert.equal(roBlobs.readText('seed.txt'), 'v1')
          await adapter.close()
        }
      } finally {
        flockSpy.mock.restore()
        flushPendingFileLeases(fx.directory)
      }
    }
  }

  // Part C: `FileGraphStore.#commit()` via `ledger.compareAndSwap()`
  for (const recovery of ['retry', 'close']) {
    const fx = makeFixture(t, `dsh-r16-4-ledger-cas-${recovery}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    const ledger = adapter.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const roBlobs = new DshBlobStore({ directory: fx.directory, filesMode: true, readOnly: true })
    const roLedger = new TrackedGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      readOnly: true,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
    const flockSpy = hideFlock(t)
    try {
      ledger.compareAndSwap(0, () => ({ revision: 1, tag: 'v1' }))
      const epochBefore = readBlobsTxEpoch(fx.directory)
      assert.equal(epochBefore.seq, 2)

      const inj = injectBeginAndRollbackFsyncEio(t, fx.directory, 3, { failBudget: 2 })
      try {
        assert.throws(
          () => ledger.compareAndSwap(1, () => ({ revision: 2, tag: 'v2-fail' })),
          { code: 'EIO' },
        )
      } finally {
        inj.spy.mock.restore()
      }
      assert.equal(inj.wasTriggered(), true)
      assert.equal(readBlobsTxEpoch(fx.directory).seq, 3)
      assert.equal(fs.existsSync(ownerPath), true, 'FileGraphStore.#commit must hold .blobs-tx.lock.owner on stranded begin')
      assert.equal(hasPendingFileLeases(fx.directory), true)
      assert.throws(() => roBlobs.list(''), { code: 'WORKFLOW_STORAGE_BUSY' })
      assert.throws(() => roLedger.inspect(), { code: 'WORKFLOW_STORAGE_BUSY' })

      if (recovery === 'close') {
        await adapter.close()
        const afterClose = readBlobsTxEpoch(fx.directory)
        assert.equal(afterClose.seq, 2)
        assert.equal(afterClose.txId, epochBefore.txId)
        assert.equal(fs.existsSync(ownerPath), false)
        assert.equal(hasPendingFileLeases(fx.directory), false)
        assert.equal(roLedger.read().revision, 1)
      } else {
        const doc2 = ledger.compareAndSwap(1, () => ({ revision: 2, tag: 'v2-ok' }))
        assert.equal(doc2.revision, 2)
        assert.equal(readBlobsTxEpoch(fx.directory).seq, 4)
        assert.equal(fs.existsSync(ownerPath), false)
        assert.equal(hasPendingFileLeases(fx.directory), false)
        assert.equal(roLedger.read().revision, 2)
        await adapter.close()
      }
    } finally {
      flockSpy.mock.restore()
      flushPendingFileLeases(fx.directory)
    }
  }

  // Part D: `TrackedGraphStore.restore()`
  for (const recovery of ['retry', 'close']) {
    const fx = makeFixture(t, `dsh-r16-4-restore-${recovery}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    const ledger = adapter.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const roBlobs = new DshBlobStore({ directory: fx.directory, filesMode: true, readOnly: true })
    const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
    const flockSpy = hideFlock(t)
    try {
      const doc1 = ledger.compareAndSwap(0, () => ({ revision: 1, tag: 'v1' }))
      const epochBefore = readBlobsTxEpoch(fx.directory)
      assert.equal(epochBefore.seq, 2)

      fs.writeFileSync(path.join(fx.directory, 'dynamic-context.json'), '{corrupt', { mode: 0o600 })
      const plan = ledger.recoveryPlan()
      assert.equal(plan.canRestore, true)

      const inj = injectBeginAndRollbackFsyncEio(t, fx.directory, 3, { failBudget: 2 })
      try {
        assert.throws(() => ledger.restore(plan.expectedWitnessChecksum), { code: 'EIO' })
      } finally {
        inj.spy.mock.restore()
      }
      assert.equal(inj.wasTriggered(), true)
      assert.equal(readBlobsTxEpoch(fx.directory).seq, 3)
      assert.equal(fs.existsSync(ownerPath), true, 'TrackedGraphStore.restore must hold .blobs-tx.lock.owner on stranded begin')
      assert.equal(hasPendingFileLeases(fx.directory), true)
      assert.throws(() => roBlobs.list(''), { code: 'WORKFLOW_STORAGE_BUSY' })

      if (recovery === 'close') {
        await adapter.close()
        const afterClose = readBlobsTxEpoch(fx.directory)
        assert.equal(afterClose.seq, 2)
        assert.equal(afterClose.txId, epochBefore.txId)
        assert.equal(fs.existsSync(ownerPath), false)
        assert.equal(hasPendingFileLeases(fx.directory), false)
      } else {
        const res = ledger.restore(plan.expectedWitnessChecksum)
        assert.equal(res.restored, true)
        assert.equal(res.revision, 1)
        assert.equal(readBlobsTxEpoch(fx.directory).seq, 4)
        assert.equal(fs.existsSync(ownerPath), false)
        assert.equal(hasPendingFileLeases(fx.directory), false)
        assert.deepEqual(ledger.read(), doc1)
        await adapter.close()
      }
    } finally {
      flockSpy.mock.restore()
      flushPendingFileLeases(fx.directory)
    }
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R16 #5 (P1)]
//    Per-row POSIX vs legacy Windows `files` migration on markerless SQLite DB:
//    a markerless DB containing BOTH a genuine legacy Windows row (`legacy\draft`
//    with `parent='legacy'`) AND a valid POSIX literal-backslash row
//    (`Q1\actual.txt` with `parent='.'`) — with OR without `Q1/actual.txt` —
//    MUST preserve `Q1\actual.txt` and `Q1/actual.txt` distinctly while migrating
//    `legacy\draft` -> `legacy/draft` in BOTH read-only and writable modes!
// ---------------------------------------------------------------------------
test('DSH R16 #5 (P1): per-row POSIX migration preserves Q1\\actual.txt (parent=".") and Q1/actual.txt distinctly while migrating legacy\\draft -> legacy/draft', async t => {
  if (process.platform === 'win32') return

  const itemId = '22222222-2222-4222-8222-222222222222'
  const legacyDisplayKey = `execution-view-v1\\${itemId}.json`
  const canonicalDisplayKey = `execution-view-v1/${itemId}.json`
  const displayPayload = JSON.stringify({
    id: itemId,
    key: 'unit-r16',
    sequence: 1,
    revision: 1,
    state: 'ACTIVE',
  })

  for (const withSlashTwin of [true, false]) {
    for (const openVia of ['adapter', 'bare-db']) {
      const fx = makeFixture(t, `dsh-r16-5-perrow-${withSlashTwin ? 'twin' : 'solo'}-${openVia}-`)
      const binding = storageBinding(fx.storageRoot, fx.directory)

      const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
      try {
        initDb.put('legacy/draft', 'LEGACY-BODY', { revision: 1 })
        initDb.put(canonicalDisplayKey, displayPayload)
        initDb.put('seed-posix.txt', 'POSIX-BACKSLASH-BODY')
        if (withSlashTwin) {
          initDb.put('Q1/actual.txt', 'SLASH-TWIN-BODY', { revision: 1 })
        }
        initDb.appendStream('finance/weekly', 0, Buffer.from('SL-STREAM'))
      } finally {
        initDb.close()
      }

      // Convert into a MARKERLESS mixed DB (zero `meta`, zero `posix_literal_keys`)
      const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
      try {
        raw.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
        // 1. Genuine legacy Windows rows (`parent !== path.posix.dirname(name)`)
        raw.prepare("UPDATE files SET name='legacy\\draft', parent='legacy' WHERE name='legacy/draft'").run()
        raw.prepare("UPDATE state_history SET series='legacy\\draft' WHERE series='legacy/draft'").run()
        raw.prepare("UPDATE files SET name=?, parent='execution-view-v1' WHERE name=?").run(legacyDisplayKey, canonicalDisplayKey)
        raw.prepare('UPDATE display_index SET name=? WHERE name=?').run(legacyDisplayKey, canonicalDisplayKey)
        // 2. Valid POSIX literal-backslash row (`parent === '.' === path.posix.dirname('Q1\\actual.txt')`)
        const posixDocId = raw.prepare("SELECT doc FROM files WHERE name='seed-posix.txt'").get().doc
        raw.prepare("UPDATE files SET name='Q1\\actual.txt', parent='.' WHERE name='seed-posix.txt'").run()
        raw.prepare("INSERT INTO state_history(series, ordinal, rev, doc) VALUES('Q1\\actual.txt', 1, 1, ?)").run(posixDocId)
        // 3. Coexisting POSIX backslash stream
        raw.prepare("INSERT INTO streams(name, size) VALUES('finance\\weekly', 20)").run()
        raw.prepare("INSERT INTO stream_parts(name, at, doc) VALUES('finance\\weekly', 0, ?)").run(posixDocId)
        assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get(), undefined)
        assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='posix_literal_keys'").get(), undefined)
        raw.exec('COMMIT')
      } finally {
        raw.close()
      }
      fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })

      // 1. Read-only open MUST succeed without collision and preserve Q1\actual.txt (+ Q1/actual.txt) distinctly!
      if (openVia === 'adapter') {
        const roAdapter = createDshStorageAdapter({
          projectRoot: fx.projectRoot,
          storageRoot: fx.storageRoot,
          directory: fx.directory,
          storageFormat: 'sqlite',
          platform: 'linux',
          readOnly: true,
        })
        try {
          assert.equal(roAdapter.blobs.readText('legacy/draft'), 'LEGACY-BODY')
          assert.equal(roAdapter.blobs.readText(canonicalDisplayKey), displayPayload)
          assert.equal(roAdapter.blobs.readText('Q1\\actual.txt'), 'POSIX-BACKSLASH-BODY')
          if (withSlashTwin) {
            assert.equal(roAdapter.blobs.readText('Q1/actual.txt'), 'SLASH-TWIN-BODY')
          } else {
            assert.equal(roAdapter.blobs.exists('Q1/actual.txt'), false, 'Q1\\actual.txt must NOT become Q1/actual.txt')
          }
          const roDb = roAdapter._storage.db
          assert.equal(roDb.q('SELECT name FROM display_index WHERE id=?').get(itemId)?.name, canonicalDisplayKey)
          const hist = roDb.q('SELECT series FROM state_history ORDER BY series').all().map(r => r.series)
          assert.deepEqual(hist, withSlashTwin ? ['Q1/actual.txt', 'Q1\\actual.txt', 'legacy/draft'] : ['Q1\\actual.txt', 'legacy/draft'])
          assert.equal(roDb.readStream('finance\\weekly').toString(), 'POSIX-BACKSLASH-BODY')
          assert.equal(roDb.readStream('finance/weekly').toString(), 'SL-STREAM')
        } finally {
          await roAdapter.close()
        }
      } else {
        const roDb = new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'linux' })
        try {
          assert.equal(roDb.read('legacy/draft').toString(), 'LEGACY-BODY')
          assert.equal(roDb.read('Q1\\actual.txt').toString(), 'POSIX-BACKSLASH-BODY')
          if (withSlashTwin) {
            assert.equal(roDb.read('Q1/actual.txt').toString(), 'SLASH-TWIN-BODY')
          } else {
            assert.equal(roDb.info('Q1/actual.txt'), undefined)
          }
        } finally {
          roDb.close()
        }
      }

      // 2. Writable open MUST migrate ONLY legacy rows and preserve Q1\actual.txt (+ Q1/actual.txt) durably!
      if (openVia === 'adapter') {
        const rwAdapter = createDshStorageAdapter({
          projectRoot: fx.projectRoot,
          storageRoot: fx.storageRoot,
          directory: fx.directory,
          storageFormat: 'sqlite',
          platform: 'linux',
        })
        try {
          assert.equal(rwAdapter.blobs.readText('legacy/draft'), 'LEGACY-BODY')
          assert.equal(rwAdapter.blobs.readText('Q1\\actual.txt'), 'POSIX-BACKSLASH-BODY')
          if (withSlashTwin) {
            assert.equal(rwAdapter.blobs.readText('Q1/actual.txt'), 'SLASH-TWIN-BODY')
          } else {
            assert.equal(rwAdapter.blobs.exists('Q1/actual.txt'), false)
          }
          assert.deepEqual(rwAdapter._storage.db.q('PRAGMA foreign_key_check').all(), [])
        } finally {
          await rwAdapter.close()
        }
      } else {
        const rwDb = new WorkflowDatabase(fx.directory, binding, { readOnly: false, platform: 'linux' })
        try {
          assert.equal(rwDb.read('legacy/draft').toString(), 'LEGACY-BODY')
          assert.equal(rwDb.read('Q1\\actual.txt').toString(), 'POSIX-BACKSLASH-BODY')
          if (withSlashTwin) {
            assert.equal(rwDb.read('Q1/actual.txt').toString(), 'SLASH-TWIN-BODY')
          } else {
            assert.equal(rwDb.info('Q1/actual.txt'), undefined)
          }
          assert.deepEqual(rwDb.q('PRAGMA foreign_key_check').all(), [])
        } finally {
          rwDb.close()
        }
      }

      // 3. Raw SQLite verification after close
      const verify = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'), { readOnly: true })
      try {
        assert.deepEqual(verify.prepare('PRAGMA foreign_key_check').all(), [])
        const files = verify.prepare('SELECT name, parent FROM files ORDER BY name').all().map(r => ({ ...r }))
        const expectedFiles = withSlashTwin
          ? [
              { name: 'Q1/actual.txt', parent: 'Q1' },
              { name: 'Q1\\actual.txt', parent: '.' },
              { name: canonicalDisplayKey, parent: 'execution-view-v1' },
              { name: 'legacy/draft', parent: 'legacy' },
            ]
          : [
              { name: 'Q1\\actual.txt', parent: '.' },
              { name: canonicalDisplayKey, parent: 'execution-view-v1' },
              { name: 'legacy/draft', parent: 'legacy' },
            ]
        assert.deepEqual(files, expectedFiles)
        const hist = verify.prepare('SELECT series FROM state_history ORDER BY series').all().map(r => r.series)
        assert.deepEqual(hist, withSlashTwin ? ['Q1/actual.txt', 'Q1\\actual.txt', 'legacy/draft'] : ['Q1\\actual.txt', 'legacy/draft'])
      } finally {
        verify.close()
      }

      // 4. Control: `platform: 'win32'` still enforces separator collision when both Q1\actual.txt and Q1/actual.txt exist!
      if (withSlashTwin) {
        assert.throws(
          () => new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'win32' }),
          { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
        )
      }
    }
  }

  // Control: Genuine legacy Windows collision (`legacy\draft` with `parent='legacy'` vs `legacy/draft`) STILL throws!
  {
    const fx = makeFixture(t, 'dsh-r16-5-legacy-collision-')
    const binding = storageBinding(fx.storageRoot, fx.directory)
    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put('legacy/draft', 'SLASH-LEGACY')
      initDb.put('seed.txt', 'BS-LEGACY')
      initDb.put('p.txt', 'POSIX-OK')
    } finally {
      initDb.close()
    }
    const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    try {
      raw.prepare("UPDATE files SET name='legacy\\draft', parent='legacy' WHERE name='seed.txt'").run()
      raw.prepare("UPDATE files SET name='Q1\\actual.txt', parent='.' WHERE name='p.txt'").run()
    } finally {
      raw.close()
    }
    for (const readOnly of [true, false]) {
      assert.throws(
        () => new WorkflowDatabase(fx.directory, binding, { readOnly, platform: 'linux', preservePosixBackslash: true }),
        { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
      )
    }
  }
})

// ---------------------------------------------------------------------------
// 3. [DSH R16 #7 (P2) & OC R13 #2]
//    Monotonic `legacy_paths_migrated` generation counter (`'1'`, `'2'`, `'3'`, ...):
//    after a writable migration stamps `legacy_paths_migrated = '1'`, adding a
//    new backslash key `sales\q.txt` on POSIX and reopening read-only in `win32`
//    mode MUST activate its fresh TEMP VIEW (`sales/q.txt`), AND a later
//    writable `win32` migration increments `legacy_paths_migrated` to `'2'`,
//    immediately invalidating the already-open gen-1 read-only TEMP VIEW!
// ---------------------------------------------------------------------------
test('DSH R16 #7 & OC R13 #2: monotonic legacy_paths_migrated generation counter keeps fresh win32 read-only TEMP VIEWs active after prior migration and dynamically invalidates on gen bump', t => {
  if (process.platform === 'win32') return

  const fx = makeFixture(t, 'dsh-r16-7-monotonic-gen-')
  const binding = 'r16-7-gen-binding'

  // Step 1: Initial legacy Windows DB -> writable migration stamps `legacy_paths_migrated = '1'`
  const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
  try {
    initDb.put('legacy/v1.txt', 'V1-DATA')
  } finally {
    initDb.close()
  }
  const raw1 = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
  try {
    raw1.prepare("UPDATE files SET name='legacy\\v1.txt', parent='legacy' WHERE name='legacy/v1.txt'").run()
  } finally {
    raw1.close()
  }

  const rw1 = new WorkflowDatabase(fx.directory, binding, {
    readOnly: false,
    platform: 'linux',
    preservePosixBackslash: true,
  })
  try {
    assert.equal(rw1.read('legacy/v1.txt').toString(), 'V1-DATA')
    assert.equal(rw1.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '1')

    // Step 2: Add a new POSIX literal-backslash key `sales\q.txt` AFTER `legacy_paths_migrated = '1'` is stamped!
    rw1.put('sales\\q.txt', 'Q1-SALES')
  } finally {
    rw1.close()
  }

  // Step 3: Reopen read-only in `win32` mode and KEEP IT OPEN!
  // Previously, `NOT EXISTS (... key='legacy_paths_migrated' AND value='1')` IMMEDIATELY disabled this view!
  const roWin1 = new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'win32' })
  try {
    assert.equal(roWin1.read('sales/q.txt').toString(), 'Q1-SALES', 'fresh win32 read-only TEMP VIEW must remain active at gen 1')
    assert.deepEqual(roWin1.list('sales'), ['q.txt'])

    // Step 4: While `roWin1` stays open, a writable `win32` connection migrates `sales\q.txt` -> `sales/q.txt`
    // and bumps `legacy_paths_migrated` from `'1'` -> `'2'`!
    const rwWin2 = new WorkflowDatabase(fx.directory, binding, { readOnly: false, platform: 'win32' })
    try {
      assert.equal(rwWin2.read('sales/q.txt').toString(), 'Q1-SALES')
      assert.equal(rwWin2.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '2')
    } finally {
      rwWin2.close()
    }
    assert.equal(roWin1.read('sales/q.txt').toString(), 'Q1-SALES', 'after migration m.old stops matching and reads migrated row directly')
  } finally {
    roWin1.close()
  }

  // Step 5: On POSIX at gen 2, plant another legacy Windows row `legacy\v2.txt` (`parent='legacy'`),
  // open a POSIX read-only handle (guarded on `value = '2'`), then migrate via writable POSIX (`'2' -> '3'`)
  // + add a brand-new POSIX literal `legacy\v2.txt` -> already-open POSIX reader immediately invalidates!
  const raw2 = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
  try {
    const docId = raw2.prepare("SELECT doc FROM files WHERE name='legacy/v1.txt'").get().doc
    raw2.prepare("INSERT INTO files(name, parent, doc, generation, updated, origin) VALUES('legacy\\v2.txt', 'legacy', ?, 1, 1000, 'public')").run(docId)
  } finally {
    raw2.close()
  }
  const roPosixGen2 = new WorkflowDatabase(fx.directory, binding, {
    readOnly: true,
    platform: 'linux',
    preservePosixBackslash: true,
  })
  try {
    assert.equal(roPosixGen2.read('legacy/v2.txt').toString(), 'V1-DATA', 'fresh POSIX read-only TEMP VIEW must activate at gen 2')
    const rwPosixGen3 = new WorkflowDatabase(fx.directory, binding, {
      readOnly: false,
      platform: 'linux',
      preservePosixBackslash: true,
    })
    try {
      assert.equal(rwPosixGen3.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '3')
      rwPosixGen3.put('legacy\\v2.txt', 'NEW-POSIX-LITERAL-AFTER-GEN3')
      rwPosixGen3.put('ops\\r.txt', 'OPS-REPORT')
    } finally {
      rwPosixGen3.close()
    }
    assert.deepEqual(
      roPosixGen2.q("SELECT name FROM files WHERE name LIKE 'legacy%v2%' ORDER BY name").all().map(r => r.name),
      ['legacy/v2.txt', 'legacy\\v2.txt'],
      'POSIX gen-2 TEMP VIEW must immediately invalidate once legacy_paths_migrated advances to 3',
    )
    assert.equal(roPosixGen2.read('legacy/v2.txt').toString(), 'V1-DATA')
    assert.equal(roPosixGen2.read('legacy\\v2.txt').toString(), 'NEW-POSIX-LITERAL-AFTER-GEN3')
  } finally {
    roPosixGen2.close()
  }

  // Step 6: Fresh `win32` read-only open maps `ops\r.txt` -> `ops/r.txt` at gen 3, and writable `win32` bumps gen `'3'` -> `'4'`!
  const rwRemove = new WorkflowDatabase(fx.directory, binding, {
    readOnly: false,
    platform: 'linux',
    preservePosixBackslash: true,
  })
  try {
    rwRemove.remove('legacy\\v2.txt')
  } finally {
    rwRemove.close()
  }
  const roWin3 = new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'win32' })
  try {
    assert.equal(roWin3.read('ops/r.txt').toString(), 'OPS-REPORT', 'fresh win32 read-only TEMP VIEW must activate at gen 3')
  } finally {
    roWin3.close()
  }
  const rwWin4 = new WorkflowDatabase(fx.directory, binding, { readOnly: false, platform: 'win32' })
  try {
    assert.equal(rwWin4.read('ops/r.txt').toString(), 'OPS-REPORT')
    assert.equal(rwWin4.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '4')
  } finally {
    rwWin4.close()
  }

  // Step 6b (Pi R17 #3): Already-open `win32` read-only TEMP VIEW mapping `Q1\actual.txt -> Q1/actual.txt`
  // MUST STAY ACTIVE even when a POSIX writer opens & closes (creating `main.meta`, OR migrating an
  // unrelated legacy row and bumping `legacy_paths_migrated`), because `Q1\actual.txt` stays unmigrated!
  {
    const fxWin = makeFixture(t, 'dsh-r16-pir17-3-win32-view-stays-active-')
    const bWin = 'pir17-3-binding'
    const dInit = new WorkflowDatabase(fxWin.directory, bWin, { create: true })
    try {
      dInit.put('seed.txt', 'Q1-BODY')
      dInit.put('legacy/other.txt', 'OTHER-BODY')
    } finally {
      dInit.close()
    }
    const rInit = new DatabaseSync(path.join(fxWin.directory, 'workflow.sqlite'))
    try {
      // Markerless DB (no `meta` table): valid POSIX `Q1\actual.txt` (`parent='.'`) + unrelated legacy row
      rInit.prepare("UPDATE files SET name='Q1\\actual.txt', parent='.' WHERE name='seed.txt'").run()
      rInit.prepare("UPDATE files SET name='legacy\\other.txt', parent='legacy' WHERE name='legacy/other.txt'").run()
      assert.equal(rInit.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get(), undefined)
    } finally {
      rInit.close()
    }

    const roWin = new WorkflowDatabase(fxWin.directory, bWin, { readOnly: true, platform: 'win32' })
    try {
      assert.equal(roWin.read('Q1/actual.txt').toString(), 'Q1-BODY')
      assert.equal(roWin.read('legacy/other.txt').toString(), 'OTHER-BODY')

      // POSIX writer opens & closes: creates `main.meta`, migrates ONLY `legacy\other.txt` (stamping
      // `legacy_paths_migrated = '1'`), and leaves `Q1\actual.txt` unmigrated in `main.files`!
      const rwPosix1 = new WorkflowDatabase(fxWin.directory, bWin, {
        readOnly: false,
        platform: 'linux',
        preservePosixBackslash: true,
      })
      try {
        assert.equal(rwPosix1.read('Q1\\actual.txt').toString(), 'Q1-BODY')
        assert.equal(rwPosix1.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '1')
      } finally {
        rwPosix1.close()
      }

      // Already-open `roWin` MUST STILL map unmigrated `Q1\actual.txt` -> `Q1/actual.txt`!
      assert.equal(
        roWin.read('Q1/actual.txt').toString(),
        'Q1-BODY',
        'Pi R17 #3: open win32 read-only TEMP VIEW must NOT be disabled when POSIX creates meta / migrates unrelated rows',
      )
      assert.equal(roWin.read('legacy/other.txt').toString(), 'OTHER-BODY')

      // Plant a 2nd unrelated legacy row and let POSIX bump `legacy_paths_migrated` `'1' -> '2'`!
      const rBump = new DatabaseSync(path.join(fxWin.directory, 'workflow.sqlite'))
      try {
        const docId = rBump.prepare("SELECT doc FROM files WHERE name='legacy/other.txt'").get().doc
        rBump.prepare("INSERT INTO files(name, parent, doc, generation, updated, origin) VALUES('legacy\\more.txt', 'legacy', ?, 1, 1000, 'public')").run(docId)
      } finally {
        rBump.close()
      }
      const rwPosix2 = new WorkflowDatabase(fxWin.directory, bWin, {
        readOnly: false,
        platform: 'linux',
        preservePosixBackslash: true,
      })
      try {
        assert.equal(rwPosix2.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '2')
      } finally {
        rwPosix2.close()
      }
      assert.equal(
        roWin.read('Q1/actual.txt').toString(),
        'Q1-BODY',
        'Pi R17 #3: open win32 read-only TEMP VIEW stays active across POSIX legacy_paths_migrated gen bumps',
      )
    } finally {
      roWin.close()
    }
  }

  // Step 7 (OC R13 #2): When `meta` exists WITHOUT `legacy_paths_migrated` (`legacyMigrationGen === null`),
  // stamping ANY value (e.g. `'2'`, not just `'1'`) MUST immediately invalidate the already-open TEMP VIEW!
  {
    const fx2 = makeFixture(t, 'dsh-r16-ocr13-2-null-gen-')
    const b2 = 'ocr13-2-binding'
    const d0 = new WorkflowDatabase(fx2.directory, b2, { create: true })
    try { d0.put('legacy/x.txt', 'LEGACY-X') } finally { d0.close() }
    const r0 = new DatabaseSync(path.join(fx2.directory, 'workflow.sqlite'))
    try {
      r0.exec('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
      r0.prepare("INSERT INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
      r0.prepare("UPDATE files SET name='legacy\\x.txt', parent='legacy' WHERE name='legacy/x.txt'").run()
    } finally { r0.close() }

    const roNull = new WorkflowDatabase(fx2.directory, b2, { readOnly: true, platform: 'linux', preservePosixBackslash: true })
    try {
      assert.equal(roNull.read('legacy/x.txt').toString(), 'LEGACY-X')
      // Simulate another connection migrating and stamping value `'2'` (not `'1'`)
      const rMut = new DatabaseSync(path.join(fx2.directory, 'workflow.sqlite'))
      try {
        rMut.prepare("UPDATE files SET name='legacy/x.txt', parent='legacy' WHERE name='legacy\\x.txt'").run()
        const docId = rMut.prepare("SELECT doc FROM files WHERE name='legacy/x.txt'").get().doc
        rMut.prepare("INSERT INTO files(name, parent, doc, generation, updated, origin) VALUES('legacy\\x.txt', '.', ?, 1, 1000, 'public')").run(docId)
        rMut.prepare("INSERT OR REPLACE INTO meta(key, value) VALUES('legacy_paths_migrated', '2')").run()
      } finally { rMut.close() }

      // Guard must check `NOT EXISTS (... key='legacy_paths_migrated')` with NO `AND value='1'`!
      assert.deepEqual(
        roNull.q('SELECT name FROM files ORDER BY name').all().map(r => r.name),
        ['legacy/x.txt', 'legacy\\x.txt'],
      )
    } finally {
      roNull.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R16 #8 (P2)]
//    Foreign host / foreign machine writer with a different `bootId` MUST NOT
//    be classified as dead by `hasLiveBlobsTxWriter()`!
//    Read-only `blobs.list()` / `readBytes()` / `ledger.inspect()` MUST throw
//    `WORKFLOW_STORAGE_BUSY`, NEVER `WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION`!
// ---------------------------------------------------------------------------
test('DSH R16 #8 (P2): foreign host/machine writer with different bootId is classified LIVE (WORKFLOW_STORAGE_BUSY), while local rebooted host is classified DEAD (WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION)', t => {
  if (process.platform === 'win32') return

  const fx = makeFixture(t, 'dsh-r16-8-foreign-host-')
  const rw = new DshBlobStore({ directory: fx.directory, filesMode: true })
  rw.writeBytes('report.txt', Buffer.from('committed-v1'))
  const ro = new DshBlobStore({ directory: fx.directory, filesMode: true, readOnly: true })
  const roLedger = new TrackedGraphStore({
    projectRoot: fx.storageRoot,
    directory: fx.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    readOnly: true,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })

  const epochPath = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)
  const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
  const deadPid = getDeadPid()

  // Plant odd epoch 3 (in-flight tx on remote host!)
  fs.writeFileSync(
    epochPath,
    JSON.stringify({ seq: 3, txId: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd' }) + '\n',
    { mode: 0o600 },
  )

  // Case A: Foreign host with different `boot` AND `bootId` AND locally-dead PID!
  for (const bootField of ['boot', 'bootId']) {
    fs.writeFileSync(
      ownerPath,
      JSON.stringify({
        host: 'remote-nfs-worker-09.internal',
        pid: deadPid,
        token: '11111111-1111-4111-8111-111111111111',
        [bootField]: '99999999-9999-4999-8999-999999999999',
        acquiredAt: Date.now(),
      }),
      { mode: 0o600 },
    )
    assert.equal(hasLiveBlobsTxWriter(fx.directory), true, `foreign host (${bootField}) must be treated as live`)
    assert.throws(() => ro.list(''), { code: 'WORKFLOW_STORAGE_BUSY' })
    assert.throws(() => ro.readText('report.txt'), { code: 'WORKFLOW_STORAGE_BUSY' })
    assert.throws(() => roLedger.inspect(), { code: 'WORKFLOW_STORAGE_BUSY' })
  }

  // Case B: Same hostname as local, but DIFFERENT `machine` / `machineId` + different `bootId`!
  let hasLocalMachineId = false
  try { hasLocalMachineId = Boolean(fs.readFileSync('/etc/machine-id', 'utf8').trim()) } catch {}
  if (hasLocalMachineId) {
    for (const machineField of ['machine', 'machineId']) {
      fs.writeFileSync(
        ownerPath,
        JSON.stringify({
          host: os.hostname(),
          [machineField]: '0000000000000000000000000000ffff',
          pid: deadPid,
          token: '22222222-2222-4222-8222-222222222222',
          bootId: '88888888-8888-4888-8888-888888888888',
          acquiredAt: Date.now(),
        }),
        { mode: 0o600 },
      )
      assert.equal(hasLiveBlobsTxWriter(fx.directory), true, `foreign ${machineField} must be treated as live`)
      assert.throws(() => ro.list(''), { code: 'WORKFLOW_STORAGE_BUSY' })
    }
  }

  // Direct unit checks on exported `isOwnerRecordLive` / `isOwnerRecordStale` helper in `platform/lease.mjs`
  const fakeCurrent = {
    host: 'node-local',
    machine: 'machine-local',
    boot: 'boot-local',
    pid: process.pid,
    pidNamespace: 'pid:[100]',
  }
  assert.equal(
    isOwnerRecordLive({ host: 'node-remote', machine: 'machine-remote', boot: 'boot-remote', pid: deadPid }, fakeCurrent),
    true,
  )
  assert.equal(
    isOwnerRecordLive({ host: 'node-local', machineId: 'machine-remote', bootId: 'boot-remote', pid: deadPid }, fakeCurrent),
    true,
  )
  assert.equal(
    isOwnerRecordStale({ host: 'node-remote', bootId: 'boot-remote', pid: deadPid }, fakeCurrent),
    false,
  )
  assert.equal(
    isOwnerRecordLive({ host: 'node-local', machine: 'machine-local', bootId: 'boot-prior', pid: process.pid }, fakeCurrent),
    false,
  )

  // Case C (Control): SAME host + matching machine (or absent), DIFFERENT `bootId` -> machine rebooted -> DEAD!
  let hasLocalBootId = false
  try { hasLocalBootId = Boolean(fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim()) } catch {}
  if (hasLocalBootId) {
    fs.writeFileSync(
      ownerPath,
      JSON.stringify({
        host: os.hostname(),
        pid: process.pid, // even if PID collided with a live PID after reboot!
        token: '33333333-3333-4333-8333-333333333333',
        bootId: '77777777-7777-4777-8777-777777777777',
        acquiredAt: Date.now(),
      }),
      { mode: 0o600 },
    )
    assert.equal(hasLiveBlobsTxWriter(fx.directory), false, 'same host with different bootId must be classified dead')
    assert.throws(() => ro.list(''), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => roLedger.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  }
})

// ---------------------------------------------------------------------------
// 5. [Proactive Cross-Pollination — Pi R16 #2 (P1)]
//    Already-open read-only SQLite reader MUST dynamically detect a newly
//    created `blob_tombstones` table so committed tombstones immediately hide
//    stale physical shadow files (`blobs.exists() === false`,
//    `evidence.current().status === 'MISSING'`)!
// ---------------------------------------------------------------------------
test('Pi R16 #2 (P1): already-open read-only SQLite reader dynamically detects newly created blob_tombstones table', async t => {
  if (process.platform === 'win32') return

  const fx = makeFixture(t, 'dsh-r16-pir16-2-dynamic-tombstones-')
  const binding = storageBinding(fx.storageRoot, fx.directory)

  // Step 1: Create a pre-tombstones SQLite DB (drop `blob_tombstones`) + stale physical shadow file
  const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
  try {
    initDb.put('keep.txt', 'KEEP')
  } finally {
    initDb.close()
  }
  const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
  try {
    raw.exec('DROP TABLE blob_tombstones')
    assert.equal(
      raw.prepare("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='blob_tombstones'").get(),
      undefined,
    )
  } finally {
    raw.close()
  }
  fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })
  const shadowPath = path.join(fx.directory, 'legacy-shadow.txt')
  fs.writeFileSync(shadowPath, 'stale-physical-shadow', { mode: 0o600 })
  const shadowSha = sha256('stale-physical-shadow')

  // Step 2: Open a read-only storage adapter BEFORE `blob_tombstones` exists and KEEP IT OPEN!
  const roAdapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
    readOnly: true,
  })
  try {
    assert.equal(roAdapter._storage.db.hasTombstonesTable, false)
    assert.equal(roAdapter.blobs.exists('legacy-shadow.txt'), true)
    assert.equal(
      roAdapter.evidence.current('ledger', { kind: 'artifact', ref: 'legacy-shadow.txt', sha256: shadowSha }).status,
      'UNCHANGED',
    )

    // Step 3: While `roAdapter` remains open, a writable adapter opens (creating `blob_tombstones`)
    // and deletes `legacy-shadow.txt` while physical unlink fails with EBUSY (leaving physical shadow on disk!).
    const rwAdapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
    })
    const origUnlink = fs.unlinkSync
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
      if (path.resolve(String(p)) === shadowPath) {
        throw Object.assign(new Error('EBUSY: shadow locked on disk'), { code: 'EBUSY' })
      }
      return origUnlink(p)
    })
    try {
      rwAdapter.blobs.delete('legacy-shadow.txt')
    } finally {
      unlinkSpy.mock.restore()
      await rwAdapter.close()
    }
    assert.equal(fs.existsSync(shadowPath), true, 'physical shadow remains on disk after EBUSY unlink')

    // Step 4: ALREADY-OPEN `roAdapter` MUST immediately detect `blob_tombstones` and observe the tombstone!
    assert.equal(roAdapter.blobs.exists('legacy-shadow.txt'), false, 'open read-only blobs.exists() must see committed tombstone')
    assert.equal(roAdapter._storage.db.hasTombstonesTable, true, 'hasTombstonesTable must flip true dynamically')
    assert.equal(roAdapter.blobs.stat('legacy-shadow.txt'), null)
    assert.deepEqual(roAdapter.blobs.list(''), ['keep.txt'])
    assert.throws(() => roAdapter.blobs.readText('legacy-shadow.txt'), { code: 'ENOENT' })
    assert.equal(
      roAdapter.evidence.current('ledger', { kind: 'artifact', ref: 'legacy-shadow.txt', sha256: shadowSha }).status,
      'MISSING',
      'open read-only evidence.current() must report MISSING once tombstone commits',
    )
  } finally {
    await roAdapter.close()
  }
})

// ---------------------------------------------------------------------------
// 6. [Proactive Cross-Pollination — OC R13 #3 (P2) & OC R13 #5 (P2)]
//    (a) OC R13 #3: Concurrent `ALTER TABLE files ADD COLUMN origin` between
//        5-column `temp.files` view creation and `hasOriginColumn` inspection
//        MUST NOT cause `no such column: f.origin`!
//    (b) OC R13 #5: Writable `ledger.read(cachedInspection)` overload MUST
//        drain pending file lease / epoch repairs at the very top!
// ---------------------------------------------------------------------------
test('OC R13 #3 & #5 (P2): read-only temp.files matches effective PRAGMA table_info(files) under concurrent ALTER TABLE ADD COLUMN origin, and writable ledger.read(inspection) drains pending repairs', async t => {
  if (process.platform === 'win32') return

  // Part A (OC R13 #3): 5-column pre-origin DB + legacy row raced by concurrent ALTER TABLE ADD COLUMN origin
  {
    const fx = makeFixture(t, 'dsh-r16-ocr13-3-origin-race-')
    const binding = 'ocr13-3-origin-binding'
    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put('legacy/item.txt', 'LEGACY-ORIGIN-RACE')
    } finally {
      initDb.close()
    }
    // Rebuild `files` as legacy 5-column schema (WITHOUT `origin`) + legacy backslash row
    const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    try {
      raw.exec(`
        PRAGMA foreign_keys=OFF;
        BEGIN IMMEDIATE;
        CREATE TABLE files_old(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
          generation INTEGER NOT NULL, updated INTEGER NOT NULL) WITHOUT ROWID;
        INSERT INTO files_old(name, parent, doc, generation, updated)
          SELECT 'legacy\\item.txt', 'legacy', doc, generation, updated FROM files WHERE name='legacy/item.txt';
        DROP TABLE files;
        ALTER TABLE files_old RENAME TO files;
        CREATE INDEX file_directory ON files(parent, name);
        CREATE INDEX files_doc ON files(doc);
        COMMIT;
      `)
    } finally {
      raw.close()
    }

    // Intercept `repairLegacyPaths()` right after it builds the 5-column `temp.files` view
    // to simulate a concurrent writer executing `ALTER TABLE files ADD COLUMN origin`!
    const origRepair = WorkflowDatabase.prototype.repairLegacyPaths
    let altered = false
    const spy = t.mock.method(WorkflowDatabase.prototype, 'repairLegacyPaths', function patchedRepair(...args) {
      const res = origRepair.apply(this, args)
      if (this.readOnly && !altered) {
        altered = true
        const racer = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
        try {
          racer.exec("ALTER TABLE files ADD COLUMN origin TEXT NOT NULL DEFAULT 'public'")
        } finally {
          racer.close()
        }
      }
      return res
    })

    let ro = null
    try {
      ro = new WorkflowDatabase(fx.directory, binding, {
        readOnly: true,
        platform: 'linux',
        preservePosixBackslash: true,
      })
    } finally {
      spy.mock.restore()
    }
    try {
      assert.equal(altered, true)
      assert.equal(ro.hasOriginColumn, false, 'hasOriginColumn must match effective 5-column temp.files view')
      assert.equal(ro.read('legacy/item.txt').toString(), 'LEGACY-ORIGIN-RACE')
      assert.equal(ro.info('legacy/item.txt', { publicOnly: true })?.origin, 'public')
      assert.deepEqual(ro.list('.', { publicOnly: true }), ['legacy'])
      assert.equal(ro.hasVirtualDirectory('legacy', { publicOnly: true }), true)
    } finally {
      ro.close()
    }
  }

  // Part B (OC R13 #5): Writable `ledger.read(cachedInspection)` drains pending epoch/lease repairs at top!
  {
    const fx = makeFixture(t, 'dsh-r16-ocr13-5-read-inspection-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    const ledger = adapter.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
    const flockSpy = hideFlock(t)
    try {
      const doc1 = ledger.compareAndSwap(0, () => ({ revision: 1, label: 'v1' }))
      const cachedInspection = ledger.inspect()
      assert.equal(cachedInspection.presence.state, 'READY')
      assert.equal(readBlobsTxEpoch(fx.directory).seq, 2)

      // Trigger a deferred rollback repair on `.blobs-tx.lock` (epoch stranded at odd 3)
      const inj = injectBeginAndRollbackFsyncEio(t, fx.directory, 3, { failBudget: 2 })
      try {
        assert.throws(() => adapter.blobs.writeBytes('pending.txt', Buffer.from('x')), { code: 'EIO' })
      } finally {
        inj.spy.mock.restore()
      }
      assert.equal(readBlobsTxEpoch(fx.directory).seq, 3)
      assert.equal(fs.existsSync(ownerPath), true)
      assert.equal(hasPendingFileLeases(fx.directory), true)

      // Calling `ledger.read(cachedInspection)` MUST drain pending repairs BEFORE returning!
      const state = ledger.read(cachedInspection)
      assert.deepEqual(state, doc1)
      assert.equal(readBlobsTxEpoch(fx.directory).seq, 2, 'ledger.read(cachedInspection) must drain pending epoch repair')
      assert.equal(fs.existsSync(ownerPath), false, 'ledger.read(cachedInspection) must release pending .blobs-tx.lock.owner')
      assert.equal(hasPendingFileLeases(fx.directory), false)
      await adapter.close()
    } finally {
      flockSpy.mock.restore()
      flushPendingFileLeases(fx.directory)
    }
  }
})
