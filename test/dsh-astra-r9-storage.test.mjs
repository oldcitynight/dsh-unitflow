// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { Worker } from 'node:worker_threads'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { digest } from 'unitflow-core/graph'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { DshBlobStore } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { WorkflowDatabase, sha256 } from '../workflow-database.mjs'
import { openWorkflowStorage, storageBinding, storePathKey } from '../workflow-io.mjs'
import {
  TrackedGraphStore,
  graphWitnessBinding,
  legacyGraphWitnessBinding,
} from '../graph-presence.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  FileGraphStore,
  isReservedLedgerKey,
  readBlobsTxEpoch,
  witnessDirectoryBinding,
} from '../platform/store.mjs'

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


const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

function makeFixture(t, prefix = 'dsh-r9-storage-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const projectRoot = path.join(base, 'project')
  const storageRoot = path.join(base, 'storage')
  const directory = path.join(storageRoot, 'workflow')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  t.after(() => __ufWinSafeRm(base))
  return { base, projectRoot, storageRoot, directory }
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

function installScopedCaseInsensitiveMock(t, ciDirs) {
  const ciDirSet = new Set(ciDirs.map(d => path.resolve(d)))
  const resolveCi = p => {
    const str = path.resolve(String(p))
    const parent = path.dirname(str)
    if (!ciDirSet.has(parent)) return p
    const base = path.basename(str)
    if (base.startsWith('.blobs-tx.') || base.startsWith('.tmp-') || base.startsWith('.exclusive-publish-')) return p
    try {
      const entries = fs.readdirSync(parent)
      const match = entries.find(e => e.normalize('NFC').toLowerCase() === base.normalize('NFC').toLowerCase())
      if (match) return path.join(parent, match)
    } catch {}
    return p
  }
  const origLstat = fs.lstatSync
  const origOpen = fs.openSync
  const origRename = fs.renameSync
  const origUnlink = fs.unlinkSync
  const origRealpath = fs.realpathSync
  const spies = [
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(resolveCi(p), opts)),
    t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(resolveCi(p), flags, mode)),
    t.mock.method(fs, 'renameSync', (a, b) => origRename(resolveCi(a), resolveCi(b))),
    t.mock.method(fs, 'unlinkSync', p => origUnlink(resolveCi(p))),
    t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(resolveCi(p), opts)),
  ]
  return () => {
    for (let i = spies.length - 1; i >= 0; i--) spies[i].mock.restore()
  }
}

// ---------------------------------------------------------------------------
// 1. [DSH R9 P1 #1 + Pi R6 #3, #4 + OC R7 P1 #4]
//    Per-parent-directory case-sensitivity probing, zero hard-link aliasing,
//    and component-by-component key canonicalization
// ---------------------------------------------------------------------------
test('DSH R9 #1, Pi R6 #3/#4 & OC R7 #4: hard-link rollback preserves both entries, mixed CI/CS child dir probes per-directory (never hardcoding win32), and component-by-component canonicalization separates Jobs/item vs jobs/item', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem or POSIX umask (covered on ubuntu-latest & macos-latest)' : false }, t => {
  // Part A [DSH R9 P1 #1]: Case-sensitive store with hard links Receipt & receipt sharing an inode
  // Outer deletes Receipt, nested child commits delete('receipt'), outer aborts -> BOTH restored!
  const fxHL1 = makeFixture(t, 'dsh-r9-1-hl-del-')
  const receiptUpper = path.join(fxHL1.directory, 'Receipt')
  const receiptLower = path.join(fxHL1.directory, 'receipt')
  fs.writeFileSync(receiptUpper, 'shared-hardlink-body', { mode: 0o600 })
  fs.linkSync(receiptUpper, receiptLower)
  assert.equal(fs.lstatSync(receiptUpper, { bigint: true }).ino, fs.lstatSync(receiptLower, { bigint: true }).ino)

  const hlStore1 = new DshBlobStore({ directory: fxHL1.directory })
  assert.throws(
    () => hlStore1.tx(() => {
      hlStore1.delete('Receipt')
      hlStore1.tx(() => {
        hlStore1.delete('receipt')
      })
      assert.equal(hlStore1.exists('Receipt'), false)
      assert.equal(hlStore1.exists('receipt'), false)
      throw new Error('outer-abort-hardlinks')
    }),
    /outer-abort-hardlinks/,
  )
  assert.equal(fs.existsSync(receiptUpper), true, 'Receipt must be restored after nested hard-link delete abort')
  assert.equal(fs.existsSync(receiptLower), true, 'receipt must ALSO be restored (never merged by shared inode)')
  assert.equal(fs.readFileSync(receiptUpper, 'utf8'), 'shared-hardlink-body')
  assert.equal(fs.readFileSync(receiptLower, 'utf8'), 'shared-hardlink-body')

  // Part B [Pi R6 #3]: Replacing hard links report & REPORT on a case-sensitive store & aborting
  // must restore BOTH report="old" AND REPORT="old"!
  const fxHL2 = makeFixture(t, 'dsh-r9-pi3-hl-rep-')
  const reportLower = path.join(fxHL2.directory, 'report')
  const reportUpper = path.join(fxHL2.directory, 'REPORT')
  fs.writeFileSync(reportLower, 'old', { mode: 0o600 })
  fs.linkSync(reportLower, reportUpper)
  assert.equal(fs.lstatSync(reportLower, { bigint: true }).ino, fs.lstatSync(reportUpper, { bigint: true }).ino)

  const hlStore2 = new DshBlobStore({ directory: fxHL2.directory })
  assert.throws(
    () => hlStore2.tx(() => {
      hlStore2.writeBytes('report', Buffer.from('new-lower'))
      hlStore2.writeBytes('REPORT', Buffer.from('new-upper'))
      assert.equal(hlStore2.readText('report'), 'new-lower')
      assert.equal(hlStore2.readText('REPORT'), 'new-upper')
      throw new Error('abort-replace-hardlinks')
    }),
    /abort-replace-hardlinks/,
  )
  assert.equal(fs.readFileSync(reportLower, 'utf8'), 'old', 'report must restore old')
  assert.equal(fs.readFileSync(reportUpper, 'utf8'), 'old', 'REPORT must restore old')

  // Part C [Pi R6 #4]: Case-insensitive root with case-sensitive child dir sub/ containing a & A
  // (also verified under darwin platform spoof to confirm zero platform hardcoding!)
  // -> outer deletes sub/a, nested deletes sub/A, outer aborts -> BOTH sub/a AND sub/A restored!
  const fxMixed = makeFixture(t, 'dsh-r9-pi4-mixed-')
  const childDir = path.join(fxMixed.directory, 'sub')
  fs.mkdirSync(childDir, { mode: 0o700 })
  fs.writeFileSync(path.join(fxMixed.directory, 'RootFile'), 'root-ci', { mode: 0o600 })
  fs.writeFileSync(path.join(childDir, 'a'), 'lower-a', { mode: 0o600 })
  fs.writeFileSync(path.join(childDir, 'A'), 'upper-A', { mode: 0o600 })
  const restoreRootCI = installScopedCaseInsensitiveMock(t, [fxMixed.directory])
  const origPlatformDesc = Object.getOwnPropertyDescriptor(process, 'platform')
  Object.defineProperty(process, 'platform', { value: 'darwin', configurable: true })
  try {
    const mixedStore = new DshBlobStore({ directory: fxMixed.directory })
    assert.throws(
      () => mixedStore.tx(() => {
        mixedStore.delete('sub/a')
        mixedStore.tx(() => {
          mixedStore.delete('sub/A')
        })
        assert.equal(mixedStore.exists('sub/a'), false)
        assert.equal(mixedStore.exists('sub/A'), false)
        throw new Error('abort-mixed-cs-child')
      }),
      /abort-mixed-cs-child/,
    )
  } finally {
    Object.defineProperty(process, 'platform', origPlatformDesc)
    restoreRootCI()
  }
  assert.equal(fs.readFileSync(path.join(childDir, 'a'), 'utf8'), 'lower-a', 'sub/a must be restored')
  assert.equal(fs.readFileSync(path.join(childDir, 'A'), 'utf8'), 'upper-A', 'sub/A must be restored')

  // Part D [OC R7 P1 #4]: Case-sensitive root with TWO case-insensitive child dirs Jobs/ and jobs/
  // Jobs/item and jobs/item MUST NEVER collide, while Jobs/item and Jobs/ITEM DO alias!
  const fxComp = makeFixture(t, 'dsh-r9-oc4-comp-')
  const jobsUpper = path.join(fxComp.directory, 'Jobs')
  const jobsLower = path.join(fxComp.directory, 'jobs')
  fs.mkdirSync(jobsUpper, { mode: 0o700 })
  fs.mkdirSync(jobsLower, { mode: 0o700 })
  fs.writeFileSync(path.join(jobsUpper, 'item'), 'upper-dir-item', { mode: 0o600 })
  fs.writeFileSync(path.join(jobsLower, 'item'), 'lower-dir-item', { mode: 0o600 })
  const restoreChildCI = installScopedCaseInsensitiveMock(t, [jobsUpper, jobsLower])
  try {
    const compStore = new DshBlobStore({ directory: fxComp.directory })
    assert.throws(
      () => compStore.tx(() => {
        compStore.writeBytes('Jobs/item', Buffer.from('mut-upper-1'))
        compStore.writeBytes('Jobs/ITEM', Buffer.from('mut-upper-2'))
        compStore.tx(() => {
          compStore.delete('jobs/item')
        })
        assert.equal(compStore.exists('jobs/item'), false)
        throw new Error('abort-comp-canon')
      }),
      /abort-comp-canon/,
    )
  } finally {
    restoreChildCI()
  }
  assert.equal(fs.readFileSync(path.join(jobsUpper, 'item'), 'utf8'), 'upper-dir-item', 'Jobs/item must restore original bytes')
  assert.equal(fs.readFileSync(path.join(jobsLower, 'item'), 'utf8'), 'lower-dir-item', 'jobs/item must NEVER collide with Jobs/item')
})

// ---------------------------------------------------------------------------
// 2. [DSH R9 P1 #2, #3 & P2 #7]
//    Failed rollback leaves ODD epoch, stranded ODD epoch fails closed for BOTH
//    writable readers & mutators, and absent rootDir never runs unguarded
// ---------------------------------------------------------------------------
test('DSH R9 #2, #3 & #7: failed rollback leaves ODD rollback_failed epoch, stranded ODD epoch fails closed for writable readers and mutators without advancing to even, and absent rootDir concurrent creation never leaks epoch-1 bytes', t => {
  // Part A [DSH R9 P1 #2]: Rollback failure leaves .blobs-tx.epoch at ODD seq with state='rollback_failed'
  const fx2 = makeFixture(t, 'dsh-r9-2-rb-fail-')
  const store2 = new DshBlobStore({ directory: fx2.directory })
  const reader2 = new DshBlobStore({ directory: fx2.directory })
  store2.writeBytes('keep.txt', Buffer.from('committed-keep'))
  const draftPath = path.join(fx2.directory, 'draft.txt')
  const origUnlink = fs.unlinkSync
  const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
    if (path.resolve(String(p)) === draftPath) {
      throw Object.assign(new Error('EIO: cannot unlink draft'), { code: 'EIO' })
    }
    return origUnlink(p)
  })
  let caught = null
  try {
    try {
      store2.tx(() => {
        store2.writeBytes('draft.txt', Buffer.from('uncommitted-draft'))
        throw new Error('abort-tx-rb-fail')
      })
    } catch (err) {
      caught = err
    }
  } finally {
    unlinkSpy.mock.restore()
  }
  assert.ok(caught instanceof AggregateError, 'failed rollback must throw AggregateError')
  const epAfterFail = readBlobsTxEpoch(fx2.directory)
  assert.equal(epAfterFail.exists, true)
  assert.equal(epAfterFail.seq % 2, 1, 'failed rollback MUST leave .blobs-tx.epoch at ODD seq')
  assert.equal(epAfterFail.state, 'rollback_failed')

  // Read-only reader MUST fail closed instead of certifying uncommitted draft bytes!
  const lockFile2 = path.join(fx2.directory, '.blobs-tx.lock')
  const origOpen = fs.openSync
  const roSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    if (path.resolve(String(p)) === lockFile2) {
      throw Object.assign(new Error('EROFS: read-only'), { code: 'EROFS' })
    }
    return origOpen(p, flags, mode)
  })
  try {
    assert.throws(() => reader2.readText('draft.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => reader2.readText('keep.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  } finally {
    roSpy.mock.restore()
  }

  // Writable reader AND writable mutator MUST ALSO fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
  assert.throws(() => reader2.readText('draft.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => reader2.list(''), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => store2.writeBytes('other.txt', Buffer.from('unrelated')), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => store2.delete('keep.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.equal(readBlobsTxEpoch(fx2.directory).seq, epAfterFail.seq, 'failed mutator must NOT advance odd epoch to even')

  // Part B [DSH R9 P1 #3]: Stranded ODD epoch from crashed writer (no .blobs-tx.lock.owner, no state field)
  const fx3 = makeFixture(t, 'dsh-r9-3-stranded-')
  const writer3 = new DshBlobStore({ directory: fx3.directory })
  const reader3 = new DshBlobStore({ directory: fx3.directory })
  writer3.writeBytes('committed.txt', Buffer.from('v1'))
  const epochFile3 = path.join(fx3.directory, BLOBS_TX_EPOCH_FILE)
  fs.writeFileSync(epochFile3, JSON.stringify({ seq: 3, txId: 'crashed-writer-3' }) + '\n', { mode: 0o600 })
  assert.equal(fs.existsSync(path.join(fx3.directory, '.blobs-tx.lock.owner')), false)

  // Writable readers fail closed
  assert.throws(() => reader3.readText('committed.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => reader3.exists('committed.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => reader3.stat('committed.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => reader3.list(''), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => reader3.readRange('committed.txt', 0, 2), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => reader3.usageBytes(''), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })

  // Writable mutators fail closed and NEVER advance seq 3 -> 4
  assert.throws(() => writer3.writeBytes('unrelated.txt', Buffer.from('nope')), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => writer3.delete('nonexistent.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => writer3.tx(() => writer3.writeBytes('tx.txt', Buffer.from('nope'))), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  const ledger3 = new FileGraphStore({
    projectRoot: fx3.storageRoot,
    directory: fx3.directory,
    fileName: 'dynamic-context.json',
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  assert.throws(() => ledger3.compareAndSwap(0, () => ({ revision: 1 })), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.equal(readBlobsTxEpoch(fx3.directory).seq, 3, 'stranded odd epoch 3 MUST remain 3 (never silently bumped to 4)')

  // Part C [DSH R9 P2 #7]: Absent rootDir concurrent creation during #withFilesReadIsolation
  // Writer creates rootDir + epoch 1 (ODD) + tentative 'draft' right after negative check!
  const fx7 = makeFixture(t, 'dsh-r9-7-absent-dir-')
  fs.rmSync(fx7.directory, { recursive: true, force: true })
  assert.equal(fs.existsSync(fx7.directory), false)
  const absentReader = new DshBlobStore({ directory: fx7.directory })
  // Clean absent dir reads succeed without creating directory on disk
  assert.equal(absentReader.exists('doc.txt'), false)
  assert.equal(absentReader.exists(''), false)
  assert.equal(absentReader.stat('doc.txt'), null)
  assert.deepEqual(absentReader.list(''), [])
  assert.equal(absentReader.usageBytes(''), 0)
  assert.throws(() => absentReader.readText('doc.txt'), { code: 'ENOENT' })
  assert.equal(fs.existsSync(fx7.directory), false, 'absent-dir reads must not create directory')

  // Now simulate concurrent writer creating rootDir + epoch 1 + tentative 'draft' between rootBefore and rootAfter!
  const origLstat = fs.lstatSync
  let racedRootCreate = false
  const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (!racedRootCreate && path.resolve(String(p)) === fx7.directory) {
      racedRootCreate = true
      // Return absent on rootBefore, while concurrently creating rootDir + odd epoch 1 + tentative draft!
      fs.mkdirSync(fx7.directory, { recursive: true, mode: 0o700 })
      fs.writeFileSync(path.join(fx7.directory, BLOBS_TX_EPOCH_FILE), JSON.stringify({ seq: 1, txId: 'ep1-tentative' }) + '\n', { mode: 0o600 })
      fs.writeFileSync(path.join(fx7.directory, 'doc.txt'), 'epoch-1-tentative-draft', { mode: 0o600 })
      return undefined
    }
    return origLstat(p, opts)
  })
  try {
    assert.throws(
      () => absentReader.readText('doc.txt'),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
      'concurrent root creation with epoch-1 tentative bytes must loop into lock and fail closed (never expose draft)',
    )
    assert.equal(racedRootCreate, true)
  } finally {
    lstatSpy.mock.restore()
  }

  // Also test withReadIsolation(fn) (e.g. evidence.readText) when rootDir appears mid-fn()!
  const fx7b = makeFixture(t, 'dsh-r9-7-ev-absent-')
  const adapter7b = createDshStorageAdapter({
    projectRoot: fx7b.projectRoot,
    storageRoot: fx7b.storageRoot,
    directory: fx7b.directory,
    storageFormat: 'files',
  })
  fs.rmSync(fx7b.directory, { recursive: true, force: true })
  let evRaceHit = false
  try {
    assert.throws(
      () => adapter7b.blobs.withReadIsolation(() => {
        if (!evRaceHit) {
          evRaceHit = true
          fs.mkdirSync(fx7b.directory, { recursive: true, mode: 0o700 })
          fs.writeFileSync(path.join(fx7b.directory, BLOBS_TX_EPOCH_FILE), JSON.stringify({ seq: 1, txId: 'ep1-ev' }) + '\n', { mode: 0o600 })
          fs.writeFileSync(path.join(fx7b.directory, 'doc.txt'), 'uncommitted-ev-draft', { mode: 0o600 })
          return 'uncommitted-ev-draft'
        }
        return fs.readFileSync(path.join(fx7b.directory, 'doc.txt'), 'utf8')
      }),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
      'withReadIsolation must discard unguarded absent-dir fn() result when rootDir appears concurrently',
    )
    assert.equal(evRaceHit, true)
  } finally {
    adapter7b.close()
  }
})

// ---------------------------------------------------------------------------
// 3. [DSH R9 P2 #8, #9 + Pi R6 #1]
//    No constructor-time reservation, compareAndSwapPrepared same-thread
//    reentrancy (while still fencing different adapters/workers), and losing/ENOSPC
//    PREPARED witness cleanup
// ---------------------------------------------------------------------------
test('DSH R9 #8/#9 & Pi R6 #1: openLedger never hides existing public blob before commit, compareAndSwapPrepared allows same-adapter reentrant evidence/blob reads while fencing other adapters/workers, and pre-publish abort cleans rev-1 PREPARED witness', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, async t => {
  // Part A [DSH R9 P2 #8]: Opening named ledger audit.json MUST NOT hide existing public blob audit.json
  const fx8 = makeFixture(t, 'dsh-r9-8-no-ctor-res-')
  const adapter8 = createDshStorageAdapter({
    projectRoot: fx8.projectRoot,
    storageRoot: fx8.storageRoot,
    directory: fx8.directory,
    storageFormat: 'files',
  })
  try {
    adapter8.blobs.writeBytes('audit.json', Buffer.from('public-audit-blob'))
    const auditLedger = adapter8.openLedger({
      fileName: 'audit.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    assert.equal(fs.existsSync(path.join(fx8.directory, '.workflow-ledgers.json')), false, 'openLedger must NOT create .workflow-ledgers.json')
    assert.equal(isReservedLedgerKey(fx8.directory, 'audit.json'), false, 'openLedger must NOT reserve audit.json before commit')
    assert.equal(adapter8.blobs.list('').includes('audit.json'), true, 'existing public blob audit.json must stay listed')
    assert.equal(adapter8.blobs.readText('audit.json'), 'public-audit-blob', 'existing public blob audit.json must stay readable')
    assert.equal(adapter8.evidence.readText('ledger', 'audit.json'), 'public-audit-blob')
    // Failed first CAS against existing public blob also leaves audit.json unreserved & untouched!
    assert.throws(() => auditLedger.compareAndSwap(0, () => ({ revision: 1, takeover: true })))
    assert.equal(isReservedLedgerKey(fx8.directory, 'audit.json'), false)
    assert.equal(adapter8.blobs.readText('audit.json'), 'public-audit-blob')
  } finally {
    await adapter8.close()
  }

  // Part B [DSH R9 P2 #9]: compareAndSwapPrepared same-thread reentrancy for adapterA,
  // while fencing different adapterB immediately with EBUSY and cross-worker via .blobs-tx.lock!
  const fx9 = makeFixture(t, 'dsh-r9-9-reentrant-')
  const cfg9 = {
    projectRoot: fx9.projectRoot,
    storageRoot: fx9.storageRoot,
    directory: fx9.directory,
    storageFormat: 'files',
  }
  const adapterA = createDshStorageAdapter(cfg9)
  const adapterB = createDshStorageAdapter(cfg9)
  try {
    const payload = Buffer.from('verified-ledger-evidence')
    const payloadSha = sha256(payload)
    adapterA.blobs.writeBytes('proof.txt', payload)
    const ledgerA = adapterA.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const startedAt = Date.now()
    let verifiedInsidePrepare = null
    let blobReadInsidePrepare = null
    const committed = ledgerA.compareAndSwapPrepared(
      0,
      () => ({ revision: 1, evidence: 'proof.txt' }),
      () => {
        // Same adapter synchronous reads inside prepare() MUST succeed immediately (no 5s EBUSY deadlock!)
        verifiedInsidePrepare = adapterA.evidence.verify('ledger', {
          kind: 'artifact',
          ref: 'proof.txt',
          sha256: payloadSha,
        })
        blobReadInsidePrepare = adapterA.blobs.readText('proof.txt')
        assert.equal(adapterA.evidence.readText('ledger', 'proof.txt'), 'verified-ledger-evidence')
        // Different adapterB on the same thread MUST STILL be fenced immediately with EBUSY!
        assert.throws(() => adapterB.evidence.verify('ledger', { kind: 'artifact', ref: 'proof.txt', sha256: payloadSha }), { code: 'EBUSY' })
        assert.throws(() => adapterB.blobs.readBytes('proof.txt'), { code: 'EBUSY' })
      },
    )
    const elapsedMs = Date.now() - startedAt
    assert.equal(committed.revision, 1)
    assert.equal(verifiedInsidePrepare?.sha256, payloadSha)
    assert.equal(blobReadInsidePrepare, 'verified-ledger-evidence')
    assert.ok(elapsedMs < 2000, `expected fast reentrant prepare (<2000ms), took ${elapsedMs}ms`)
  } finally {
    await adapterA.close()
    await adapterB.close()
  }

  // Part C [Pi R6 #1]: Rev-1 pre-publish abort (ENOSPC in stageTemp, EEXIST/CAS_CONFLICT in atomicPublishExclusive,
  // ENOSPC in persistReservedLedgerFileLocked) cleans up rev-1 PREPARED witness cleanly;
  // POST-publish syncDirectory failure preserves PREPARED witness for reconciliation!
  // C1: ENOSPC in stageTemp
  {
    const fxC1 = makeFixture(t, 'dsh-r9-pi1-enospc-tmp-')
    const adapterC1 = createDshStorageAdapter({
      projectRoot: fxC1.projectRoot,
      storageRoot: fxC1.storageRoot,
      directory: fxC1.directory,
      storageFormat: 'files',
    })
    try {
      const ledgerC1 = adapterC1.openLedger({
        fileName: 'custom-c1.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      const origOpen = fs.openSync
      const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
        if (path.dirname(path.resolve(String(p))) === fxC1.directory && path.basename(String(p)).startsWith('.transaction-graph-')) {
          throw Object.assign(new Error('ENOSPC: staging ledger tmp failed'), { code: 'ENOSPC' })
        }
        return origOpen(p, flags, mode)
      })
      try {
        assert.throws(() => ledgerC1.compareAndSwap(0, () => ({ revision: 1, label: 'c1' })), { code: 'ENOSPC' })
      } finally {
        openSpy.mock.restore()
      }
      assert.equal(ledgerC1.inspect().presence.state, 'NEVER_CREATED', 'rev-1 ENOSPC before publish must clean PREPARED witness')
      assert.equal(isReservedLedgerKey(fxC1.directory, 'custom-c1.json'), false)
      // Retry succeeds cleanly on the same ledger handle!
      const okDoc = ledgerC1.compareAndSwap(0, () => ({ revision: 1, label: 'c1-retry' }))
      assert.equal(okDoc.label, 'c1-retry')
      assert.equal(ledgerC1.inspect().presence.state, 'READY')
    } finally {
      await adapterC1.close()
    }
  }

  // C2: Lockless wx public blob wins EEXIST right before atomicPublishExclusive
  {
    const fxC2 = makeFixture(t, 'dsh-r9-pi1-eexist-')
    const adapterC2 = createDshStorageAdapter({
      projectRoot: fxC2.projectRoot,
      storageRoot: fxC2.storageRoot,
      directory: fxC2.directory,
      storageFormat: 'files',
    })
    try {
      const ledgerC2 = adapterC2.openLedger({
        fileName: 'raced-c2.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      const targetC2 = path.join(fxC2.directory, 'raced-c2.json')
      const origLink = fs.linkSync
      let injected = false
      const linkSpy = t.mock.method(fs, 'linkSync', (src, dst) => {
        if (!injected && path.resolve(String(dst)) === targetC2) {
          injected = true
          const fd = fs.openSync(targetC2, 'wx', 0o600)
          try { fs.writeFileSync(fd, 'public-winner-c2') } finally { fs.closeSync(fd) }
        }
        return origLink(src, dst)
      })
      try {
        assert.throws(() => ledgerC2.compareAndSwap(0, () => ({ revision: 1, label: 'loser' })), { code: 'CAS_CONFLICT' })
      } finally {
        linkSpy.mock.restore()
      }
      assert.equal(injected, true)
      assert.equal(isReservedLedgerKey(fxC2.directory, 'raced-c2.json'), false, 'losing EEXIST must roll back .workflow-ledgers.json')
      assert.equal(fs.existsSync(path.join(fxC2.directory, '.workflow-ledgers.json')), false)
      assert.equal(adapterC2.blobs.readText('raced-c2.json'), 'public-winner-c2', 'winning public blob must remain visible & intact')
      // Witness must have been cleaned up (NOT COMMIT_REQUIRES_RECONCILIATION!)
      const insp = ledgerC2.inspect()
      assert.notEqual(insp.presence.state, 'COMMIT_REQUIRES_RECONCILIATION')
      assert.equal(insp.presence.state, 'UNVERIFIED_GRAPH_DATA')
    } finally {
      await adapterC2.close()
    }
  }

  // C3: Safety control — POST-publish syncDirectory EIO MUST preserve rev-1 PREPARED witness for reconciliation!
  {
    const fxC3 = makeFixture(t, 'dsh-r9-pi1-postpub-')
    const adapterC3 = createDshStorageAdapter({
      projectRoot: fxC3.projectRoot,
      storageRoot: fxC3.storageRoot,
      directory: fxC3.directory,
      storageFormat: 'files',
    })
    try {
      const ledgerC3 = adapterC3.openLedger({
        fileName: 'dynamic-context.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      const targetC3 = path.join(fxC3.directory, 'dynamic-context.json')
      const origFsync = fs.fsyncSync
      let postPublishHit = false
      const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
        if (!postPublishHit && fs.existsSync(targetC3)) {
          const st = fs.fstatSync(fd)
          if (st.isDirectory()) {
            postPublishHit = true
            throw Object.assign(new Error('EIO: post-publish syncDirectory'), { code: 'EIO' })
          }
        }
        return origFsync(fd)
      })
      try {
        assert.throws(() => ledgerC3.compareAndSwap(0, () => ({ revision: 1, label: 'post-pub-reconcile' })), { code: 'EIO' })
      } finally {
        fsyncSpy.mock.restore()
      }
      assert.equal(postPublishHit, true)
      // PREPARED witness survived post-publish error and reconciles cleanly into READY!
      assert.equal(ledgerC3.inspect().presence.state, 'READY')
      assert.deepEqual(ledgerC3.read(), { revision: 1, label: 'post-pub-reconcile' })
    } finally {
      await adapterC3.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R9 P2 #10 + Pi R6 #5, #8]
//    Scoped witness metadata (scope.json), sibling isolation, legacy scope.json
//    cleanup, and non-ENOENT EIO/ELOOP propagation in hasLegacy()
// ---------------------------------------------------------------------------
test('DSH R9 #10 & Pi R6 #5/#8: scope.json scopes named witnesses to owning workflow directory without affecting sibling auto/sqlite dirs, cleans up on legacy retirement, and propagates EIO/ELOOP in hasLegacy()', async t => {
  const fx = makeFixture(t, 'dsh-r9-10-scoped-')
  const dirA = path.join(fx.storageRoot, 'workflow-a')
  const dirB = path.join(fx.storageRoot, 'workflow-b')
  const dirC = path.join(fx.storageRoot, 'workflow-c')
  fs.mkdirSync(dirA, { recursive: true, mode: 0o700 })
  fs.mkdirSync(dirB, { recursive: true, mode: 0o700 })
  fs.mkdirSync(dirC, { recursive: true, mode: 0o700 })

  // Workflow A commits a named files-mode ledger
  const adapterA = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: dirA,
    storageFormat: 'files',
  })
  const ledgerA = adapterA.openLedger({
    fileName: 'audit-a.json',
    codec: null,
    validate: genericValidate,
    validateUpdate: genericUpdateValidate,
  })
  const docA = ledgerA.compareAndSwap(0, () => ({ revision: 1, owner: 'A' }))
  await adapterA.close()

  // Verify scope.json exists alongside witness.json and witness.json is unmodified
  const bindingA = graphWitnessBinding(fx.storageRoot, dirA, 'audit-a.json')
  const witnessDirA = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', bindingA)
  const scopePathA = path.join(witnessDirA, 'scope.json')
  assert.equal(fs.existsSync(scopePathA), true, 'scope.json must be written alongside witness.json')
  const scopeA = JSON.parse(fs.readFileSync(scopePathA, 'utf8'))
  assert.equal(scopeA.version, 1)
  assert.equal(scopeA.directoryBinding, witnessDirectoryBinding(dirA))
  const witnessJsonA = JSON.parse(fs.readFileSync(path.join(witnessDirA, 'witness.json'), 'utf8'))
  assert.equal(witnessJsonA.directoryBinding, undefined, 'witness.json itself must remain unmodified')

  // Sibling empty Workflow B under storageFormat:'auto' selects SQLite (NOT forced to files!)
  const adapterB = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: dirB,
    storageFormat: 'auto',
  })
  try {
    assert.ok(adapterB._storage, 'Workflow A named witness MUST NOT force sibling Workflow B into files mode')
    assert.equal(fs.existsSync(path.join(dirB, 'workflow.sqlite')), true)
  } finally {
    await adapterB.close()
  }

  // Sibling empty Workflow C under explicit storageFormat:'sqlite' succeeds with ZERO conflict!
  const adapterC = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: dirC,
    storageFormat: 'sqlite',
  })
  try {
    assert.ok(adapterC._storage, 'Workflow A named witness MUST NOT trigger WORKFLOW_STORAGE_FORMAT_CONFLICT on sibling Workflow C')
  } finally {
    await adapterC.close()
  }

  // Workflow A itself stays recoverable in 'auto' mode even when its ENTIRE directory is wiped!
  fs.rmSync(dirA, { recursive: true, force: true })
  fs.mkdirSync(dirA, { recursive: true, mode: 0o700 })
  const reopenedA = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: dirA,
    storageFormat: 'auto',
  })
  try {
    assert.equal(reopenedA._storage, null, 'wiped Workflow A must stay in files mode via scope.json')
    const rLedgerA = reopenedA.openLedger({
      fileName: 'audit-a.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const insp = rLedgerA.inspect()
    assert.equal(insp.presence.state, 'BOTH_GRAPHS_LOST')
    rLedgerA.restore(rLedgerA.recoveryPlan(insp).expectedWitnessChecksum)
    assert.deepEqual(rLedgerA.read(), docA)
  } finally {
    await reopenedA.close()
  }

  // Pre-R9 unscoped witness (scope.json deleted) matches Workflow A (audit-a.json present on disk)
  // while NOT affecting empty sibling Workflow D!
  fs.unlinkSync(scopePathA)
  const dirD = path.join(fx.storageRoot, 'workflow-d')
  fs.mkdirSync(dirD, { recursive: true, mode: 0o700 })
  const storageD = openWorkflowStorage({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: dirD,
    storageFormat: 'auto',
  })
  try {
    assert.ok(storageD, 'unscoped pre-R9 witness from Workflow A must NOT force empty sibling Workflow D into files mode')
  } finally {
    storageD.close()
  }
  const storageAUnscoped = openWorkflowStorage({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: dirA,
    storageFormat: 'auto',
  })
  assert.equal(storageAUnscoped, null, 'unscoped pre-R9 witness must still match Workflow A via Rule (3)')

  // Pi R6 #8: Retiring legacy Windows witness dir ALSO removes scope.json and rmdirs the directory!
  const fxWin = makeFixture(t, 'dsh-r9-pi8-win-scope-')
  const winRoot = path.join(fxWin.base, 'WinScopeRoot')
  const winDir = path.join(winRoot, 'WinScopeWork')
  fs.mkdirSync(winDir, { recursive: true, mode: 0o700 })
  const legacyB = legacyGraphWitnessBinding(winRoot, winDir, 'dynamic-context.json')
  const legacyDir = path.join(winRoot, '.dsh', 'workflow-witnesses-v1', legacyB)
  fs.mkdirSync(legacyDir, { recursive: true, mode: 0o700 })
  const wDoc1 = { revision: 1, note: 'legacy-with-scope' }
  const wBody = {
    revision: 2,
    binding: legacyB,
    phase: 'COMMITTED',
    digestVersion: 2,
    committed: wDoc1,
    candidateChecksum: digest(wDoc1),
  }
  fs.writeFileSync(path.join(winDir, 'dynamic-context.json'), JSON.stringify(wDoc1) + '\n', { mode: 0o600 })
  fs.writeFileSync(path.join(legacyDir, 'witness.json'), JSON.stringify({ ...wBody, checksum: digest(wBody) }) + '\n', { mode: 0o600 })
  fs.writeFileSync(path.join(legacyDir, 'scope.json'), JSON.stringify({ version: 1, directoryBinding: witnessDirectoryBinding(winDir, 'win32') }) + '\n', { mode: 0o600 })
  const winStore = new TrackedGraphStore({
    projectRoot: winRoot,
    directory: winDir,
    fileName: 'dynamic-context.json',
    platform: 'win32',
    codec: null,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  winStore.compareAndSwap(1, () => ({ revision: 2, note: 'migrated-canonical' }))
  assert.equal(fs.existsSync(legacyDir), false, 'retiring legacy witness dir must also remove scope.json and rmdir directory')

  // Pi R6 #5: Non-ENOENT errors (EIO on readdirSync/lstatSync/openSync(scope.json), ELOOP on symlink scope.json)
  // MUST propagate out of openWorkflowStorage and NEVER permanently select SQLite!
  const fxEio = makeFixture(t, 'dsh-r9-pi5-eio-')
  const eioDirA = path.join(fxEio.storageRoot, 'wf-a')
  const eioDirB = path.join(fxEio.storageRoot, 'wf-b')
  fs.mkdirSync(eioDirA, { recursive: true, mode: 0o700 })
  fs.mkdirSync(eioDirB, { recursive: true, mode: 0o700 })
  const adEio = createDshStorageAdapter({
    projectRoot: fxEio.projectRoot,
    storageRoot: fxEio.storageRoot,
    directory: eioDirA,
    storageFormat: 'files',
  })
  adEio.openLedger({ fileName: 'named.json', codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate })
    .compareAndSwap(0, () => ({ revision: 1 }))
  await adEio.close()
  const witnessRootEio = path.join(fxEio.storageRoot, '.dsh', 'workflow-witnesses-v1')
  const namedBinding = graphWitnessBinding(fxEio.storageRoot, eioDirA, 'named.json')
  const namedScope = path.join(witnessRootEio, namedBinding, 'scope.json')

  // EIO on readdirSync(witnessRoot)
  const origReaddir = fs.readdirSync
  const readdirSpy = t.mock.method(fs, 'readdirSync', (p, opts) => {
    if (path.resolve(String(p)) === witnessRootEio) {
      throw Object.assign(new Error('EIO: witnessRoot readdir failed'), { code: 'EIO' })
    }
    return origReaddir(p, opts)
  })
  try {
    assert.throws(
      () => openWorkflowStorage({ projectRoot: fxEio.projectRoot, storageRoot: fxEio.storageRoot, directory: eioDirB, storageFormat: 'auto' }),
      { code: 'EIO' },
    )
    assert.equal(fs.existsSync(path.join(eioDirB, 'workflow.sqlite')), false, 'EIO must never create workflow.sqlite')
  } finally {
    readdirSpy.mock.restore()
  }

  // EIO on lstatSync(witnessRoot)
  const origLstat = fs.lstatSync
  const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (path.resolve(String(p)) === witnessRootEio) {
      throw Object.assign(new Error('EIO: witnessRoot lstat failed'), { code: 'EIO' })
    }
    return origLstat(p, opts)
  })
  try {
    assert.throws(
      () => openWorkflowStorage({ projectRoot: fxEio.projectRoot, storageRoot: fxEio.storageRoot, directory: eioDirB, storageFormat: 'auto' }),
      { code: 'EIO' },
    )
    assert.equal(fs.existsSync(path.join(eioDirB, 'workflow.sqlite')), false)
  } finally {
    lstatSpy.mock.restore()
  }

  // EIO reading scope.json
  const origOpen = fs.openSync
  const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    if (path.resolve(String(p)) === namedScope) {
      throw Object.assign(new Error('EIO: scope.json unreadable'), { code: 'EIO' })
    }
    return origOpen(p, flags, mode)
  })
  try {
    assert.throws(
      () => openWorkflowStorage({ projectRoot: fxEio.projectRoot, storageRoot: fxEio.storageRoot, directory: eioDirB, storageFormat: 'auto' }),
      { code: 'EIO' },
    )
    assert.equal(fs.existsSync(path.join(eioDirB, 'workflow.sqlite')), false)
  } finally {
    openSpy.mock.restore()
  }

  // Symlinked scope.json propagates ELOOP (never selects SQLite!)
  const realScopeCopy = path.join(fxEio.base, 'scope-target.json')
  fs.copyFileSync(namedScope, realScopeCopy)
  fs.unlinkSync(namedScope)
  fs.symlinkSync(realScopeCopy, namedScope)
  assert.throws(
    () => openWorkflowStorage({ projectRoot: fxEio.projectRoot, storageRoot: fxEio.storageRoot, directory: eioDirB, storageFormat: 'auto' }),
    { code: 'ELOOP' },
  )
  assert.equal(fs.existsSync(path.join(eioDirB, 'workflow.sqlite')), false)
})

// ---------------------------------------------------------------------------
// 5. [DSH R9 P2 #17 + Pi R6 #12]
//    Standalone journal sidecar chmodSync EIO propagation + DB close, and
//    rejected journal.close() inside journal.tx() remains tracked by adapter.close()
// ---------------------------------------------------------------------------
test('DSH R9 #17 & Pi R6 #12: openStandaloneJournalDb propagates sidecar chmodSync EIO and closes owned DB (while ignoring ENOENT), and rejected journal.close() inside tx() stays tracked and gets closed by adapter.close()', async t => {
  // Part A [DSH R9 P2 #17]: chmodSync EIO on flow-journal.sqlite-wal propagates AND closes owned DatabaseSync
  const fx17 = makeFixture(t, 'dsh-r9-17-chmod-')
  // Pre-seed DB + WAL so -wal/-shm sidecars exist on open
  const seed = new SqliteFlowJournalStore({ directory: fx17.directory })
  seed.setIndexVersion('init', 'v1')
  seed.close()
  fs.writeFileSync(path.join(fx17.directory, 'flow-journal.sqlite-wal'), Buffer.alloc(0), { mode: 0o600 })

  const origClose = DatabaseSync.prototype.close
  const origChmod = fs.chmodSync
  let dbCloseCalls = 0
  const closeSpy = t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
    dbCloseCalls++
    return origClose.apply(this, args)
  })
  const chmodEioSpy = t.mock.method(fs, 'chmodSync', (p, mode) => {
    if (String(p).endsWith('flow-journal.sqlite-wal')) {
      throw Object.assign(new Error('EIO: wal chmod failed'), { code: 'EIO' })
    }
    return origChmod(p, mode)
  })
  try {
    dbCloseCalls = 0
    assert.throws(() => new SqliteFlowJournalStore({ directory: fx17.directory }), { code: 'EIO' })
    assert.ok(dbCloseCalls >= 1, 'openStandaloneJournalDb MUST close owned DatabaseSync when sidecar chmodSync throws EIO')
  } finally {
    chmodEioSpy.mock.restore()
    closeSpy.mock.restore()
  }

  // ENOENT on sidecar chmodSync (sidecar vanished between lstat and chmod) IS ignored cleanly
  const chmodEnoentSpy = t.mock.method(fs, 'chmodSync', (p, mode) => {
    if (String(p).endsWith('flow-journal.sqlite-wal')) {
      throw Object.assign(new Error('ENOENT: wal vanished'), { code: 'ENOENT' })
    }
    return origChmod(p, mode)
  })
  let jOk = null
  try {
    jOk = new SqliteFlowJournalStore({ directory: fx17.directory })
    assert.equal(jOk.getIndexVersion('init'), 'v1')
  } finally {
    chmodEnoentSpy.mock.restore()
    jOk?.close()
  }

  // Part B [Pi R6 #12]: Rejected journal.close() inside journal.tx() stays in openedJournals
  // AND keeps #closed=false so adapter.close() closes the underlying DatabaseSync!
  const fx12 = makeFixture(t, 'dsh-r9-pi12-jclose-')
  const adapter12 = createDshStorageAdapter({
    projectRoot: fx12.projectRoot,
    storageRoot: fx12.storageRoot,
    directory: fx12.directory,
    storageFormat: 'files',
  })
  const journal12 = adapter12.openJournal()
  assert.throws(
    () => journal12.tx(() => {
      journal12.setIndexVersion('tx-key', 'rolled-back')
      journal12.close()
    }),
    { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' },
  )
  // Transaction rolled back and journal remains open & usable
  assert.equal(journal12.getIndexVersion('tx-key'), undefined)
  journal12.setIndexVersion('after-key', 'still-open')
  assert.equal(journal12.getIndexVersion('after-key'), 'still-open')

  // Now adapter.close() MUST close the journal's owned DatabaseSync!
  let adapterCloseCount = 0
  const closeSpy12 = t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
    adapterCloseCount++
    return origClose.apply(this, args)
  })
  try {
    await adapter12.close()
    assert.equal(adapterCloseCount, 1, 'adapter.close() must still close journal whose earlier close() threw inside tx()')
  } finally {
    closeSpy12.mock.restore()
  }
})

// ---------------------------------------------------------------------------
// 6. [OC R7 Cross-Pollination Addendum: P1 #1, P1 #2, P2 #8]
//    Present `null` witness/graph fails validation (never NEVER_CREATED),
//    multi-alias legacy Windows witnesses pick highest revision / COMMITTED tie /
//    GRAPH_WITNESS_CONFLICT, and cached StatementSync proxies block close/dispose
// ---------------------------------------------------------------------------
test('OC R7 #1, #2 & #8: present null witness fails closed (files & sqlite), legacy Windows witnesses pick highest verified revision or fail closed on conflict, and cached StatementSync proxies block close/dispose', async t => {
  // Part A [OC R7 P1 #1]: Present `null` witness/graph in files mode & SQLite mode
  // Files mode: witness.json contains `null` -> WITNESS_INVALID (NEVER NEVER_CREATED!)
  const fxNullFiles = makeFixture(t, 'dsh-r9-oc1-files-')
  const storeNull = new TrackedGraphStore({
    projectRoot: fxNullFiles.storageRoot,
    directory: fxNullFiles.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  fs.writeFileSync(storeNull.witness.file, 'null\n', { mode: 0o600 })
  assert.throws(() => storeNull.witness.read(), { code: 'GRAPH_WITNESS_INVALID' })
  assert.equal(storeNull.inspect().presence.state, 'WITNESS_INVALID', 'present null witness.json must report WITNESS_INVALID, NEVER NEVER_CREATED')
  assert.throws(() => storeNull.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })

  // Files mode: present graph file containing `null` -> UNVERIFIED_GRAPH_DATA (NEVER NEVER_CREATED!)
  fs.unlinkSync(storeNull.witness.file)
  fs.writeFileSync(storeNull.file, 'null\n', { mode: 0o600 })
  assert.throws(() => storeNull.raw.read(), { code: 'INVALID_DOC' })
  assert.equal(storeNull.inspect().presence.state, 'UNVERIFIED_GRAPH_DATA', 'present null graph file must never report NEVER_CREATED')

  // SQLite mode: present `.unitflow-ledger/witness` row containing `null` -> WITNESS_INVALID!
  const fxNullSql = makeFixture(t, 'dsh-r9-oc1-sql-')
  const adapterSql = createDshStorageAdapter({
    projectRoot: fxNullSql.projectRoot,
    storageRoot: fxNullSql.storageRoot,
    directory: fxNullSql.directory,
    storageFormat: 'sqlite',
  })
  try {
    const sqlLedger = adapterSql.openLedger({
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    adapterSql._storage.db.put('.unitflow-ledger/witness', Buffer.from('null\n'))
    assert.equal(sqlLedger.inspect().presence.state, 'WITNESS_INVALID', 'present SQLite null witness must report WITNESS_INVALID')
    assert.throws(() => sqlLedger.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })
  } finally {
    await adapterSql.close()
  }

  // Part B [OC R7 P1 #2]: Scan ALL discoverable legacy Windows witnesses, pick highest verified revision,
  // prefer COMMITTED on tie, and fail closed with GRAPH_WITNESS_CONFLICT on conflicting equal highest revisions!
  const makeLegacyMemFixture = () => {
    const slots = new Map()
    const ntfsKey = p => storePathKey(p, 'win32')
    const makeMemStore = fields => {
      const slotKey = ntfsKey(path.win32.join(fields.directory, fields.fileName))
      return {
        file: path.win32.join(fields.directory, fields.fileName),
        directory: fields.directory,
        projectRoot: fields.projectRoot,
        read() {
          if (!slots.has(slotKey)) return null
          const v = structuredClone(slots.get(slotKey))
          fields.validator(v)
          return v
        },
        compareAndSwap(expected, update) {
          const prev = this.read()
          if ((prev?.revision ?? 0) !== expected) throw Object.assign(new Error('CAS_CONFLICT'), { code: 'CAS_CONFLICT' })
          const next = update(prev)
          fields.validator(next)
          fields.updateValidator(prev, next)
          slots.set(slotKey, structuredClone(next))
          return structuredClone(next)
        },
      }
    }
    const rawRoot = 'C:\\Data'
    const rawDir = 'C:\\Data\\Work'
    const upperRoot = 'C:\\DATA'
    const upperDir = 'C:\\DATA\\WORK'
    const lowerRoot = 'c:\\data'
    const lowerDir = 'c:\\data\\work'
    const fileName = 'dynamic-context.json'
    const b1 = legacyGraphWitnessBinding(rawRoot, rawDir, fileName)
    const b2 = legacyGraphWitnessBinding(upperRoot, upperDir, fileName)
    const sealW = body => ({ ...body, checksum: digest(body) })
    const slotOf = b => ntfsKey(path.win32.join(rawRoot, '.dsh', 'workflow-witnesses-v1', b, 'witness.json'))
    const graphSlot = ntfsKey(path.win32.join(rawDir, fileName))
    const openTracked = () => new TrackedGraphStore(
      {
        projectRoot: lowerRoot,
        directory: lowerDir,
        fileName,
        platform: 'win32',
        codec: null,
        validator: genericValidate,
        updateValidator: genericUpdateValidate,
      },
      makeMemStore,
    )
    return { slots, rawRoot, rawDir, b1, b2, sealW, slotOf, graphSlot, openTracked }
  }

  const origRealNative = fs.realpathSync.native
  const nativeSpy = t.mock.method(fs.realpathSync, 'native', p => {
    const k = storePathKey(String(p), 'win32')
    if (k === 'c:\\data') return 'C:\\Data'
    if (k === 'c:\\data\\work') return 'C:\\Data\\Work'
    return origRealNative(p)
  })
  try {
    // B1: Two legacy aliases: b1 has rev 1, b2 has rev 2 (and test reversed placement too!) -> ALWAYS selects rev 2!
    for (const [lowBinding, highBinding] of [['b1', 'b2'], ['b2', 'b1']]) {
      const m = makeLegacyMemFixture()
      const lowB = m[lowBinding]
      const highB = m[highBinding]
      const doc1 = { revision: 1, label: 'old-rev1' }
      const doc2 = { revision: 2, label: 'newer-rev2' }
      m.slots.set(m.graphSlot, doc2)
      m.slots.set(m.slotOf(lowB), m.sealW({ revision: 2, binding: lowB, phase: 'COMMITTED', digestVersion: 2, committed: doc1, candidateChecksum: digest(doc1) }))
      m.slots.set(m.slotOf(highB), m.sealW({ revision: 4, binding: highB, phase: 'COMMITTED', digestVersion: 2, committed: doc2, candidateChecksum: digest(doc2) }))
      const store = m.openTracked()
      const insp = store.inspect()
      assert.equal(insp.presence.state, 'READY', `must pick highest verified legacy witness (${highBinding}) regardless of order`)
      assert.deepEqual(store.read(), doc2)
    }

    // B2: Equal revision tie: PREPARED vs COMMITTED -> prefers COMMITTED!
    {
      const m = makeLegacyMemFixture()
      const doc1 = { revision: 1, label: 'tied-rev1' }
      m.slots.set(m.graphSlot, doc1)
      m.slots.set(m.slotOf(m.b1), m.sealW({ revision: 2, binding: m.b1, phase: 'PREPARED', digestVersion: 2, committed: doc1, candidateChecksum: digest({ revision: 2, label: 'pending' }) }))
      m.slots.set(m.slotOf(m.b2), m.sealW({ revision: 2, binding: m.b2, phase: 'COMMITTED', digestVersion: 2, committed: doc1, candidateChecksum: digest(doc1) }))
      const store = m.openTracked()
      assert.equal(store.inspect().presence.state, 'READY', 'equal-revision tie must prefer COMMITTED over PREPARED')
    }

    // B3: Conflicting equal highest revisions (different committed docs at rev 2) -> GRAPH_WITNESS_CONFLICT!
    {
      const m = makeLegacyMemFixture()
      const doc2A = { revision: 2, label: 'branch-A' }
      const doc2B = { revision: 2, label: 'branch-B' }
      m.slots.set(m.graphSlot, doc2A)
      m.slots.set(m.slotOf(m.b1), m.sealW({ revision: 4, binding: m.b1, phase: 'COMMITTED', digestVersion: 2, committed: doc2A, candidateChecksum: digest(doc2A) }))
      m.slots.set(m.slotOf(m.b2), m.sealW({ revision: 4, binding: m.b2, phase: 'COMMITTED', digestVersion: 2, committed: doc2B, candidateChecksum: digest(doc2B) }))
      const store = m.openTracked()
      const insp = store.inspect()
      assert.equal(insp.presence.state, 'GRAPH_WITNESS_CONFLICT', 'conflicting equal highest legacy witnesses must report GRAPH_WITNESS_CONFLICT')
      assert.equal(store.recoveryPlan(insp).canRestore, false)
      assert.throws(() => store.read(), err => err.code === 'GRAPH_RECOVERY_REQUIRED' && err.presence?.state === 'GRAPH_WITNESS_CONFLICT')
    }
  } finally {
    nativeSpy.mock.restore()
  }

  // Part C [OC R7 P2 #8]: Cached StatementSync proxies block close / Symbol.dispose / Symbol.asyncDispose
  const fxStmt = makeFixture(t, 'dsh-r9-oc8-stmt-')
  const dbStmt = new WorkflowDatabase(fxStmt.directory, storageBinding(fxStmt.storageRoot, fxStmt.directory), { create: true })
  try {
    const cached = dbStmt.q('SELECT 1 AS n')
    assert.throws(() => cached.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => cached.valueOf().close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => cached[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    if (Symbol.asyncDispose) {
      assert.throws(() => cached[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    }
    dbStmt.transaction(tx => {
      const txStmt = tx.q('SELECT 1 AS n')
      assert.throws(() => txStmt.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => txStmt.valueOf().close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => txStmt[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      if (Symbol.asyncDispose) {
        assert.throws(() => txStmt[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      }
      const prepStmt = tx.db.prepare('SELECT 2 AS m')
      assert.throws(() => prepStmt.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => prepStmt[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.equal(txStmt.get().n, 1)
      assert.equal(prepStmt.get().m, 2)
    })
    // Cached native statement remains intact & functional after all blocked close/dispose attempts!
    assert.equal(dbStmt.q('SELECT 1 AS n').get().n, 1)
  } finally {
    dbStmt.close()
  }
})
