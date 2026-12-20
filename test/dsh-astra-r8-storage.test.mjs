// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { Worker } from 'node:worker_threads'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { digest } from 'unitflow-core/graph'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { DshBlobStore } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import {
  WorkflowDatabase,
  privateFile,
  reconcileStrandedRestoreHardLinks,
  sha256,
} from '../workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../workflow-backup.mjs'
import {
  admitWorkflowRelease,
  isReservedPhysicalStorageKey,
  legacyStorageBinding,
  legacyStorageBindings,
  openWorkflowStorage,
  storageBinding,
  storePathKey,
} from '../workflow-io.mjs'
import {
  TrackedGraphStore,
  graphWitnessBinding,
  legacyGraphWitnessBinding,
} from '../graph-presence.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  FileGraphStore,
  isReservedLedgerFileName,
  isReservedLedgerKey,
  readBlobsTxEpoch,
} from '../platform/store.mjs'
import {
  artifactCurrentIdentity,
  artifactProof,
  readArtifactIdentity,
  realProjectPath,
} from '../artifacts.mjs'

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

function makeFixture(t, prefix = 'dsh-r8-storage-') {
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

function makePngPayload(seedByte) {
  const raw = Buffer.alloc(3600, seedByte)
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(raw, 0)
  const sha = createHash('sha256').update(raw).digest('hex')
  const b64 = raw.toString('base64')
  const docBytes = Buffer.from(JSON.stringify({ kind: 'img', data: `data:image/png;base64,${b64}` }) + '\n')
  return { raw, sha, docBytes }
}

function installCaseInsensitiveMock(t, dir) {
  const resolveCi = p => {
    const str = String(p)
    if (!str.startsWith(dir + path.sep)) return p
    const base = path.basename(str)
    const parent = path.dirname(str)
    if (parent !== dir) return p
    if (base.startsWith('.blobs-tx.') || base.startsWith('.tmp-') || base.startsWith('.exclusive-publish-')) return p
    try {
      const entries = fs.readdirSync(dir)
      const match = entries.find(e => e.normalize('NFC').toLowerCase() === base.normalize('NFC').toLowerCase())
      if (match) return path.join(dir, match)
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
// 1. [DSH R8 P1 #1 + Pi R5 #6, #7 + OC R6 #6] Files-mode nested rollback & pre-image alias tracking
// ---------------------------------------------------------------------------
test('DSH R8 #1, Pi R5 #6/#7 & OC R6 #6: files-mode nested rollback preserves distinct CS files, avoids CI resurrection, never reuses unmutated EEXIST pre-image, and probes darwin volume', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem or POSIX umask (covered on ubuntu-latest & macos-latest)' : false }, t => {
  // Part A [DSH R8 P1 #1]: Case-sensitive store with Receipt="upper" and receipt="lower"
  // Outer deletes Receipt, nested child commits delete('receipt'), outer aborts -> BOTH restored!
  const fxCS = makeFixture(t, 'dsh-r8-1-cs-')
  const csStore = new DshBlobStore({ directory: fxCS.directory })
  fs.writeFileSync(path.join(fxCS.directory, 'Receipt'), 'upper', { mode: 0o600 })
  fs.writeFileSync(path.join(fxCS.directory, 'receipt'), 'lower', { mode: 0o600 })
  assert.throws(
    () => csStore.tx(() => {
      csStore.delete('Receipt')
      csStore.tx(() => {
        csStore.delete('receipt')
      })
      assert.equal(csStore.exists('Receipt'), false)
      assert.equal(csStore.exists('receipt'), false)
      throw new Error('outer-abort-cs')
    }),
    /outer-abort-cs/,
  )
  assert.equal(fs.readFileSync(path.join(fxCS.directory, 'Receipt'), 'utf8'), 'upper', 'Receipt must be restored')
  assert.equal(fs.readFileSync(path.join(fxCS.directory, 'receipt'), 'utf8'), 'lower', 'receipt must NOT be lost on nested rollback')

  // Part B [OC R6 #6]: Even when process.platform reports 'darwin', case-sensitive volume
  // preserves distinct 'A' and 'a' because case-insensitivity is probed on the actual volume.
  const fxDarwinCS = makeFixture(t, 'dsh-r8-oc6-darwin-')
  const darwinStore = new DshBlobStore({ directory: fxDarwinCS.directory })
  fs.writeFileSync(path.join(fxDarwinCS.directory, 'A'), 'upper-A', { mode: 0o600 })
  fs.writeFileSync(path.join(fxDarwinCS.directory, 'a'), 'lower-a', { mode: 0o600 })
  const origPlatformDesc = Object.getOwnPropertyDescriptor(process, 'platform')
  Object.defineProperty(process, 'platform', { value: 'darwin', configurable: true })
  try {
    assert.throws(
      () => darwinStore.tx(() => {
        darwinStore.delete('A')
        darwinStore.tx(() => {
          darwinStore.delete('a')
        })
        throw new Error('abort-darwin-cs')
      }),
      /abort-darwin-cs/,
    )
  } finally {
    Object.defineProperty(process, 'platform', origPlatformDesc)
  }
  assert.equal(fs.readFileSync(path.join(fxDarwinCS.directory, 'A'), 'utf8'), 'upper-A')
  assert.equal(fs.readFileSync(path.join(fxDarwinCS.directory, 'a'), 'utf8'), 'lower-a')

  // Part C [Pi R5 #7]: On a case-insensitive volume, starting absent, outer writes Receipt,
  // nested child commits delete('receipt'), outer aborts -> outer's uncommitted bytes NOT resurrected!
  const fxCI = makeFixture(t, 'dsh-r8-pi7-ci-')
  const restoreCI = installCaseInsensitiveMock(t, fxCI.directory)
  try {
    const ciStore = new DshBlobStore({ directory: fxCI.directory })
    assert.throws(
      () => ciStore.tx(() => {
        ciStore.writeBytes('Receipt', Buffer.from('uncommitted-outer'))
        ciStore.tx(() => {
          ciStore.delete('receipt')
        })
        assert.equal(ciStore.exists('Receipt'), false)
        assert.equal(ciStore.exists('receipt'), false)
        throw new Error('outer-abort-ci')
      }),
      /outer-abort-ci/,
    )
    assert.equal(fs.existsSync(path.join(fxCI.directory, 'Receipt')), false, 'must NOT resurrect uncommitted outer bytes')
    assert.equal(fs.existsSync(path.join(fxCI.directory, 'receipt')), false)
  } finally {
    restoreCI()
  }

  // Part D [Pi R5 #6]: Catching EEXIST inside tx then doing ordinary writeBytes must NOT reuse
  // stale { existed: false, mutated: false } pre-image and delete winning creator's file on abort!
  const fxEexist = makeFixture(t, 'dsh-r8-pi6-eexist-')
  const eStore = new DshBlobStore({ directory: fxEexist.directory })
  const targetPath = path.join(fxEexist.directory, 'contested.txt')
  const origLink = fs.linkSync
  let racedWinner = false
  const linkSpy = t.mock.method(fs, 'linkSync', (src, dst) => {
    if (!racedWinner && path.resolve(String(dst)) === targetPath) {
      racedWinner = true
      const fd = fs.openSync(targetPath, 'wx', 0o600)
      try { fs.writeFileSync(fd, 'winner-bytes') } finally { fs.closeSync(fd) }
    }
    return origLink(src, dst)
  })
  try {
    assert.throws(
      () => eStore.tx(() => {
        assert.throws(
          () => eStore.writeBytes('contested.txt', Buffer.from('loser-excl'), { exclusive: true }),
          { code: 'EEXIST' },
        )
        // Now perform ordinary overwrite and abort: must restore 'winner-bytes', NEVER delete!
        eStore.writeBytes('contested.txt', Buffer.from('tx-overwrite'))
        assert.equal(eStore.readText('contested.txt'), 'tx-overwrite')
        throw new Error('abort-after-caught-eexist')
      }),
      /abort-after-caught-eexist/,
    )
  } finally {
    linkSpy.mock.restore()
  }
  assert.equal(racedWinner, true)
  assert.equal(fs.existsSync(targetPath), true, 'winner file must NOT be deleted by stale existed:false pre-image')
  assert.equal(fs.readFileSync(targetPath, 'utf8'), 'winner-bytes', 'rollback must restore winner-bytes')
})

// ---------------------------------------------------------------------------
// 2. [DSH R8 P1 #2 == Pi R5 #4] Lock-free filesystem Seqlock (.blobs-tx.epoch) defeats ABA
// ---------------------------------------------------------------------------
test('DSH R8 #2 == Pi R5 #4: .blobs-tx.epoch Seqlock is reserved, tracks odd/even epochs, defeats read-only ABA, and fails closed on odd epoch or EIO', t => {
  const fx = makeFixture(t, 'dsh-r8-2-seqlock-')
  const writer = new DshBlobStore({ directory: fx.directory })
  const reader = new DshBlobStore({ directory: fx.directory })

  // .blobs-tx.epoch is reserved in all storage/ledger/legacy guards
  assert.equal(isReservedPhysicalStorageKey(BLOBS_TX_EPOCH_FILE), true)
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx.epoch.tmp-123'), true)
  assert.equal(isReservedLedgerFileName(BLOBS_TX_EPOCH_FILE), true)
  assert.throws(() => writer.writeBytes(BLOBS_TX_EPOCH_FILE, Buffer.from('{}')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

  writer.writeBytes('doc.txt', Buffer.from('committed-v1'))
  assert.equal(writer.list('').includes(BLOBS_TX_EPOCH_FILE), false)
  const ep1 = readBlobsTxEpoch(fx.directory)
  assert.equal(ep1.exists, true)
  assert.equal(ep1.seq % 2, 0, 'idle epoch after writeBytes must be EVEN')

  // Inside active tx, epoch is ODD; after rollback, epoch advances to next EVEN
  let observedOddSeq = null
  assert.throws(
    () => writer.tx(() => {
      observedOddSeq = readBlobsTxEpoch(fx.directory).seq
      writer.writeBytes('doc.txt', Buffer.from('aborted-dirty'))
      throw new Error('abort-seqlock-check')
    }),
    /abort-seqlock-check/,
  )
  assert.equal(observedOddSeq % 2, 1, 'epoch during active tx must be ODD')
  const epAfterAbort = readBlobsTxEpoch(fx.directory)
  assert.equal(epAfterAbort.seq, observedOddSeq + 1, 'epoch after rollback must advance to next EVEN')
  assert.equal(epAfterAbort.seq > ep1.seq, true)

  // Standalone .blobs-tx.epoch keeps auto storage in files mode (LEGACY_WORKFLOW_FILES)
  const fxAuto = makeFixture(t, 'dsh-r8-2-auto-')
  fs.writeFileSync(path.join(fxAuto.directory, BLOBS_TX_EPOCH_FILE), JSON.stringify({ seq: 2, txId: 't1' }) + '\n', { mode: 0o600 })
  const autoStorage = openWorkflowStorage({
    projectRoot: fxAuto.projectRoot,
    storageRoot: fxAuto.storageRoot,
    directory: fxAuto.directory,
    storageFormat: 'auto',
  })
  assert.equal(autoStorage, null, '.blobs-tx.epoch must keep auto format in files mode')

  const lockFile = path.join(fx.directory, '.blobs-tx.lock')
  const docFile = path.join(fx.directory, 'doc.txt')
  const epochFile = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)
  const origOpen = fs.openSync
  const origReadFile = fs.readFileSync

  // Subcase A: Transient ABA during read-only fallback (EACCES & EROFS)
  // Writer starts, writes 'aborted-dirty', reader reads 'aborted-dirty', writer rolls back to 'committed-v1'
  // and releases lock (same .blobs-tx.lock inode, .owner absent!) -> Seqlock catches epoch 2k -> 2k+2, retries, returns 'committed-v1'!
  for (const roCode of ['EACCES', 'EROFS']) {
    let abaInjected = false
    let dirtyObservedInsideFn = false
    let blockReaderLock = true
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (blockReaderLock && path.resolve(String(p)) === lockFile) {
        throw Object.assign(new Error(`${roCode}: read-only lock`), { code: roCode })
      }
      return origOpen(p, flags, mode)
    })
    const abaKey = process.platform === 'win32' ? 'aba-other.txt' : 'doc.txt'
    const abaFile = path.join(fx.directory, abaKey)
    const readSpy = t.mock.method(fs, 'readFileSync', (target, opts) => {
      if (!abaInjected && typeof target === 'number') {
        const stTarget = fs.fstatSync(target, { bigint: true })
        const stDoc = fs.lstatSync(docFile, { bigint: true })
        if (stTarget.dev === stDoc.dev && stTarget.ino === stDoc.ino) {
          abaInjected = true
          // Allow the concurrent writer to acquire .blobs-tx.lock, mutate, and roll back (ABA!)
          blockReaderLock = false
          let dirtyBuf = null
          try {
            assert.throws(
              () => writer.tx(() => {
                writer.writeBytes(abaKey, Buffer.from('aborted-dirty'))
                dirtyBuf = origReadFile(abaFile)
                dirtyObservedInsideFn = dirtyBuf.toString('utf8') === 'aborted-dirty'
                throw new Error('aba-rollback')
              }),
              /aba-rollback/,
            )
          } finally {
            blockReaderLock = true
          }
          // Return the aborted dirty bytes from the first read attempt!
          return dirtyBuf
        }
      }
      return origReadFile(target, opts)
    })
    try {
      const value = reader.readText('doc.txt')
      assert.equal(abaInjected, true)
      assert.equal(dirtyObservedInsideFn, true)
      assert.equal(value, 'committed-v1', `${roCode}: Seqlock MUST discard ABA dirty bytes and return committed-v1`)
    } finally {
      readSpy.mock.restore()
      openSpy.mock.restore()
    }
  }

  // Subcase B: Persistent ABA on every retry -> fails closed with WORKFLOW_STORAGE_BUSY (NEVER returns dirty bytes)
  {
    let blockReaderLock = true
    let inAba = false
    let abaAttempts = 0
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (blockReaderLock && path.resolve(String(p)) === lockFile) {
        throw Object.assign(new Error('EROFS: read-only'), { code: 'EROFS' })
      }
      return origOpen(p, flags, mode)
    })
    const abaKeyB = process.platform === 'win32' ? 'aba-other-b.txt' : 'doc.txt'
    const abaFileB = path.join(fx.directory, abaKeyB)
    const readSpy = t.mock.method(fs, 'readFileSync', (target, opts) => {
      if (!inAba && typeof target === 'number') {
        const stTarget = fs.fstatSync(target, { bigint: true })
        const stDoc = fs.lstatSync(docFile, { bigint: true })
        if (stTarget.dev === stDoc.dev && stTarget.ino === stDoc.ino) {
          inAba = true
          abaAttempts++
          blockReaderLock = false
          let dirtyBuf = null
          try {
            assert.throws(
              () => writer.tx(() => {
                writer.writeBytes(abaKeyB, Buffer.from('aborted-dirty-loop'))
                dirtyBuf = origReadFile(abaFileB)
                throw new Error('aba-loop')
              }),
              /aba-loop/,
            )
          } finally {
            blockReaderLock = true
            inAba = false
          }
          return dirtyBuf
        }
      }
      return origReadFile(target, opts)
    })
    try {
      assert.throws(() => reader.readText('doc.txt'), { code: 'WORKFLOW_STORAGE_BUSY' })
      assert.equal(abaAttempts, 6, 'Seqlock must exhaust bounded retries and fail closed with WORKFLOW_STORAGE_BUSY')
    } finally {
      readSpy.mock.restore()
      openSpy.mock.restore()
    }
  }

  // Subcase C: Stuck ODD epoch (crashed writer, no live .blobs-tx.lock owner) -> fails closed immediately with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION (Pi R13 #7)
  {
    const savedEpoch = fs.readFileSync(epochFile)
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (path.resolve(String(p)) === lockFile) {
        throw Object.assign(new Error('EACCES: ro'), { code: 'EACCES' })
      }
      return origOpen(p, flags, mode)
    })
    try {
      fs.writeFileSync(epochFile, JSON.stringify({ seq: 99, txId: 'crashed-tx' }) + '\n', { mode: 0o600 })
      assert.throws(() => reader.readText('doc.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    } finally {
      fs.writeFileSync(epochFile, savedEpoch, { mode: 0o600 })
      openSpy.mock.restore()
    }
  }

  // Subcase D: Non-ENOENT EIO reading .blobs-tx.epoch -> fails closed with EIO
  {
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      const resolved = path.resolve(String(p))
      if (resolved === lockFile) throw Object.assign(new Error('EACCES: ro'), { code: 'EACCES' })
      if (resolved === epochFile) throw Object.assign(new Error('EIO: epoch unreadable'), { code: 'EIO' })
      return origOpen(p, flags, mode)
    })
    try {
      assert.throws(() => reader.readText('doc.txt'), { code: 'EIO' })
    } finally {
      openSpy.mock.restore()
    }
  }
})

// ---------------------------------------------------------------------------
// 3. [DSH R8 P1 #3 == Pi R5 #5] Ledger evidence wraps files-mode reads in blobs.withReadIsolation
// ---------------------------------------------------------------------------
test('DSH R8 #3 == Pi R5 #5: files-mode evidence.verify, evidence.current, and evidence.readText use blobs.withReadIsolation (same-thread fence, read-only Seqlock, and cross-worker lock)', async t => {
  const fx = makeFixture(t, 'dsh-r8-3-ev-iso-')
  const cfg = {
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'files',
  }
  const adapterA = createDshStorageAdapter(cfg)
  const adapterB = createDshStorageAdapter(cfg)
  try {
    const initialBytes = Buffer.from('committed-evidence-body')
    const initialSha = sha256(initialBytes)
    const tentativeBytes = Buffer.from('uncommitted-tentative-body')
    const tentativeSha = sha256(tentativeBytes)
    adapterA.blobs.writeBytes('report.txt', initialBytes)

    // Same-thread isolation: adapterB evidence CANNOT observe adapterA's uncommitted tx bytes,
    // while adapterA can re-entrantly inspect its own tx.
    assert.throws(
      () => adapterA.blobs.tx(() => {
        adapterA.blobs.writeBytes('report.txt', tentativeBytes)
        assert.equal(adapterA.evidence.readText('ledger', 'report.txt'), 'uncommitted-tentative-body')
        assert.equal(adapterA.evidence.current('ledger', { kind: 'artifact', ref: 'report.txt', sha256: tentativeSha }).status, 'UNCHANGED')
        assert.throws(() => adapterB.evidence.current('ledger', { kind: 'artifact', ref: 'report.txt', sha256: tentativeSha }), { code: 'EBUSY' })
        assert.throws(() => adapterB.evidence.verify('ledger', { kind: 'artifact', ref: 'report.txt', sha256: tentativeSha }), { code: 'EBUSY' })
        assert.throws(() => adapterB.evidence.readText('ledger', 'report.txt'), { code: 'EBUSY' })
        throw new Error('abort-ev-iso')
      }),
      /abort-ev-iso/,
    )
    assert.equal(adapterB.evidence.current('ledger', { kind: 'artifact', ref: 'report.txt', sha256: initialSha }).status, 'UNCHANGED')
    assert.equal(adapterB.evidence.verify('ledger', { kind: 'artifact', ref: 'report.txt', sha256: initialSha }).sha256, initialSha)
    assert.equal(adapterB.evidence.readText('ledger', 'report.txt'), 'committed-evidence-body')

    // Read-only fallback with stuck odd epoch blocks evidence.current / verify / readText
    const lockFile = path.join(fx.directory, '.blobs-tx.lock')
    const epochFile = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)
    const savedEpoch = fs.readFileSync(epochFile)
    const origOpen = fs.openSync
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (path.resolve(String(p)) === lockFile) {
        throw Object.assign(new Error('EROFS: read-only'), { code: 'EROFS' })
      }
      return origOpen(p, flags, mode)
    })
    try {
      fs.writeFileSync(epochFile, JSON.stringify({ seq: 11, txId: 'odd-ev' }) + '\n', { mode: 0o600 })
      assert.throws(() => adapterB.evidence.current('ledger', { kind: 'artifact', ref: 'report.txt', sha256: initialSha }), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
      assert.throws(() => adapterB.evidence.verify('ledger', { kind: 'artifact', ref: 'report.txt', sha256: initialSha }), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
      assert.throws(() => adapterB.evidence.readText('ledger', 'report.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    } finally {
      fs.writeFileSync(epochFile, savedEpoch, { mode: 0o600 })
      openSpy.mock.restore()
    }

    // Cross-worker isolation: Worker holds .blobs-tx.lock with tentative bytes for ~80ms then aborts;
    // main-thread evidence.verify / current / readText waits for lock and NEVER observes tentative bytes!
    const workerCode = `
      import { parentPort, workerData } from 'node:worker_threads'
      import { DshBlobStore } from ${JSON.stringify(pathToFileURL(path.join(PACKAGE_ROOT, 'adapter/blob-store.mjs')).href)}
      const store = new DshBlobStore({ directory: workerData.directory })
      const waitBuf = new Int32Array(new SharedArrayBuffer(4))
      try {
        store.tx(() => {
          store.writeBytes('report.txt', Buffer.from('worker-tentative-aborted'))
          parentPort.postMessage('written')
          Atomics.wait(waitBuf, 0, 0, 80)
          throw new Error('worker-abort')
        })
      } catch (e) {
        parentPort.postMessage({ aborted: e.message === 'worker-abort' })
      }
    `
    const worker = new Worker(workerCode, { eval: true, workerData: { directory: fx.directory } })
    await new Promise((resolve, reject) => {
      worker.once('message', msg => (msg === 'written' ? resolve() : reject(new Error(String(msg)))))
      worker.once('error', reject)
    })
    const verified = adapterB.evidence.verify('ledger', { kind: 'artifact', ref: 'report.txt', sha256: initialSha })
    assert.equal(verified.sha256, initialSha)
    assert.equal(adapterB.evidence.readText('ledger', 'report.txt'), 'committed-evidence-body')
    await new Promise((resolve, reject) => {
      worker.once('message', () => resolve())
      worker.once('error', reject)
    })
    await worker.terminate()
  } finally {
    await adapterA.close()
    await adapterB.close()
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R8 P1 #4] Windows legacy-marker migration never downgrades an admitted release
// ---------------------------------------------------------------------------
test('DSH R8 #4: Windows legacy-marker migration re-reads marker inside .workflow-open.lock and never downgrades a concurrent admitWorkflowRelease upgrade', t => {
  // Subcase A: Concurrent admitWorkflowRelease upgrades BOTH binding (canonical) and release (1.0.0 -> 1.1.0)
  // right before openWorkflowStorage acquires .workflow-open.lock!
  const fxA = makeFixture(t, 'dsh-r8-4a-')
  const rootA = path.join(fxA.base, 'WinRelRootA')
  const dirA = path.join(rootA, 'WinRelWorkA')
  fs.mkdirSync(dirA, { recursive: true, mode: 0o700 })
  const canonicalA = storageBinding(rootA, dirA, 'win32')
  const legacyA = legacyStorageBinding(rootA, dirA)
  const rel100 = { workflowCompatibilityEpoch: 1, pluginVersions: { 'unitflow-core': '1.0.0' } }
  const rel110 = { workflowCompatibilityEpoch: 1, pluginVersions: { 'unitflow-core': '1.1.0' } }
  const markerA = path.join(dirA, '.workflow-storage-v1')
  const openLockA = path.join(dirA, '.workflow-open.lock')
  fs.writeFileSync(markerA, 'files-compatibility-v1\n' + JSON.stringify({ binding: legacyA, release: rel100 }) + '\n', { mode: 0o600 })

  const origLstat = fs.lstatSync
  let interposedA = false
  const lstatSpyA = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (!interposedA && path.resolve(String(p)) === openLockA) {
      interposedA = true
      lstatSpyA.mock.restore()
      admitWorkflowRelease({ projectRoot: rootA, storageRoot: rootA, directory: dirA, platform: 'win32' }, null, rel110)
    }
    return origLstat(p, opts)
  })
  try {
    const storage = openWorkflowStorage({
      projectRoot: rootA,
      storageRoot: rootA,
      directory: dirA,
      storageFormat: 'files',
      platform: 'win32',
    })
    assert.equal(storage, null)
  } finally {
    lstatSpyA.mock.restore()
  }
  assert.equal(interposedA, true)
  const finalA = JSON.parse(fs.readFileSync(markerA, 'utf8').slice('files-compatibility-v1\n'.length))
  assert.equal(finalA.binding, canonicalA)
  assert.deepEqual(finalA.release, rel110, 'legacy-marker migration MUST NOT downgrade admitted 1.1.0 release back to 1.0.0')

  // Subcase B: Concurrent legacy writer upgrades release to 1.1.0 while keeping legacy binding
  // -> openWorkflowStorage re-reads fresh inside .workflow-open.lock and writes canonical binding WITH 1.1.0!
  const fxB = makeFixture(t, 'dsh-r8-4b-')
  const rootB = path.join(fxB.base, 'WinRelRootB')
  const dirB = path.join(rootB, 'WinRelWorkB')
  fs.mkdirSync(dirB, { recursive: true, mode: 0o700 })
  const canonicalB = storageBinding(rootB, dirB, 'win32')
  const legacyB = legacyStorageBinding(rootB, dirB)
  const markerB = path.join(dirB, '.workflow-storage-v1')
  const openLockB = path.join(dirB, '.workflow-open.lock')
  fs.writeFileSync(markerB, 'files-compatibility-v1\n' + JSON.stringify({ binding: legacyB, release: rel100 }) + '\n', { mode: 0o600 })

  let interposedB = false
  const lstatSpyB = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (!interposedB && path.resolve(String(p)) === openLockB) {
      interposedB = true
      lstatSpyB.mock.restore()
      fs.writeFileSync(markerB, 'files-compatibility-v1\n' + JSON.stringify({ binding: legacyB, release: rel110 }) + '\n', { mode: 0o600 })
    }
    return origLstat(p, opts)
  })
  try {
    const storage = openWorkflowStorage({
      projectRoot: rootB,
      storageRoot: rootB,
      directory: dirB,
      storageFormat: 'files',
      platform: 'win32',
    })
    assert.equal(storage, null)
  } finally {
    lstatSpyB.mock.restore()
  }
  assert.equal(interposedB, true)
  const finalB = JSON.parse(fs.readFileSync(markerB, 'utf8').slice('files-compatibility-v1\n'.length))
  assert.equal(finalB.binding, canonicalB)
  assert.deepEqual(finalB.release, rel110, 'fresh re-read under lock must preserve upgraded 1.1.0 release')
})

// ---------------------------------------------------------------------------
// 5. [DSH R8 P2 #6] Stranded restore hard-link (nlink===2 after EBUSY) reconciles safely
// ---------------------------------------------------------------------------
test('DSH R8 #6: stranded .restore-*.tmp hard-link after persistent EBUSY reconciles cleanly on reopen and restore retry while non-restore hard-links still fail privateFile', t => {
  const fx = makeFixture(t, 'dsh-r8-6-restore-')
  const binding = storageBinding(fx.storageRoot, fx.directory)
  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  try {
    db.put('state.txt', Buffer.from('restorable-payload'), { publicBlob: true })
    backupWorkflow(db)
  } finally {
    db.close()
  }
  const recoveryDir = path.join(fx.directory, 'recovery')

  // Part A: Persistent EBUSY on every unlink of .restore-*.tmp leaves destination at nlink === 2
  const restoreDirA = path.join(fx.storageRoot, 'restored-a')
  fs.mkdirSync(restoreDirA, { recursive: true, mode: 0o700 })
  const destA = path.join(restoreDirA, 'workflow.sqlite')
  const origUnlink = fs.unlinkSync
  const unlinkSpyA = t.mock.method(fs, 'unlinkSync', p => {
    if (path.basename(String(p)).startsWith('.restore-')) {
      throw Object.assign(new Error('EBUSY: stuck AV handle'), { code: 'EBUSY' })
    }
    return origUnlink(p)
  })
  try {
    assert.throws(() => restoreWorkflow(recoveryDir, destA), { code: 'EBUSY' })
  } finally {
    unlinkSpyA.mock.restore()
  }
  assert.equal(fs.lstatSync(destA, { bigint: true }).nlink, 2n, 'destination was stranded at nlink===2 by persistent EBUSY')
  assert.equal(fs.readdirSync(restoreDirA).filter(n => n.startsWith('.restore-')).length, 1)

  // Once EBUSY clears, WorkflowDatabase reconciles stranded .restore-*.tmp -> nlink===1 and opens cleanly!
  const reopenedA = new WorkflowDatabase(restoreDirA, binding)
  try {
    assert.equal(reopenedA.read('state.txt').toString('utf8'), 'restorable-payload')
    assert.equal(privateFile(destA, { bigint: true }).nlink, 1n)
    assert.equal(fs.readdirSync(restoreDirA).filter(n => n.startsWith('.restore-')).length, 0)
  } finally {
    reopenedA.close()
  }

  // Part B: Retrying restoreWorkflow after EBUSY clears also reconciles stranded .restore-*.tmp
  // and cleanly reports EEXIST with destination repaired to nlink===1!
  const restoreDirB = path.join(fx.storageRoot, 'restored-b')
  fs.mkdirSync(restoreDirB, { recursive: true, mode: 0o700 })
  const destB = path.join(restoreDirB, 'workflow.sqlite')
  const unlinkSpyB = t.mock.method(fs, 'unlinkSync', p => {
    if (path.basename(String(p)).startsWith('.restore-')) {
      throw Object.assign(new Error('EBUSY: stuck handle B'), { code: 'EBUSY' })
    }
    return origUnlink(p)
  })
  try {
    assert.throws(() => restoreWorkflow(recoveryDir, destB), { code: 'EBUSY' })
  } finally {
    unlinkSpyB.mock.restore()
  }
  assert.equal(fs.lstatSync(destB, { bigint: true }).nlink, 2n)
  assert.throws(() => restoreWorkflow(recoveryDir, destB), { code: 'EEXIST' })
  assert.equal(privateFile(destB, { bigint: true }).nlink, 1n, 'restore retry must clean stranded .restore-* alias')
  assert.equal(fs.readdirSync(restoreDirB).filter(n => n.startsWith('.restore-')).length, 0)

  // Also test openWorkflowStorage path directly
  const bindingB = storageBinding(fx.storageRoot, restoreDirB)
  const fixBindingDb = new WorkflowDatabase(restoreDirB, binding)
  try {
    fixBindingDb.q('UPDATE instance SET binding=? WHERE id=1').run(bindingB)
  } finally {
    fixBindingDb.close()
  }
  fs.writeFileSync(path.join(restoreDirB, '.workflow-storage-v1'), bindingB + '\n', { mode: 0o600 })
  const strandedAlias = path.join(restoreDirB, '.restore-00000000-0000-4000-8000-000000000001.tmp')
  fs.linkSync(destB, strandedAlias)
  assert.equal(fs.lstatSync(destB, { bigint: true }).nlink, 2n)
  const openedViaIo = openWorkflowStorage({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: restoreDirB,
    storageFormat: 'sqlite',
  })
  try {
    assert.equal(privateFile(destB, { bigint: true }).nlink, 1n)
    assert.equal(fs.existsSync(strandedAlias), false)
  } finally {
    openedViaIo.close()
  }

  // Part C (Security): Arbitrary non-restore hard link MUST NEVER be unlinked — privateFile still fails closed!
  const evilLink = path.join(restoreDirB, 'evil-hardlink.sqlite')
  fs.linkSync(destB, evilLink)
  try {
    assert.equal(reconcileStrandedRestoreHardLinks(restoreDirB, destB), false)
    assert.equal(fs.existsSync(evilLink), true, 'non-restore hard link must never be removed')
    assert.throws(() => new WorkflowDatabase(restoreDirB, bindingB), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  } finally {
    fs.unlinkSync(evilLink)
  }
})

// ---------------------------------------------------------------------------
// 6. [DSH R8 P2 #7, #8 + Pi R5 #3 + OC R6 #7] Named files-mode ledgers
// ---------------------------------------------------------------------------
test('DSH R8 #7/#8, Pi R5 #3 & OC R6 #7: ENOSPC leaves zero in-memory reservation, cache.sqlite3 rejected uniformly, FileGraphStore CAS checks pre-image under lock + atomicPublishExclusive, and CI Linux blocks AUDIT.JSON', async t => {
  // Part A [DSH R8 #7]: ENOSPC persisting .workflow-ledgers.json leaves ZERO stale in-memory reservation
  const fxA = makeFixture(t, 'dsh-r8-7-enospc-')
  const adapterA = createDshStorageAdapter({
    projectRoot: fxA.projectRoot,
    storageRoot: fxA.storageRoot,
    directory: fxA.directory,
    storageFormat: 'files',
  })
  try {
    const origWriteFile = fs.writeFileSync
    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, opts) => {
      if (typeof target === 'number' && typeof data === 'string' && data.includes('enospc-ledger.json')) {
        throw Object.assign(new Error('ENOSPC: disk full'), { code: 'ENOSPC' })
      }
      return origWriteFile(target, data, opts)
    })
    try {
      const enospcLedger = adapterA.openLedger({
        fileName: 'enospc-ledger.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      assert.throws(
        () => enospcLedger.compareAndSwap(0, () => ({ revision: 1, label: 'blocked-by-enospc' })),
        { code: 'ENOSPC' },
      )
    } finally {
      writeSpy.mock.restore()
    }
    assert.equal(isReservedLedgerKey(fxA.directory, 'enospc-ledger.json'), false, 'failed ENOSPC persist must leave zero in-memory reservation')
    adapterA.blobs.writeBytes('enospc-ledger.json', Buffer.from('still-public-blob'))
    assert.equal(adapterA.blobs.readText('enospc-ledger.json'), 'still-public-blob')
  } finally {
    await adapterA.close()
  }

  // Part B [DSH R8 #8]: isReservedLedgerFileName aligned 100% with isReservedPhysicalStorageKey (including cache.sqlite3!)
  const fxB = makeFixture(t, 'dsh-r8-8-reserved-')
  const adapterB = createDshStorageAdapter({
    projectRoot: fxB.projectRoot,
    storageRoot: fxB.storageRoot,
    directory: fxB.directory,
    storageFormat: 'files',
  })
  try {
    const mustReject = [
      'cache.sqlite3',
      'cache.sqlite3-wal',
      'cache.sqlite3-shm',
      'cache.sqlite3-journal',
      'state.sqlite.bak',
      '.blobs-tx.epoch',
      '.blobs-tx.epoch.tmp-1',
      '.restore-deadbeef.tmp',
      '.workflow-backup',
    ]
    for (const name of mustReject) {
      assert.equal(isReservedPhysicalStorageKey(name), true, `physical key must reserve ${name}`)
      assert.equal(isReservedLedgerFileName(name), true, `ledger fileName must reserve ${name}`)
      assert.throws(
        () => adapterB.openLedger({ fileName: name, codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate }),
        { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
      )
      assert.throws(
        () => new FileGraphStore({ projectRoot: fxB.storageRoot, directory: fxB.directory, fileName: name, validator: genericValidate, updateValidator: genericUpdateValidate }),
        { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
      )
    }
  } finally {
    await adapterB.close()
  }

  // Part C [Pi R5 #3]: FileGraphStore.#commit re-verifies on-disk target inside .blobs-tx.lock
  // and publishes named ledger creation via atomicPublishExclusive (CAS_CONFLICT if exclusive public blob won!)
  const fxC = makeFixture(t, 'dsh-r8-pi3-cas-')
  const storeC = new FileGraphStore({
    projectRoot: fxC.storageRoot,
    directory: fxC.directory,
    fileName: 'raced-pub.json',
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  // Simulate a racing public exclusive blob write that won BEFORE #commit acquires .blobs-tx.lock
  // (e.g. during update() callback before lock acquisition).
  const targetC = path.join(fxC.directory, 'raced-pub.json')
  let prepareCalls = 0
  assert.throws(
    () => storeC.compareAndSwapPrepared(
      0,
      () => {
        // An acknowledged exclusive creator publishes targetC before #commit enters .blobs-tx.lock
        const fd = fs.openSync(targetC, 'wx', 0o600)
        try { fs.writeFileSync(fd, 'acknowledged-public-blob') } finally { fs.closeSync(fd) }
        return { revision: 1, from: 'ledger' }
      },
      () => { prepareCalls++ },
    ),
    { code: 'CAS_CONFLICT' },
  )
  assert.equal(prepareCalls, 0, 'CAS pre-image conflict inside .blobs-tx.lock must reject BEFORE prepare()')
  assert.equal(fs.readFileSync(targetC, 'utf8'), 'acknowledged-public-blob', 'acknowledged public blob must survive untouched')

  // Also verify kernel-atomic exclusive publish catches a lockless wx race right before linkSync!
  const fxC2 = makeFixture(t, 'dsh-r8-pi3-wx-')
  const storeC2 = new FileGraphStore({
    projectRoot: fxC2.storageRoot,
    directory: fxC2.directory,
    fileName: 'wx-raced.json',
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  const targetC2 = path.join(fxC2.directory, 'wx-raced.json')
  const origLink = fs.linkSync
  let injectedWx = false
  const linkSpy = t.mock.method(fs, 'linkSync', (src, dst) => {
    if (!injectedWx && path.resolve(String(dst)) === targetC2) {
      injectedWx = true
      const fd = fs.openSync(targetC2, 'wx', 0o600)
      try { fs.writeFileSync(fd, 'wx-winner-blob') } finally { fs.closeSync(fd) }
    }
    return origLink(src, dst)
  })
  try {
    assert.throws(
      () => storeC2.compareAndSwap(0, () => ({ revision: 1, from: 'ledger' })),
      { code: 'CAS_CONFLICT' },
    )
  } finally {
    linkSpy.mock.restore()
  }
  assert.equal(injectedWx, true)
  assert.equal(fs.readFileSync(targetC2, 'utf8'), 'wx-winner-blob', 'atomicPublishExclusive must preserve wx winner')

  // Part D [OC R6 #7]: Case-insensitive Linux directory alias & AUDIT.JSON reservation
  const fxD = makeFixture(t, 'dsh-r8-oc7-ci-linux-')
  const dirUpper = path.join(fxD.storageRoot, 'MixedLedgerDir')
  fs.mkdirSync(dirUpper, { recursive: true, mode: 0o700 })
  const dirLowerAlias = path.join(fxD.storageRoot, 'mixedledgerdir')
  // Create a real directory symlink or alias with same (dev, ino) via statSync mock to model CI Linux mount
  const origStat = fs.statSync
  const origLstat = fs.lstatSync
  const origOpen = fs.openSync
  const mapDir = p => {
    const s = String(p)
    if (s === dirLowerAlias || s.startsWith(dirLowerAlias + path.sep)) {
      return dirUpper + s.slice(dirLowerAlias.length)
    }
    return p
  }
  const ledgerD = new FileGraphStore({
    projectRoot: fxD.storageRoot,
    directory: dirUpper,
    fileName: 'audit.json',
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  ledgerD.compareAndSwap(0, () => ({ revision: 1, secret: true }))

  const sStat = t.mock.method(fs, 'statSync', (p, opts) => origStat(mapDir(p), opts))
  const sLstat = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapDir(p), opts))
  const sOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapDir(p), flags, mode))
  try {
    assert.equal(isReservedLedgerKey(dirUpper, 'AUDIT.JSON', 'linux'), true)
    assert.equal(isReservedLedgerKey(dirLowerAlias, 'AUDIT.JSON', 'linux'), true, 'CI Linux dir alias must still block AUDIT.JSON')
    const blobsAlias = new DshBlobStore({ directory: dirLowerAlias, projectRoot: fxD.projectRoot, storageRoot: fxD.storageRoot })
    assert.throws(() => blobsAlias.writeBytes('AUDIT.JSON', Buffer.from('clobber')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
  } finally {
    sOpen.mock.restore()
    sLstat.mock.restore()
    sStat.mock.restore()
  }
})

// ---------------------------------------------------------------------------
// 7. [DSH R8 P2 #9 == Pi R5 #12/#13 + OC R6 #11] Rollback preserves 0o7777 & 0o0000 without touching process.umask
// ---------------------------------------------------------------------------
test('DSH R8 #9 & OC R6 #11: files-mode rollback preserves full 0o7777 special bits and explicit 0o0000 mode without mutating process.umask', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem or POSIX umask (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const fx = makeFixture(t, 'dsh-r8-9-mode-')
  const store = new DshBlobStore({ directory: fx.directory })
  const stickyFile = path.join(fx.directory, 'sticky.txt')
  const sgidFile = path.join(fx.directory, 'sgid.sh')
  fs.writeFileSync(stickyFile, 'orig-sticky')
  fs.chmodSync(stickyFile, 0o1640)
  fs.writeFileSync(sgidFile, 'orig-sgid')
  fs.chmodSync(sgidFile, 0o2750)
  const expectedSticky = fs.statSync(stickyFile).mode & 0o7777
  const expectedSgid = fs.statSync(sgidFile).mode & 0o7777
  assert.equal(expectedSticky, 0o1640)
  assert.equal(expectedSgid, 0o2750)

  const prevUmask = process.umask(0o077)
  let umaskCalls = 0
  const umaskSpy = t.mock.method(process, 'umask', (...args) => {
    umaskCalls++
    return prevUmask
  })
  try {
    assert.throws(
      () => store.tx(() => {
        store.writeBytes('sticky.txt', Buffer.from('mutated-sticky'))
        store.delete('sgid.sh')
        throw new Error('abort-special-modes')
      }),
      /abort-special-modes/,
    )
    assert.equal(umaskCalls, 0, 'rollback MUST NEVER mutate or call process.umask')
    assert.equal(fs.statSync(stickyFile).mode & 0o7777, expectedSticky, 'sticky bit 0o1640 must survive rollback under umask 0077')
    assert.equal(fs.statSync(sgidFile).mode & 0o7777, expectedSgid, 'setgid bit 0o2750 must survive rollback under umask 0077')
  } finally {
    umaskSpy.mock.restore()
    process.umask(prevUmask)
  }

  // OC R6 #11: Explicit 0o0000 mode MUST be preserved as 0o0000 (NOT coerced to 0o600 via `|| 0o600`)!
  const zeroFile = path.join(fx.directory, 'zero-mode.txt')
  fs.writeFileSync(zeroFile, 'orig-zero', { mode: 0o600 })
  const zeroIdentity = fs.lstatSync(zeroFile, { bigint: true })
  const origFstat = fs.fstatSync
  const origFchmod = fs.fchmodSync
  const observedFchmodModes = []
  const fstatSpy = t.mock.method(fs, 'fstatSync', (fd, opts) => {
    const st = origFstat(fd, opts)
    if (BigInt(st.dev) === zeroIdentity.dev && BigInt(st.ino) === zeroIdentity.ino) {
      return new Proxy(st, {
        get(target, prop) {
          if (prop === 'mode') return typeof target.mode === 'bigint' ? 0o100000n : 0o100000
          const v = Reflect.get(target, prop, target)
          return typeof v === 'function' ? v.bind(target) : v
        },
      })
    }
    return st
  })
  const fchmodSpy = t.mock.method(fs, 'fchmodSync', (fd, mode) => {
    observedFchmodModes.push(mode)
    return origFchmod(fd, mode)
  })
  try {
    assert.throws(
      () => store.tx(() => {
        store.writeBytes('zero-mode.txt', Buffer.from('mutated-zero'))
        throw new Error('abort-zero-mode')
      }),
      /abort-zero-mode/,
    )
  } finally {
    fchmodSpy.mock.restore()
    fstatSpy.mock.restore()
    // Restore readable mode for fixture cleanup
    try { fs.chmodSync(zeroFile, 0o600) } catch {}
  }
  assert.ok(observedFchmodModes.includes(0), `expected fchmodSync to restore explicit 0o0000 mode, got ${JSON.stringify(observedFchmodModes)}`)
})

// ---------------------------------------------------------------------------
// 8. [DSH R8 P2 #10 & #11] SQLite evidence under tombstoned physical parent & empty options parity
// ---------------------------------------------------------------------------
test('DSH R8 #10 & #11: SQLite evidence resolves logical entries under EBUSY-surviving tombstoned physical parent and accepts empty options {} identically to files mode', async t => {
  const fx = makeFixture(t, 'dsh-r8-10-11-')
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    // Seed physical regular file 'prior' and force EBUSY on its physical unlink so it stays on disk while tombstoned!
    const priorPath = path.join(fx.directory, 'prior')
    fs.writeFileSync(priorPath, 'old-physical-prior', { mode: 0o600 })
    const origUnlink = fs.unlinkSync
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
      if (path.resolve(String(p)) === priorPath) {
        throw Object.assign(new Error('EBUSY: prior held open'), { code: 'EBUSY' })
      }
      return origUnlink(p)
    })
    try {
      adapter.blobs.delete('prior')
      assert.equal(fs.lstatSync(priorPath).isFile(), true, 'physical prior survives EBUSY on disk')
      adapter.blobs.writeBytes('prior/child', Buffer.from('nested-child-payload'))
      adapter.blobs.writeBytes('prior/deep/leaf.txt', Buffer.from('deep-leaf-payload'))
    } finally {
      unlinkSpy.mock.restore()
    }
    assert.equal(fs.lstatSync(priorPath).isFile(), true, 'physical prior is still a regular file on disk')

    const childPath = path.join(fx.directory, 'prior', 'child')
    const childSha = sha256(Buffer.from('nested-child-payload'))
    const deepSha = sha256(Buffer.from('deep-leaf-payload'))

    // #10: realProjectPath, readArtifactIdentity, artifactProof, artifactCurrentIdentity, and evidence port ALL succeed!
    assert.equal(realProjectPath(fx.directory, childPath, { directory: false }), childPath)
    const id = readArtifactIdentity(fx.directory, { kind: 'artifact', ref: 'prior/child' })
    assert.equal(id.sha256, childSha)
    assert.equal(id.path, childPath)
    assert.equal(
      adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'prior/child', sha256: childSha }).sha256,
      childSha,
    )
    assert.equal(
      adapter.evidence.current('ledger', { kind: 'artifact', ref: 'prior/child', sha256: childSha }).status,
      'UNCHANGED',
    )
    assert.equal(
      adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'prior/deep/leaf.txt', sha256: deepSha }).sha256,
      deepSha,
    )
    assert.equal(adapter.evidence.readText('ledger', 'prior/child'), 'nested-child-payload')
    assert.equal(adapter.evidence.readText('ledger', 'prior/deep/leaf.txt'), 'deep-leaf-payload')
    assert.equal(
      adapter.evidence.current('ledger', { kind: 'artifact', ref: 'prior/nonexistent', sha256: childSha }).status,
      'MISSING',
    )
    assert.throws(
      () => adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'prior/nonexistent', sha256: childSha }),
      { code: 'ENOENT' },
    )

    // Security control: an UN-tombstoned physical regular file still rejects descendant resolution!
    const liveFile = path.join(fx.directory, 'livefile')
    fs.writeFileSync(liveFile, 'untombstoned-regular-file', { mode: 0o600 })
    assert.throws(
      () => realProjectPath(fx.directory, path.join(liveFile, 'child'), { directory: false, allowMissing: true }),
      err => err.code === 'PROJECT_PATH_TYPE_OR_IDENTITY' || err.code === 'ENOTDIR',
    )

    // #11: Empty options {} and { maxBytes: undefined } MUST succeed (never ARTIFACT_BYTE_POLICY_INVALID)
    for (const opts of [undefined, {}, { maxBytes: undefined }, { maxBytes: null }, { maxBytes: 1024 }]) {
      const idOpt = readArtifactIdentity(fx.directory, { kind: 'artifact', ref: 'prior/child' }, undefined, opts)
      assert.equal(idOpt.sha256, childSha)
      const proofOpt = artifactProof(fx.directory, { kind: 'artifact', ref: 'prior/child', sha256: childSha }, undefined, opts)
      assert.equal(proofOpt.sha256, childSha)
      const curOpt = artifactCurrentIdentity(fx.directory, { kind: 'artifact', ref: 'prior/child', sha256: childSha }, undefined, opts)
      assert.equal(curOpt.status, 'UNCHANGED')
      assert.equal(
        adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'prior/child', sha256: childSha }, undefined, opts).sha256,
        childSha,
      )
      assert.equal(
        adapter.evidence.current('ledger', { kind: 'artifact', ref: 'prior/child', sha256: childSha }, undefined, opts).status,
        'UNCHANGED',
      )
    }
    // Invalid byte policies still reject cleanly
    for (const badOpts of [{ maxBytes: 0 }, { maxBytes: -1 }, { maxBytes: '10' }, { maxBytes: NaN }]) {
      assert.throws(
        () => readArtifactIdentity(fx.directory, { kind: 'artifact', ref: 'prior/child' }, undefined, badOpts),
        { code: 'ARTIFACT_BYTE_POLICY_INVALID' },
      )
    }
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 9. [DSH R8 P2 #12, #13, #14 + OC R6 #12, #13] Guarded DB proxy valueOf & asyncDispose,
//    journal tx close(), and standalone journal startup leak cleanup
// ---------------------------------------------------------------------------
test('DSH R8 #12/#13/#14 & OC R6 #12/#13: guarded DB proxy valueOf/asyncDispose fenced, journal tx.close() forbidden, and standalone journal closes DB on SCHEMA_SQL or sidecar lstat failure', async t => {
  // Part A [DSH R8 #12 + OC R6 #12]: tx.db.valueOf(), tx.rawDb.valueOf(), tx.valueOf(), Symbol.asyncDispose
  const fxA = makeFixture(t, 'dsh-r8-12-')
  const db = new WorkflowDatabase(fxA.directory, storageBinding(fxA.storageRoot, fxA.directory), { create: true })
  try {
    db.transaction(tx => {
      assert.equal(tx.db.valueOf(), tx.db, 'tx.db.valueOf() must return guarded proxy, NEVER raw DatabaseSync')
      assert.equal(tx.rawDb.valueOf(), tx.rawDb, 'tx.rawDb.valueOf() must return guarded proxy')
      assert.equal(tx.valueOf(), tx, 'tx.valueOf() must return guarded tx proxy')
      assert.throws(() => tx.db.valueOf().close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => tx.rawDb.valueOf().close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => tx.valueOf().close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      if (Symbol.asyncDispose) {
        assert.throws(() => tx.db[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
        assert.throws(() => tx.rawDb[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
        assert.throws(() => tx[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      }
      const stmt = tx.q('SELECT 1 AS n')
      assert.equal(stmt.valueOf(), stmt, 'guarded statement valueOf() must return proxy')
      if (typeof tx.db.createTagStore === 'function') {
        const tag = tx.db.createTagStore()
        assert.equal(tag.valueOf(), tag, 'guarded tagStore valueOf() must return proxy')
        assert.equal(tag.valueOf().db, tx.db)
      }
    })
    assert.equal(db.q('SELECT 1 AS n').get().n, 1)

    // Retained tx.db.valueOf() from rejected async tx stays fenced
    let leakedValueOf = null
    assert.throws(
      () => db.transaction(tx => {
        leakedValueOf = tx.db.valueOf()
        return Promise.resolve()
      }),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )
    assert.throws(() => leakedValueOf.close(), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
    assert.throws(() => leakedValueOf.exec('SELECT 1'), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
    assert.equal(db.q('SELECT 1 AS n').get().n, 1)
  } finally {
    db.close()
  }

  // Part B [DSH R8 #13 + OC R6 #12]: journal.tx(tx => tx.close()) forbidden in hosted and standalone modes
  for (const mode of ['hosted', 'standalone']) {
    const fxJ = makeFixture(t, `dsh-r8-13-${mode}-`)
    const hostDb = mode === 'hosted'
      ? new WorkflowDatabase(fxJ.directory, storageBinding(fxJ.storageRoot, fxJ.directory), { create: true })
      : null
    const journal = hostDb
      ? new SqliteFlowJournalStore({ workflowDatabase: hostDb })
      : new SqliteFlowJournalStore({ directory: fxJ.directory })
    try {
      assert.throws(() => journal.tx(tx => tx.close()), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => journal.tx(tx => tx.open()), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => journal.tx(tx => tx[Symbol.dispose]()), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      if (Symbol.asyncDispose) {
        assert.throws(() => journal.tx(tx => tx[Symbol.asyncDispose]()), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      }
      assert.throws(() => journal.tx(tx => tx.valueOf().close()), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      // Owning journal DB remains open and functional!
      journal.setIndexVersion('s1', 'v1')
      assert.equal(journal.getIndexVersion('s1'), 'v1')
    } finally {
      journal.close()
      hostDb?.close()
    }
  }

  // Part C [DSH R8 #14 + OC R6 #13]: Standalone journal startup failures close owned DatabaseSync
  const fxLeak1 = makeFixture(t, 'dsh-r8-14-schema-')
  const origExec = DatabaseSync.prototype.exec
  const origClose = DatabaseSync.prototype.close
  let closeCalls = 0
  const closeSpy = t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
    closeCalls++
    return origClose.apply(this, args)
  })
  const execSpy = t.mock.method(DatabaseSync.prototype, 'exec', function (sql) {
    if (String(sql).includes('CREATE TABLE IF NOT EXISTS flow_invocation')) {
      throw Object.assign(new Error('SQLITE_FULL: schema init failed'), { code: 'ERR_SQLITE_ERROR', errcode: 13 })
    }
    return origExec.call(this, sql)
  })
  try {
    closeCalls = 0
    assert.throws(() => new SqliteFlowJournalStore({ directory: fxLeak1.directory }), { errcode: 13 })
    assert.ok(closeCalls >= 1, 'standalone journal must close DatabaseSync when SCHEMA_SQL throws')
  } finally {
    execSpy.mock.restore()
    closeSpy.mock.restore()
  }

  // OC R6 #13: sidecar fs.lstatSync EIO in openStandaloneJournalDb closes owned DatabaseSync
  const fxLeak2 = makeFixture(t, 'dsh-r8-oc13-sidecar-')
  const origLstat = fs.lstatSync
  const closeSpy2 = t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
    closeCalls++
    return origClose.apply(this, args)
  })
  const lstatSpy2 = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (String(p).endsWith('flow-journal.sqlite-wal')) {
      throw Object.assign(new Error('EIO: sidecar lstat failed'), { code: 'EIO' })
    }
    return origLstat(p, opts)
  })
  try {
    closeCalls = 0
    assert.throws(() => new SqliteFlowJournalStore({ directory: fxLeak2.directory }), { code: 'EIO' })
    assert.ok(closeCalls >= 1, 'openStandaloneJournalDb must close DatabaseSync when sidecar lstatSync throws')
  } finally {
    lstatSpy2.mock.restore()
    closeSpy2.mock.restore()
  }
})

// ---------------------------------------------------------------------------
// 10. [Pi R5 #8, #9, #10, #11 + OC R6 #1, #3, #8, #9] Cross-pollination hardenings
// ---------------------------------------------------------------------------
test('Pi R5 #8/#9: pre-origin graph/witness migration propagates EIO (only catches SyntaxError) and migrates genuine graph/witness even when public copy.json shares identical bytes', t => {
  const buildPreOriginWithCopy = (prefix) => {
    const fx = makeFixture(t, prefix)
    const binding = storageBinding(fx.storageRoot, fx.directory)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
    })
    const doc1 = { revision: 1, label: 'genuine-legacy' }
    const ledger = adapter.openLedger({ codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate })
    ledger.compareAndSwap(0, () => doc1)
    const stateRow = adapter._storage.db.info('.unitflow-ledger/state')
    const witnessRow = adapter._storage.db.info('.unitflow-ledger/witness')
    const witnessBytes = adapter._storage.db.read('.unitflow-ledger/witness')
    const stateBytes = adapter._storage.db.read('.unitflow-ledger/state')
    adapter._storage.close()

    // Rebuild files table without origin column: legacy graph/state + graph/witness + public copy.json sharing witness doc ID!
    const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    try {
      raw.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
      raw.exec('CREATE TABLE files_old(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents, generation INTEGER NOT NULL, updated INTEGER NOT NULL) WITHOUT ROWID')
      raw.prepare("INSERT INTO files_old VALUES('graph/state','graph',?,1,1000)").run(stateRow.doc)
      raw.prepare("INSERT INTO files_old VALUES('graph/witness','graph',?,1,1000)").run(witnessRow.doc)
      raw.prepare("INSERT INTO files_old VALUES('copy.json','.',?,1,1000)").run(witnessRow.doc)
      raw.prepare("INSERT INTO files_old VALUES('copy-state.json','.',?,1,1000)").run(stateRow.doc)
      raw.exec('DROP TABLE files; ALTER TABLE files_old RENAME TO files; CREATE INDEX file_directory ON files(parent,name); CREATE INDEX files_doc ON files(doc); COMMIT')
    } finally {
      raw.close()
    }
    return { fx, binding, doc1, witnessBytes, stateBytes }
  }

  // Pi R5 #9: Public copy.json sharing identical doc ID with graph/witness MUST NOT block migrating genuine graph/witness & graph/state!
  const c1 = buildPreOriginWithCopy('dsh-r8-pi9-')
  const ro = new WorkflowDatabase(c1.fx.directory, c1.binding, { readOnly: true, storageRoot: c1.fx.storageRoot })
  try {
    assert.equal(ro.info('graph/witness')?.origin, 'legacy_ledger')
    assert.equal(ro.info('graph/state')?.origin, 'legacy_ledger')
    assert.equal(ro.info('copy.json')?.origin, 'public')
  } finally {
    ro.close()
  }
  const rw = new WorkflowDatabase(c1.fx.directory, c1.binding, { storageRoot: c1.fx.storageRoot })
  try {
    assert.equal(rw.info('.unitflow-ledger/witness')?.origin, 'ledger')
    assert.equal(rw.info('.unitflow-ledger/state')?.origin, 'ledger')
    assert.equal(rw.info('graph/witness'), undefined)
    assert.equal(rw.info('graph/state'), undefined)
    assert.equal(rw.info('copy.json')?.origin, 'public')
    assert.deepEqual(rw.read('copy.json'), c1.witnessBytes)
    assert.deepEqual(rw.read('copy-state.json'), c1.stateBytes)
  } finally {
    rw.close()
  }

  // Pi R5 #8: Transient EIO reading graph/witness during pre-origin migration MUST NOT be swallowed!
  const c2 = buildPreOriginWithCopy('dsh-r8-pi8-')
  const origRange = WorkflowDatabase.prototype.range
  const rangeSpy = t.mock.method(WorkflowDatabase.prototype, 'range', function (row, ...rest) {
    const err = Object.assign(new Error('EIO: chunk read error'), { code: 'EIO' })
    throw err
  })
  try {
    assert.throws(
      () => new WorkflowDatabase(c2.fx.directory, c2.binding, { storageRoot: c2.fx.storageRoot }),
      { code: 'EIO' },
      'EIO reading graph/witness during pre-origin migration must fail closed, never misclassify as public',
    )
  } finally {
    rangeSpy.mock.restore()
  }
  // Verify DB was rolled back and genuine graph/witness migrates cleanly once EIO clears
  const recovered = new WorkflowDatabase(c2.fx.directory, c2.binding, { storageRoot: c2.fx.storageRoot })
  try {
    assert.equal(recovered.info('.unitflow-ledger/witness')?.origin, 'ledger')
    assert.equal(recovered.info('.unitflow-ledger/state')?.origin, 'ledger')
  } finally {
    recovered.close()
  }
})

test('Pi R5 #10: deriveGenerationPins rethrows transient SQLite I/O errors unmodified and never evicts healthy prior generations', t => {
  const fx = makeFixture(t, 'dsh-r8-pi10-')
  const binding = storageBinding(fx.storageRoot, fx.directory)
  const img = makePngPayload(0x52)
  const sourceImg = path.join(fx.base, 'img.png')
  fs.writeFileSync(sourceImg, img.raw, { mode: 0o600 })

  const db = new WorkflowDatabase(fx.directory, binding, {
    create: true,
    mediaLookup: sha => (sha === img.sha ? sourceImg : null),
  })
  try {
    db.put('a.txt', Buffer.from('gen-1-healthy'), { publicBlob: true })
    const g1 = backupWorkflow(db)
    db.put('b.json', img.docBytes, { publicBlob: true })
    const g2 = backupWorkflow(db)

    // Convert g2 to legacy generation omitting pins
    const recoveryDir = path.join(fx.directory, 'recovery')
    const manifestPath = path.join(recoveryDir, 'manifest.json')
    const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
    const g2Entry = parsed.content.generations.find(g => g.id === g2.generation)
    delete g2Entry.pins
    parsed.checksum = sha256(JSON.stringify(parsed.content))
    fs.writeFileSync(manifestPath, JSON.stringify(parsed), { mode: 0o600 })

    const beforeIds = parsed.content.generations.map(g => g.id)
    const origPrepare = DatabaseSync.prototype.prepare

    // Every transient SQLite error code (including extended SQLITE_IOERR_READ=266) inside
    // deriveGenerationPins must propagate unmodified!
    for (const errcode of [10, 266, 5, 7, 14, 13, 3, 8]) {
      let pinQueryCount = 0
      const prepSpy = t.mock.method(DatabaseSync.prototype, 'prepare', function (sql) {
        if (String(sql).includes('FROM images i JOIN layout_images l')) {
          pinQueryCount++
          // Call #1 is capture() inspecting the incoming snapshot; call #2 is deriveGenerationPins()!
          if (pinQueryCount === 2) {
            const err = Object.assign(new Error(`transient sqlite error ${errcode}`), {
              code: 'ERR_SQLITE_ERROR',
              errcode,
            })
            throw err
          }
        }
        return origPrepare.call(this, sql)
      })
      try {
        assert.throws(
          () => backupWorkflow(db),
          err => err.code === 'ERR_SQLITE_ERROR' && err.errcode === errcode,
          `transient SQLite errcode ${errcode} must propagate unmodified (never WORKFLOW_BACKUP_CORRUPT)`,
        )
        assert.equal(pinQueryCount, 2, `expected deriveGenerationPins query for errcode ${errcode}`)
      } finally {
        prepSpy.mock.restore()
      }
      const afterIds = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content.generations.map(g => g.id)
      assert.deepEqual(afterIds, beforeIds, `healthy generations must remain intact after SQLite errcode ${errcode}`)
    }
  } finally {
    db.close()
  }
})

test('Pi R5 #11 & OC R6 #8/#9: Windows legacy bindings discover third spellings, all-upper/lower, mixed-case (C:\\Data, c:\\data\\work), and clean up leftover legacy external identity even when canonical identity exists', t => {
  // Part A [Pi R5 #11 + OC R6 #8]: Third spellings & mixed-case root/dir pairs
  const rawRoot = 'C:\\Data'
  const rawDir = 'C:\\Data\\Work'
  const lowerRoot = 'c:\\data'
  const lowerDir = 'c:\\data\\work'

  const origRealNative = fs.realpathSync.native
  const nativeSpy = t.mock.method(fs.realpathSync, 'native', p => {
    const k = storePathKey(String(p), 'win32')
    if (k === 'c:\\data') return rawRoot
    if (k === 'c:\\data\\work') return rawDir
    return origRealNative(p)
  })
  try {
    const candidates = new Set(legacyStorageBindings(lowerRoot, lowerDir, 'win32'))
    const expectedThirdSpellings = [
      ['C:\\DATA', 'C:\\DATA\\WORK'],
      ['c:\\DATA', 'c:\\DATA\\WORK'],
      ['C:\\DATA', 'C:\\DATA\\Work'],
      ['C:\\Data', 'C:\\data\\WORK'],
      ['C:\\Data', 'c:\\data\\work'], // OC R6 #8 mixed-case root/dir pair!
      ['c:\\data', 'C:\\Data\\Work'],
      ['C:\\data', 'C:\\Data\\work'],
    ]
    for (const [r, d] of expectedThirdSpellings) {
      const h = sha256(JSON.stringify([r, d]))
      assert.equal(candidates.has(h), true, `expected legacyStorageBindings to include (${r}, ${d})`)
    }
  } finally {
    nativeSpy.mock.restore()
  }

  // Real disk open with third spelling (e.g. all-uppercase segment WINDATA + mixed WorkDir)
  const fx = makeFixture(t, 'dsh-r8-pi11-')
  const diskRoot = path.join(fx.base, 'WinData')
  const diskDir = path.join(diskRoot, 'WorkDir')
  fs.mkdirSync(diskDir, { recursive: true, mode: 0o700 })
  const thirdRoot = path.join(fx.base, 'WINDATA')
  const thirdDir = path.join(fx.base, 'WINDATA', 'workdir')
  const thirdBinding = legacyStorageBinding(thirdRoot, thirdDir)
  const canonicalBinding = storageBinding(diskRoot, diskDir, 'win32')
  assert.ok(legacyStorageBindings(diskRoot, diskDir, 'win32').includes(thirdBinding))

  const seedDb = new WorkflowDatabase(diskDir, thirdBinding, { create: true })
  seedDb.put('hello.txt', Buffer.from('third-spelling-ok'), { publicBlob: true })
  seedDb.close()
  fs.writeFileSync(path.join(diskDir, '.workflow-storage-v1'), thirdBinding + '\n', { mode: 0o600 })

  // OC R6 #9: Seed BOTH canonical external identity AND leftover legacy external identity (simulating interrupted cleanup)
  const extDir = path.join(diskRoot, '.dsh', 'workflow-sqlite-v1')
  fs.mkdirSync(extDir, { recursive: true, mode: 0o700 })
  const canonicalExt = path.join(extDir, canonicalBinding)
  const legacyExt = path.join(extDir, thirdBinding)
  fs.writeFileSync(canonicalExt, canonicalBinding + '\n', { mode: 0o600 })
  fs.writeFileSync(legacyExt, thirdBinding + '\n', { mode: 0o600 })

  const opened = openWorkflowStorage({
    projectRoot: diskRoot,
    storageRoot: diskRoot,
    directory: diskDir,
    storageFormat: 'sqlite',
    platform: 'win32',
  })
  try {
    assert.equal(opened.db.read('hello.txt').toString('utf8'), 'third-spelling-ok')
    assert.equal(opened.db.q('SELECT binding FROM instance WHERE id=1').get().binding, canonicalBinding)
    assert.equal(fs.existsSync(canonicalExt), true)
    assert.equal(fs.existsSync(legacyExt), false, 'OC R6 #9: leftover legacy external identity must be cleaned even when canonical identity already exists')
  } finally {
    opened.close()
  }
})

test('OC R6 #1 & #3: transient EIO reading live graph propagates in inspect/recoveryPlan/restore (never authorizes downgrade), and auto storage discovers named files-mode witnesses', async t => {
  // Part A [OC R6 #1]: Transient EIO reading live rev 2 graph MUST propagate in inspect/recoveryPlan/restore
  // and NEVER authorize downgrading live rev 2 back to stale rev 1!
  const fx1 = makeFixture(t, 'dsh-r8-oc1-')
  const store1 = new TrackedGraphStore({
    projectRoot: fx1.storageRoot,
    directory: fx1.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  const rev1 = store1.compareAndSwap(0, () => ({ revision: 1, title: 'rev-1' }))
  const rev1WitnessChecksum = store1.witness.read().checksum
  const rev1WitnessRaw = fs.readFileSync(store1.witness.file)
  const rev2 = store1.compareAndSwap(1, () => ({ revision: 2, title: 'rev-2' }))
  assert.equal(rev2.revision, 2)

  // Replace witness with older rev 1 witness while live graph file is rev 2, then inject EIO on live graph read!
  fs.writeFileSync(store1.witness.file, rev1WitnessRaw, { mode: 0o600 })
  const origOpen = fs.openSync
  const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    if (path.resolve(String(p)) === store1.file) {
      throw Object.assign(new Error('EIO: live graph transient I/O error'), { code: 'EIO' })
    }
    return origOpen(p, flags, mode)
  })
  try {
    assert.throws(() => store1.inspect(), { code: 'EIO' }, 'inspect() must propagate transient EIO')
    assert.throws(() => store1.recoveryPlan(), { code: 'EIO' }, 'recoveryPlan() must propagate transient EIO')
    assert.throws(() => store1.restore(rev1WitnessChecksum), { code: 'EIO' }, 'restore() must propagate transient EIO and never downgrade rev 2 to rev 1')
  } finally {
    openSpy.mock.restore()
  }
  // Live rev 2 graph on disk MUST remain completely untouched!
  assert.deepEqual(JSON.parse(fs.readFileSync(store1.file, 'utf8')), rev2)

  // Also test direct restore() when inspect() passed before EIO hit inside restore's locked re-read!
  const origRawRead = store1.raw.read.bind(store1.raw)
  let rawReads = 0
  const readSpy = t.mock.method(store1.raw, 'read', () => {
    rawReads++
    if (rawReads === 1) return null // pretend missing during pre-lock inspect so restore() enters locked section
    throw Object.assign(new Error('EIO: locked live graph read error'), { code: 'EIO' })
  })
  try {
    assert.throws(() => store1.restore(rev1WitnessChecksum), { code: 'EIO' })
  } finally {
    readSpy.mock.restore()
  }
  assert.deepEqual(JSON.parse(fs.readFileSync(store1.file, 'utf8')), rev2, 'locked EIO must never overwrite rev 2 with rev 1')

  // Part B [OC R6 #3]: Auto-storage openWorkflowStorage discovers named files-mode witness
  // even when the workflow directory itself was wiped/lost -> stays in files mode -> BOTH_GRAPHS_LOST -> recoverable!
  const fx3 = makeFixture(t, 'dsh-r8-oc3-')
  const filesAdapter = createDshStorageAdapter({
    projectRoot: fx3.projectRoot,
    storageRoot: fx3.storageRoot,
    directory: fx3.directory,
    storageFormat: 'files',
  })
  const named = filesAdapter.openLedger({
    fileName: 'custom-named.json',
    codec: null,
    validate: genericValidate,
    validateUpdate: genericUpdateValidate,
  })
  const savedDoc = named.compareAndSwap(0, () => ({ revision: 1, label: 'named-survives-dir-loss' }))
  await filesAdapter.close()

  // Wipe the ENTIRE workflow directory (losing custom-named.json, .workflow-ledgers.json, etc.)
  // while the external named witness under <storageRoot>/.dsh/workflow-witnesses-v1/ survives!
  fs.rmSync(fx3.directory, { recursive: true, force: true })
  fs.mkdirSync(fx3.directory, { recursive: true, mode: 0o700 })

  const reopenedAuto = createDshStorageAdapter({
    projectRoot: fx3.projectRoot,
    storageRoot: fx3.storageRoot,
    directory: fx3.directory,
    storageFormat: 'auto',
  })
  try {
    assert.equal(reopenedAuto._storage, null, 'auto storage must stay in files mode when a named ledger witness survives')
    assert.equal(fs.existsSync(path.join(fx3.directory, 'workflow.sqlite')), false)
    const reopenedNamed = reopenedAuto.openLedger({
      fileName: 'custom-named.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const insp = reopenedNamed.inspect()
    assert.equal(insp.presence.state, 'BOTH_GRAPHS_LOST')
    const plan = reopenedNamed.recoveryPlan(insp)
    assert.equal(plan.canRestore, true)
    reopenedNamed.restore(plan.expectedWitnessChecksum)
    assert.deepEqual(reopenedNamed.read(), savedDoc)
  } finally {
    await reopenedAuto.close()
  }
})
