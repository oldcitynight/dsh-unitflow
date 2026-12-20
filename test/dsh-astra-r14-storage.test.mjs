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
import { acquireFileLease } from '../platform/lease.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  acquireBlobsTxLease,
  hasLiveBlobsTxWriter,
} from '../platform/store.mjs'
import { backupWorkflow, restoreWorkflow } from '../workflow-backup.mjs'
import { WorkflowDatabase } from '../workflow-database.mjs'
import { openWorkflowStorage, storageBinding } from '../workflow-io.mjs'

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


function makeFixture(t, prefix = 'dsh-r14-storage-') {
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

// ---------------------------------------------------------------------------
// 1. [DSH R14 #6 (P2)]
//    `workflow-backup.mjs` MUST classify `ESTALE` (and `EWOULDBLOCK`, `EINTR`)
//    as a transient I/O error — NEVER returning `WORKFLOW_BACKUP_BLOCK_CHANGED`
//    and NEVER triggering silent segment replacement/deletion!
// ---------------------------------------------------------------------------
test('DSH R14 #6: backupWorkflow classifies ESTALE/EWOULDBLOCK/EINTR as transient I/O errors during verification and segment reuse without WORKFLOW_BACKUP_BLOCK_CHANGED or segment deletion', t => {
  const transientCodes = ['ESTALE', 'EWOULDBLOCK', 'EINTR']

  for (const errCode of transientCodes) {
    const fx = makeFixture(t, `dsh-r14-6-${errCode.toLowerCase()}-`)
    const binding = storageBinding(fx.storageRoot, fx.directory)
    const db = new WorkflowDatabase(fx.directory, binding, { create: true })
    t.after(() => { try { db.close() } catch {} })

    // Create initial healthy backup generation #1 with a real segment part
    db.put('notes/a.txt', 'alpha-' + 'x'.repeat(2048))
    const gen1 = backupWorkflow(db)
    const recoveryDir = path.join(fx.directory, 'recovery')
    const manifestPath = path.join(recoveryDir, 'manifest.json')
    const manifestBeforeRaw = fs.readFileSync(manifestPath, 'utf8')
    const manifestBefore = JSON.parse(manifestBeforeRaw)
    const originalParts = fs.readdirSync(recoveryDir).filter(name => /^part-[a-f0-9-]{36}$/.test(name)).sort()
    assert.ok(originalParts.length >= 1, 'initial backup must create at least one segment part')
    const originalPartPath = path.join(recoveryDir, originalParts[0])
    const originalPartStat = fs.lstatSync(originalPartPath, { bigint: true })
    const originalPartBytes = fs.readFileSync(originalPartPath)

    // Part A: Inject ONE transient error while reusing an existing healthy segment
    // during backupWorkflow() (first open of the original part during capture reuse check).
    // MUST propagate the transient error, NEVER rewrite the segment, and NEVER delete original part!
    {
      const origOpen = fs.openSync
      let injected = false
      const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
        if (!injected && path.resolve(String(p)) === originalPartPath) {
          injected = true
          throw Object.assign(new Error(`${errCode}: transient segment reuse read`), { code: errCode })
        }
        return origOpen(p, flags, mode)
      })
      try {
        assert.throws(
          () => backupWorkflow(db),
          err => err?.code === errCode && err?.code !== 'WORKFLOW_BACKUP_BLOCK_CHANGED',
          `${errCode}: reuse check must propagate ${errCode}, never self-heal/replace segment`,
        )
      } finally {
        openSpy.mock.restore()
      }
      assert.equal(injected, true, `${errCode}: injection on segment reuse must have fired`)
      const partsAfter = fs.readdirSync(recoveryDir).filter(name => /^part-[a-f0-9-]{36}$/.test(name)).sort()
      assert.deepEqual(partsAfter, originalParts, `${errCode}: original healthy segment must NOT be replaced or deleted`)
      const statAfter = fs.lstatSync(originalPartPath, { bigint: true })
      assert.equal(statAfter.ino, originalPartStat.ino, `${errCode}: original healthy segment inode must remain untouched`)
      assert.ok(fs.readFileSync(originalPartPath).equals(originalPartBytes))
      assert.equal(fs.readFileSync(manifestPath, 'utf8'), manifestBeforeRaw, `${errCode}: manifest must remain unchanged`)
    }

    // Part B: Mutate DB so backup creates a brand-new block, then inject ONE transient error
    // during final retained-generation verification (lines 541-551) while reading the prior healthy segment!
    // MUST propagate the transient error, NEVER classify it as WORKFLOW_BACKUP_BLOCK_CHANGED,
    // and clean up newly created unreferenced parts without touching original healthy segment!
    {
      db.put('notes/b.txt', 'beta-' + 'y'.repeat(4096))
      const origRead = fs.readSync
      const origOpen = fs.openSync
      const targetPartFds = new Set()
      let verifyInjected = false
      // Allow reuse/delta reads on original part, then inject on the verification read of original part.
      // Because db changed, at least one block from gen1 is only read during the final verification loop
      // (or on second open of originalPartPath).
      let originalPartOpenCount = 0
      const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
        const fd = origOpen(p, flags, mode)
        if (path.resolve(String(p)) === originalPartPath) {
          originalPartOpenCount++
          targetPartFds.add(fd)
        }
        return fd
      })
      // First pass without injection? No — let's inject on the LAST open of originalPartPath
      // by injecting on fs.readSync once we see a read on originalPartPath during final verify!
      // Specifically: gen1 has 1 block (DB < 64 KiB) which is changed after db.put('notes/b.txt'),
      // so during capture:
      //   open #1 of originalPartPath = delta base decode (line 491)
      //   open #2 of originalPartPath = final retained-block verification (line 544)!
      // Injecting on open #2 deterministically hits line 544 (final verify)!
      const readSpy = t.mock.method(fs, 'readSync', (fd, buf, offset, len, pos) => {
        if (!verifyInjected && targetPartFds.has(fd) && originalPartOpenCount >= 2) {
          verifyInjected = true
          throw Object.assign(new Error(`${errCode}: transient verify read`), { code: errCode })
        }
        return origRead(fd, buf, offset, len, pos)
      })
      try {
        assert.throws(
          () => backupWorkflow(db),
          err => err?.code === errCode && err?.code !== 'WORKFLOW_BACKUP_BLOCK_CHANGED',
          `${errCode}: final verification must propagate ${errCode}, NEVER WORKFLOW_BACKUP_BLOCK_CHANGED`,
        )
      } finally {
        readSpy.mock.restore()
        openSpy.mock.restore()
      }
      assert.equal(verifyInjected, true, `${errCode}: injection during final verification must have fired`)
      const partsAfter = fs.readdirSync(recoveryDir).filter(name => /^part-[a-f0-9-]{36}$/.test(name)).sort()
      assert.deepEqual(partsAfter, originalParts, `${errCode}: failed backup must leave only original healthy segment`)
      assert.equal(fs.readFileSync(manifestPath, 'utf8'), manifestBeforeRaw, `${errCode}: manifest must remain unchanged`)
    }

    // Recovery control: next healthy backup succeeds cleanly AND gen1 remains restorable!
    const gen2 = backupWorkflow(db)
    assert.equal(gen2.retained, 2)
    assert.notEqual(gen2.generation, gen1.generation)
    assert.equal(manifestBefore.content.generations[0].id, gen1.generation)

    const restoreDir = path.join(fx.base, `restored-${errCode}`)
    fs.mkdirSync(restoreDir, { mode: 0o700 })
    const restoredId = restoreWorkflow(recoveryDir, path.join(restoreDir, 'workflow.sqlite'), gen1.generation)
    assert.equal(restoredId, gen1.generation)
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R14 #7 (P2)]
//    `evidence.same()` MUST recognize two case-insensitive / Unicode-normalizing
//    Darwin spellings of the same file (`Report.txt` vs `report.txt`, and NFC
//    `Caf\u00e9.txt` vs NFD `Cafe\u0301.txt`) in BOTH `workspace` and `ledger`
//    scopes — without writing probe files on read-only paths, while returning
//    `false` on case-sensitive distinct files AND preserving OC R11 #6 transient
//    OS error propagation!
// ---------------------------------------------------------------------------
test('DSH R14 #7: evidence.same recognizes Darwin case-insensitive and NFC/NFD aliases in both workspace and ledger scopes without probe writes, while keeping CS siblings distinct and propagating transient errors', async t => {
  if (process.platform === 'win32') return

  // Test BOTH Darwin realpath models:
  //   Model A ('preserve-input'): fs.realpathSync returns input spelling (matching real Node on macOS APFS)
  //   Model B ('disk-canonical'): fs.realpathSync returns on-disk canonical spelling (like realpathSync.native)
  for (const realpathMode of ['preserve-input', 'disk-canonical']) {
    const fx = makeFixture(t, `dsh-r14-7-darwin-${realpathMode}-`)
    const wsReport = path.join(fx.projectRoot, 'Report.txt')
    const wsSubDir = path.join(fx.projectRoot, 'SubDir')
    const wsNested = path.join(wsSubDir, 'Report.txt')
    const wsCafeNfc = path.join(fx.projectRoot, 'Caf\u00e9.txt')

    const ledReport = path.join(fx.directory, 'Report.txt')
    const ledSubDir = path.join(fx.directory, 'SubDir')
    const ledNested = path.join(ledSubDir, 'Report.txt')
    const ledCafeNfc = path.join(fx.directory, 'Caf\u00e9.txt')

    fs.mkdirSync(wsSubDir, { recursive: true, mode: 0o700 })
    fs.mkdirSync(ledSubDir, { recursive: true, mode: 0o700 })
    fs.writeFileSync(wsReport, 'approved', { mode: 0o600 })
    fs.writeFileSync(wsNested, 'approved-nested', { mode: 0o600 })
    fs.writeFileSync(wsCafeNfc, 'approved-cafe', { mode: 0o600 })
    fs.writeFileSync(ledReport, 'approved', { mode: 0o600 })
    fs.writeFileSync(ledNested, 'approved-nested', { mode: 0o600 })
    fs.writeFileSync(ledCafeNfc, 'approved-cafe', { mode: 0o600 })

    const mapDarwinRoot = (rootDir, p) => {
      const prefix = rootDir + path.sep
      if (p !== rootDir && !p.startsWith(prefix)) return null
      if (p === rootDir) return rootDir
      const rel = p.slice(prefix.length)
      const segs = rel.split(path.sep)
      const mapped = segs.map(seg => {
        const folded = seg.normalize('NFC').toLowerCase()
        if (folded === 'report.txt') return 'Report.txt'
        if (folded === 'subdir') return 'SubDir'
        if (folded === 'caf\u00e9.txt') return 'Caf\u00e9.txt'
        return seg
      })
      return path.join(rootDir, ...mapped)
    }
    const mapDarwin = p => {
      if (typeof p !== 'string') return p
      return mapDarwinRoot(fx.projectRoot, p) ?? mapDarwinRoot(fx.directory, p) ?? p
    }

    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const origOpen = fs.openSync
    const origReadFile = fs.readFileSync
    const origReaddir = fs.readdirSync
    const origRealpath = fs.realpathSync
    const origWriteFile = fs.writeFileSync

    let writeAttempts = 0
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapDarwin(p), opts))
    const statSpy = t.mock.method(fs, 'statSync', (p, opts) => origStat(mapDarwin(p), opts))
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (typeof flags === 'number' && (flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT))) {
        writeAttempts++
      } else if (typeof flags === 'string' && /[wa+]/.test(flags)) {
        writeAttempts++
      }
      return origOpen(mapDarwin(p), flags, mode)
    })
    const readFileSpy = t.mock.method(fs, 'readFileSync', (p, ...rest) => origReadFile(mapDarwin(p), ...rest))
    const readdirSpy = t.mock.method(fs, 'readdirSync', (p, ...rest) => origReaddir(mapDarwin(p), ...rest))
    const realpathSpy = t.mock.method(fs, 'realpathSync', (p, ...rest) => {
      const mapped = mapDarwin(p)
      const canonical = origRealpath(mapped, ...rest)
      if (realpathMode === 'preserve-input' && typeof p === 'string' && mapped !== p) {
        return path.resolve(p)
      }
      return canonical
    })
    const writeFileSpy = t.mock.method(fs, 'writeFileSync', (...args) => {
      writeAttempts++
      return origWriteFile(...args)
    })

    // Also test readOnly: true with 0o500 directories to prove ZERO probe writes!
    fs.chmodSync(wsSubDir, 0o500)
    fs.chmodSync(ledSubDir, 0o500)
    fs.chmodSync(fx.projectRoot, 0o500)
    fs.chmodSync(fx.directory, 0o500)

    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly: true,
    })
    try {
      for (const scope of ['workspace', 'ledger']) {
        const root = scope === 'workspace' ? fx.projectRoot : fx.directory
        // Both spellings read identical bytes
        assert.equal(adapter.evidence.readText(scope, 'Report.txt'), 'approved')
        assert.equal(adapter.evidence.readText(scope, 'report.txt'), 'approved')
        assert.equal(adapter.evidence.readText(scope, 'SubDir/Report.txt'), 'approved-nested')
        assert.equal(adapter.evidence.readText(scope, 'subdir/report.txt'), 'approved-nested')
        assert.equal(adapter.evidence.readText(scope, 'Caf\u00e9.txt'), 'approved-cafe')
        assert.equal(adapter.evidence.readText(scope, 'Cafe\u0301.txt'), 'approved-cafe')

        // evidence.same() MUST return true for all case-insensitive & NFC/NFD aliases!
        assert.equal(
          adapter.evidence.same(scope, 'Report.txt', 'report.txt'),
          true,
          `${realpathMode} ${scope}: Report.txt vs report.txt must be same`,
        )
        assert.equal(
          adapter.evidence.same(scope, { ref: 'report.txt' }, path.join(root, 'Report.txt')),
          true,
          `${realpathMode} ${scope}: wrapped relative lowercase vs absolute mixed-case must be same`,
        )
        assert.equal(
          adapter.evidence.same(scope, 'SubDir/Report.txt', 'subdir/report.txt'),
          true,
          `${realpathMode} ${scope}: nested case alias must be same`,
        )
        assert.equal(
          adapter.evidence.same(scope, 'Caf\u00e9.txt', 'Cafe\u0301.txt'),
          true,
          `${realpathMode} ${scope}: NFC vs NFD Caf\u00e9.txt must be same`,
        )
        // Missing future files under proven-CI parent dir also fold consistently
        assert.equal(
          adapter.evidence.same(scope, 'Future.txt', 'future.txt'),
          true,
          `${realpathMode} ${scope}: missing Future.txt vs future.txt under proven-CI dir must be same`,
        )
        // Distinct files MUST stay false
        assert.equal(
          adapter.evidence.same(scope, 'Report.txt', 'Caf\u00e9.txt'),
          false,
          `${realpathMode} ${scope}: distinct files must remain false`,
        )
        // Missing vs existing MUST stay false
        assert.equal(
          adapter.evidence.same(scope, 'Report.txt', 'Missing.txt'),
          false,
          `${realpathMode} ${scope}: existing vs missing must remain false`,
        )
      }
      assert.equal(writeAttempts, 0, `${realpathMode}: evidence.same on read-only Darwin paths must perform ZERO writes`)
    } finally {
      await adapter.close()
      lstatSpy.mock.restore()
      statSpy.mock.restore()
      openSpy.mock.restore()
      readFileSpy.mock.restore()
      readdirSpy.mock.restore()
      realpathSpy.mock.restore()
      writeFileSpy.mock.restore()
      fs.chmodSync(fx.projectRoot, 0o700)
      fs.chmodSync(fx.directory, 0o700)
      fs.chmodSync(wsSubDir, 0o700)
      fs.chmodSync(ledSubDir, 0o700)
    }
  }

  // Case-sensitive Darwin directory control: distinct files `Report.txt` and `report.txt`
  // MUST return false in BOTH workspace and ledger scopes, AND transient ESTALE/EIO MUST propagate!
  {
    const fx = makeFixture(t, 'dsh-r14-7-darwin-cs-')
    for (const root of [fx.projectRoot, fx.directory]) {
      fs.writeFileSync(path.join(root, 'Report.txt'), 'UPPER-FILE', { mode: 0o600 })
      fs.writeFileSync(path.join(root, 'report.txt'), 'lower-file', { mode: 0o600 })
      fs.writeFileSync(path.join(root, 'OnlyUpper.txt'), 'only-upper', { mode: 0o600 })
    }
    const csDifferentInode =
      fs.lstatSync(path.join(fx.projectRoot, 'Report.txt'), { bigint: true }).ino
      !== fs.lstatSync(path.join(fx.projectRoot, 'report.txt'), { bigint: true }).ino
    assert.equal(csDifferentInode, true, 'Linux temp dir must create distinct inodes for Report.txt and report.txt')

    const csAdapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly: true,
    })
    try {
      for (const scope of ['workspace', 'ledger']) {
        assert.equal(csAdapter.evidence.same(scope, 'Report.txt', 'report.txt'), false)
        assert.equal(csAdapter.evidence.same(scope, 'OnlyUpper.txt', 'onlyupper.txt'), false)
        assert.equal(csAdapter.evidence.same(scope, 'Future.txt', 'future.txt'), false)
        assert.equal(csAdapter.evidence.same(scope, 'Report.txt', 'Report.txt'), true)
      }

      // Security & transient error propagation controls (OC R11 #6 preserved!)
      const origLstat = fs.lstatSync
      const target = path.join(fx.directory, 'report.txt')
      for (const code of ['ESTALE', 'EIO', 'EACCES']) {
        const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
          if (path.resolve(String(p)) === target) {
            throw Object.assign(new Error(`${code}: injected during evidence.same`), { code })
          }
          return origLstat(p, opts)
        })
        try {
          assert.throws(
            () => csAdapter.evidence.same('ledger', 'Report.txt', 'report.txt'),
            { code },
            `evidence.same must propagate ${code} instead of swallowing to false`,
          )
        } finally {
          spy.mock.restore()
        }
      }
    } finally {
      await csAdapter.close()
    }
  }

  // Symlink & hard-link rejection controls + SQLite binary case-sensitivity control
  {
    const fx = makeFixture(t, 'dsh-r14-7-darwin-controls-')
    fs.writeFileSync(path.join(fx.projectRoot, 'Report.txt'), 'single', { mode: 0o600 })
    fs.symlinkSync(path.join(fx.projectRoot, 'Report.txt'), path.join(fx.projectRoot, 'report.txt'))
    fs.writeFileSync(path.join(fx.projectRoot, 'Hard.txt'), 'linked', { mode: 0o600 })
    fs.linkSync(path.join(fx.projectRoot, 'Hard.txt'), path.join(fx.projectRoot, 'hard.txt'))

    const sqlAdapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      platform: 'darwin',
    })
    try {
      // Symlink and hard-link aliases MUST still return false!
      assert.equal(sqlAdapter.evidence.same('workspace', 'Report.txt', 'report.txt'), false)
      assert.equal(sqlAdapter.evidence.same('workspace', 'Hard.txt', 'hard.txt'), false)

      // SQLite ledger keys are binary case-sensitive: Report.txt stored in SQLite must NOT alias missing report.txt
      sqlAdapter.blobs.writeBytes('Report.txt', Buffer.from('sqlite-upper'))
      assert.equal(sqlAdapter.evidence.same('ledger', 'Report.txt', 'report.txt'), false)
      assert.equal(sqlAdapter.evidence.same('ledger', 'Report.txt', path.join(fx.directory, 'Report.txt')), true)
    } finally {
      await sqlAdapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 3. [Proactive Cross-Pollination — Pi R13 #6]
//    `DshBlobStore.tx()` MUST NOT drop its lease reference before `lease.release()`
//    succeeds! A transient `EIO` while unlinking `.blobs-tx.lock.owner` must
//    retain the pending-release lease and automatically retry it at the top of
//    the next `tx()` and `close()`, never stranding the live process in `EBUSY`!
// ---------------------------------------------------------------------------
test('Pi R13 #6: DshBlobStore retains pending lease reference on release EIO and retries cleanly on next tx() and close() without EBUSY', async t => {
  const hideFlock = t => {
    const origExists = fs.existsSync
    return t.mock.method(fs, 'existsSync', p => {
      if (typeof p === 'string' && p.endsWith('/flock')) return false
      return origExists(p)
    })
  }

  // Part A: Retry on next tx() (wx-only backend where a stranded live-PID owner sentinel
  // immediately causes EBUSY if not retried!)
  {
    const fx = makeFixture(t, 'dsh-r14-pir13-6-tx-retry-')
    const store = new DshBlobStore({ directory: fx.directory, filesMode: true })
    const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
    const flockSpy = hideFlock(t)
    try {
      const origUnlink = fs.unlinkSync
      let failCount = 1
      const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
        if (failCount > 0 && path.resolve(String(p)) === ownerPath) {
          failCount--
          throw Object.assign(new Error('EIO: transient unlink failure on .blobs-tx.lock.owner'), { code: 'EIO' })
        }
        return origUnlink(p)
      })
      try {
        assert.throws(
          () => store.tx(() => {
            store.writeBytes('first.txt', Buffer.from('one'))
          }),
          { code: 'EIO' },
        )
      } finally {
        unlinkSpy.mock.restore()
      }

      // Sentinel is stranded on disk AND pending lease is retained
      assert.equal(fs.existsSync(ownerPath), true, '.blobs-tx.lock.owner must still exist after failed unlink')
      assert.equal(store.hasPendingLeaseRelease(), true, 'pending-release lease must be retained')

      // Confirm another wx claimant would see EBUSY while sentinel is stranded
      assert.throws(
        () => acquireFileLease(path.join(fx.directory, '.blobs-tx.lock'), { busy: 'EBUSY', nativeLock: false }),
        { code: 'EBUSY' },
      )

      // Next tx() on the same DshBlobStore MUST automatically flush the pending lease and SUCCEED (ZERO EBUSY!)
      store.tx(() => {
        store.writeBytes('second.txt', Buffer.from('two'))
      })
      assert.equal(store.hasPendingLeaseRelease(), false)
      assert.equal(fs.existsSync(ownerPath), false, '.blobs-tx.lock.owner must be cleaned up after retry tx()')
      assert.equal(store.readText('first.txt'), 'one')
      assert.equal(store.readText('second.txt'), 'two')
    } finally {
      flockSpy.mock.restore()
    }
  }

  // Part B: Retry on close() (both DshBlobStore.close() and createDshStorageAdapter.close(),
  // including consecutive EIO on first close() followed by clean recovery on second close()!)
  {
    const fx = makeFixture(t, 'dsh-r14-pir13-6-close-retry-')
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
      const origUnlink = fs.unlinkSync
      let failRemaining = 2 // EIO on tx() release AND EIO on first adapter.close()!
      const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
        if (failRemaining > 0 && path.resolve(String(p)) === ownerPath) {
          failRemaining--
          throw Object.assign(new Error('EIO: transient unlink failure'), { code: 'EIO' })
        }
        return origUnlink(p)
      })
      try {
        assert.throws(
          () => adapter.blobs.tx(() => {
            adapter.blobs.writeBytes('saved.txt', Buffer.from('durable'))
          }),
          { code: 'EIO' },
        )
        assert.equal(fs.existsSync(ownerPath), true)
        // First close() also encounters EIO -> adapter must NOT falsely mark itself closed!
        await assert.rejects(() => adapter.close(), { code: 'EIO' })
        assert.equal(fs.existsSync(ownerPath), true)
      } finally {
        unlinkSpy.mock.restore()
      }

      // Second close() retries pending lease release and cleans up `.blobs-tx.lock.owner`!
      await adapter.close()
      assert.equal(fs.existsSync(ownerPath), false, 'retry close() must unlink stranded .blobs-tx.lock.owner')
      assert.equal(roBlobs.readText('saved.txt'), 'durable', 'read-only reader must immediately succeed after close() cleanup')
    } finally {
      flockSpy.mock.restore()
    }
  }
})

// ---------------------------------------------------------------------------
// 4. [Proactive Cross-Pollination — Pi R13 #7]
//    Read-only blob access (`readOnly: true` seqlock) MUST immediately throw
//    `WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION` (with zero retry waits!) when
//    `.blobs-tx.epoch` is odd with `state === 'rollback_failed'` OR when
//    confirmed no live writer owns `.blobs-tx.lock` (absent owner, dead PID,
//    or aborted sentinel) and re-read confirms the same odd epoch — while still
//    throwing `WORKFLOW_STORAGE_BUSY` when a live writer holds `.blobs-tx.lock`!
// ---------------------------------------------------------------------------
test('Pi R13 #7: read-only DshBlobStore immediately throws WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on rollback_failed or stranded odd epoch without burning retries, while throwing WORKFLOW_STORAGE_BUSY for live writer', t => {
  const fx = makeFixture(t, 'dsh-r14-pir13-7-ro-odd-epoch-')
  const rw = new DshBlobStore({ directory: fx.directory, filesMode: true })
  rw.writeBytes('note.txt', Buffer.from('committed-v1'))
  const ro = new DshBlobStore({ directory: fx.directory, filesMode: true, readOnly: true })
  const epochPath = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)
  const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')

  assert.equal(ro.readText('note.txt'), 'committed-v1')

  // Helper to verify zero Atomics.wait retries when failing fast with INCOMPLETE_TRANSACTION
  const assertImmediateIncomplete = label => {
    const origWait = Atomics.wait
    let waitCalls = 0
    const waitSpy = t.mock.method(Atomics, 'wait', (...args) => {
      waitCalls++
      return origWait(...args)
    })
    try {
      for (const [opName, op] of [
        ['readText', () => ro.readText('note.txt')],
        ['exists', () => ro.exists('note.txt')],
        ['stat', () => ro.stat('note.txt')],
        ['list', () => ro.list('')],
        ['readRange', () => ro.readRange('note.txt', 0, 4)],
        ['usageBytes', () => ro.usageBytes('')],
      ]) {
        assert.throws(
          op,
          { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
          `${label} (${opName}): must throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION`,
        )
      }
      assert.equal(waitCalls, 0, `${label}: must fail immediately without burning retry waits`)
    } finally {
      waitSpy.mock.restore()
    }
  }

  // Case A: Explicit `state === 'rollback_failed'` (no owner file)
  fs.writeFileSync(
    epochPath,
    JSON.stringify({ seq: 3, state: 'rollback_failed', txId: '11111111-1111-4111-8111-111111111111' }) + '\n',
    { mode: 0o600 },
  )
  assertImmediateIncomplete('rollback_failed without owner')

  // Case B: Stranded odd epoch (NO `state` field) + NO `.blobs-tx.lock.owner`
  fs.writeFileSync(
    epochPath,
    JSON.stringify({ seq: 3, txId: '22222222-2222-4222-8222-222222222222' }) + '\n',
    { mode: 0o600 },
  )
  assert.equal(hasLiveBlobsTxWriter(fx.directory), false)
  assertImmediateIncomplete('stranded odd epoch with no owner')

  // Case C: Stranded odd epoch (NO `state` field) + DEAD-PID `.blobs-tx.lock.owner`
  const deadPid = getDeadPid()
  fs.writeFileSync(
    ownerPath,
    JSON.stringify({
      host: os.hostname(),
      pid: deadPid,
      token: '33333333-3333-4333-8333-333333333333',
      acquiredAt: Date.now() - 10000,
    }),
    { mode: 0o600 },
  )
  assert.equal(hasLiveBlobsTxWriter(fx.directory), false)
  assertImmediateIncomplete('stranded odd epoch with dead-PID owner')
  fs.unlinkSync(ownerPath)

  // Case D: Stranded odd epoch (NO `state` field) + aborted `.blobs-tx.lock.owner`
  fs.writeFileSync(
    ownerPath,
    JSON.stringify({
      host: os.hostname(),
      pid: process.pid,
      token: '44444444-4444-4444-8444-444444444444',
      aborted: true,
    }),
    { mode: 0o600 },
  )
  assert.equal(hasLiveBlobsTxWriter(fx.directory), false)
  assertImmediateIncomplete('stranded odd epoch with aborted owner')
  fs.unlinkSync(ownerPath)

  // Case E: Live writer holding `.blobs-tx.lock` + odd epoch WITHOUT rollback_failed -> WORKFLOW_STORAGE_BUSY!
  const liveLease = acquireBlobsTxLease(fx.directory)
  try {
    assert.equal(hasLiveBlobsTxWriter(fx.directory), true)
    assert.throws(
      () => ro.readText('note.txt'),
      { code: 'WORKFLOW_STORAGE_BUSY' },
      'active live writer with odd non-rollback_failed epoch must throw WORKFLOW_STORAGE_BUSY',
    )
    // Even with a live lease, explicit `rollback_failed` MUST still throw INCOMPLETE_TRANSACTION immediately!
    fs.writeFileSync(
      epochPath,
      JSON.stringify({ seq: 3, state: 'rollback_failed', txId: '55555555-5555-4555-8555-555555555555' }) + '\n',
      { mode: 0o600 },
    )
    assertImmediateIncomplete('rollback_failed with live lease')
  } finally {
    liveLease.release()
  }

  // Case F: Post-read stranded odd epoch transition (clean even epoch before read,
  // writer crashes during read leaving stranded odd epoch with no live writer -> INCOMPLETE_TRANSACTION)
  fs.writeFileSync(
    epochPath,
    JSON.stringify({ seq: 4, txId: '66666666-6666-4666-8666-666666666666' }) + '\n',
    { mode: 0o600 },
  )
  assert.throws(
    () => ro.withReadIsolation(() => {
      fs.writeFileSync(
        epochPath,
        JSON.stringify({ seq: 5, txId: '77777777-7777-4777-8777-777777777777' }) + '\n',
        { mode: 0o600 },
      )
      return 'stale-read'
    }),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
})

// ---------------------------------------------------------------------------
// 5. [Proactive Cross-Pollination — Pi R13 #8]
//    SQLite POSIX literal `\` stream names (`finance\weekly`) written via
//    `appendStream()` (with ZERO `files` rows!) MUST NOT be reinterpreted as
//    `finance/weekly` or fail with `WORKFLOW_STORAGE_KEY_COLLISION` on
//    read-only or writable reopen! Persist `posix_literal_keys = '1'` in
//    `meta` (and `posix_literal_keys` table) across POSIX creation / `put` /
//    `appendStream` / `markTombstone`, while preserving legacy Windows
//    migration when `platform === 'win32'` or on unstamped legacy DBs.
// ---------------------------------------------------------------------------
test('Pi R13 #8: SQLite POSIX literal backslash streams survive readOnly and writable reopen without reinterpretation or WORKFLOW_STORAGE_KEY_COLLISION, while preserving legacy Windows migration', async t => {
  if (process.platform === 'win32') return

  // Part A: Single stream `finance\weekly` (NO `files` row!) must NEVER be rewritten to `finance/weekly`
  {
    const fx = makeFixture(t, 'dsh-r14-pir13-8-single-stream-')
    const binding = storageBinding(fx.storageRoot, fx.directory)
    const storage = openWorkflowStorage({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      platform: 'linux',
    })
    try {
      storage.db.appendStream('finance\\weekly', 0, Buffer.from('backslash-stream-only'))
      // Verify `meta` stamp is persisted
      const metaRow = storage.db.q("SELECT value FROM meta WHERE key='posix_literal_keys'").get()
      assert.equal(metaRow?.value, '1', 'POSIX SQLite DB must persist meta posix_literal_keys = 1')
      assert.equal(storage.db.q('SELECT count(*) AS n FROM files').get().n, 0, 'test requires zero files rows')
    } finally {
      storage.close()
    }

    // Reopen via BOTH openWorkflowStorage AND bare WorkflowDatabase (without preservePosixBackslash arg)
    for (const readOnly of [true, false]) {
      const bare = new WorkflowDatabase(fx.directory, binding, { readOnly })
      try {
        assert.equal(bare.readStream('finance\\weekly').toString(), 'backslash-stream-only')
        assert.equal(bare.readStream('finance/weekly').toString(), '', 'must NOT reinterpret finance\\weekly as finance/weekly')
      } finally {
        bare.close()
      }
    }
    const rawCheck = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'), { readOnly: true })
    try {
      const streamNames = rawCheck.prepare('SELECT name FROM streams ORDER BY name').all().map(r => r.name)
      assert.deepEqual(streamNames, ['finance\\weekly'])
    } finally {
      rawCheck.close()
    }
  }

  // Part B: Coexisting `finance\weekly` AND `finance/weekly` streams (with ZERO `files` rows!)
  // MUST survive both readOnly and writable reopen with ZERO WORKFLOW_STORAGE_KEY_COLLISION!
  {
    const fx = makeFixture(t, 'dsh-r14-pir13-8-dual-streams-')
    const binding = storageBinding(fx.storageRoot, fx.directory)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      platform: 'linux',
    })
    try {
      adapter._storage.db.appendStream('finance\\weekly', 0, Buffer.from('BS-STREAM'))
      adapter._storage.db.appendStream('finance/weekly', 0, Buffer.from('SL-STREAM'))
      assert.equal(adapter._storage.db.q('SELECT count(*) AS n FROM files').get().n, 0)
    } finally {
      await adapter.close()
    }

    for (const readOnly of [true, false]) {
      // 1. Via bare WorkflowDatabase (default options)
      const bare = new WorkflowDatabase(fx.directory, binding, { readOnly })
      try {
        assert.equal(bare.readStream('finance\\weekly').toString(), 'BS-STREAM')
        assert.equal(bare.readStream('finance/weekly').toString(), 'SL-STREAM')
      } finally {
        bare.close()
      }
      // 2. Via full storage adapter
      const reopened = createDshStorageAdapter({
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'sqlite',
        platform: 'linux',
        readOnly,
      })
      try {
        assert.equal(reopened._storage.db.readStream('finance\\weekly').toString(), 'BS-STREAM')
        assert.equal(reopened._storage.db.readStream('finance/weekly').toString(), 'SL-STREAM')
      } finally {
        await reopened.close()
      }
    }

    // Opening that same DB with `platform: 'win32'` still enforces Windows separator collision!
    assert.throws(
      () => new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'win32' }),
      { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
    )
  }

  // Part C: `markTombstone('finance\\weekly/gone.txt')` alone (with ZERO files/streams)
  // AND reopening an empty POSIX DB without `preservePosixBackslash` still preserve literal `\`!
  {
    const fx = makeFixture(t, 'dsh-r14-pir13-8-tombstone-')
    const binding = storageBinding(fx.storageRoot, fx.directory)
    const db1 = new WorkflowDatabase(fx.directory, binding, { create: true, preservePosixBackslash: true, platform: 'linux' })
    try {
      db1.markTombstone('finance\\weekly/gone.txt')
    } finally {
      db1.close()
    }
    const ro = new WorkflowDatabase(fx.directory, binding, { readOnly: true })
    try {
      assert.equal(ro.hasTombstone('finance\\weekly/gone.txt'), true)
      assert.equal(ro.hasTombstone('finance/weekly/gone.txt'), false)
    } finally {
      ro.close()
    }
  }

  // Part D: Externally stamped `meta('posix_literal_keys') = '1'` DB (without `posix_literal_keys` table)
  // preserves POSIX backslash streams while still migrating a legacy Windows `files` row whose
  // `parent !== path.posix.dirname(name)`, AND `platform: 'win32'` still runs full legacy migration!
  {
    const fx = makeFixture(t, 'dsh-r14-pir13-8-meta-only-')
    const binding = 'meta-only-binding'
    const dbInit = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      dbInit.put('seed.txt', 'seed')
      dbInit.appendStream('finance/weekly', 0, Buffer.from('SL-META'))
    } finally {
      dbInit.close()
    }
    const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    try {
      raw.exec('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
      raw.prepare("INSERT INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
      const docId = raw.prepare("SELECT doc FROM files WHERE name='seed.txt'").get().doc
      raw.prepare("INSERT INTO streams(name, size) VALUES('finance\\weekly', 4)").run()
      raw.prepare("INSERT INTO stream_parts(name, at, doc) VALUES('finance\\weekly', 0, ?)").run(docId)
      // Also plant a genuine legacy Windows `files` row where parent ('legacy') !== path.posix.dirname('legacy\\item.txt') ('.')
      raw.prepare(
        "INSERT INTO files(name, parent, doc, generation, updated, origin) VALUES('legacy\\item.txt', 'legacy', ?, 1, 1000, 'public')",
      ).run(docId)
    } finally {
      raw.close()
    }

    for (const readOnly of [true, false]) {
      const dbPosix = new WorkflowDatabase(fx.directory, binding, { readOnly, platform: 'linux' })
      try {
        assert.equal(dbPosix.readStream('finance\\weekly').toString(), 'seed')
        assert.equal(dbPosix.readStream('finance/weekly').toString(), 'SL-META')
        assert.equal(dbPosix.read('legacy/item.txt').toString(), 'seed')
      } finally {
        dbPosix.close()
      }
    }
  }
})
