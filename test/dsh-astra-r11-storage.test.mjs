// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { digest } from 'unitflow-core/graph'
import { createDshHost } from '../adapter/dsh-host.mjs'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { DshBlobStore } from '../adapter/blob-store.mjs'
import {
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
import { pathContains, withinWorkspace } from '../platform/fs.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  WORKFLOW_FORMAT_FILE,
  blobsTxOwnerKeys,
  expandWindowsPathSpellings,
  findSameThreadBlobsTxOwner,
  isInMemoryReservedLedgerKey,
  isReservedLedgerKey,
  isReservedPhysicalStorageKey,
  legacyWitnessDirectoryBindings,
  readBlobsTxEpoch,
  registerReservedLedgerFile,
  registerSameThreadBlobsTxOwner,
  unregisterSameThreadBlobsTxOwner,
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


function makeFixture(t, prefix = 'dsh-r11-storage-') {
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

// ---------------------------------------------------------------------------
// 1. [DSH R11 P1 #1]
//    Post-rename witness directory syncDirectory EIO MUST already have
//    `prepared` recorded via `onRenamed` so `onPrePublishAbort` restores the
//    healthy rev-1 READY witness (or removes unpublished rev-1 PREPARED on
//    initial creation / legacy migration).
// ---------------------------------------------------------------------------
test('DSH R11 #1: post-rename witness syncDirectory EIO restores healthy rev-1 READY, cleans up rev-1 creation, and preserves legacy migration', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, async t => {
  // Part A: READY rev 1 -> rev 2 update, EIO on syncDirectory(witnessDir) right after PREPARED witness.json rename
  {
    const fx = makeFixture(t, 'dsh-r11-1a-update-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    try {
      const ledger = adapter.openLedger({
        fileName: 'dynamic-context.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      const doc1 = ledger.compareAndSwap(0, () => ({ revision: 1, title: 'healthy-v1' }))
      const beforeInsp = ledger.inspect()
      assert.equal(beforeInsp.presence.state, 'READY')

      const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'dynamic-context.json')
      const witnessFile = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding, 'witness.json')
      assert.equal(fs.existsSync(witnessFile), true)

      let witnessSyncFailed = false
      const origFsync = fs.fsyncSync
      const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
        if (!witnessSyncFailed && fs.fstatSync(fd).isDirectory() && fs.existsSync(witnessFile)) {
          const cur = JSON.parse(fs.readFileSync(witnessFile, 'utf8'))
          if (cur.phase === 'PREPARED' && cur.revision === beforeInsp.witness.revision + 1) {
            witnessSyncFailed = true
            throw Object.assign(new Error('EIO: post-rename witness syncDirectory failed'), { code: 'EIO' })
          }
        }
        return origFsync(fd)
      })
      try {
        assert.throws(
          () => ledger.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'aborted-v2' })),
          { code: 'EIO' },
        )
      } finally {
        fsyncSpy.mock.restore()
      }

      assert.equal(witnessSyncFailed, true, 'must inject EIO strictly after PREPARED witness.json rename')
      const afterInsp = ledger.inspect()
      assert.equal(
        afterInsp.presence.state,
        'READY',
        'post-rename witness syncDirectory EIO MUST restore rev-1 COMMITTED witness, never strand COMMIT_REQUIRES_RECONCILIATION',
      )
      assert.equal(afterInsp.presence.witnessChecksum, beforeInsp.presence.witnessChecksum)
      assert.deepEqual(ledger.read(), doc1)

      // Subsequent commit advances cleanly to rev 2
      const doc2 = ledger.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'recovered-v2' }))
      assert.equal(doc2.revision, 2)
      assert.equal(ledger.inspect().presence.state, 'READY')
      assert.deepEqual(ledger.read(), doc2)
    } finally {
      await adapter.close()
    }
  }

  // Part B: NEVER_CREATED -> rev 1 initial creation, EIO on syncDirectory(witnessDir) right after PREPARED witness.json rename
  {
    const fx = makeFixture(t, 'dsh-r11-1b-create-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    try {
      const ledger = adapter.openLedger({
        fileName: 'dynamic-context.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED')

      const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'dynamic-context.json')
      const witnessFile = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding, 'witness.json')

      let witnessSyncFailed = false
      const origFsync = fs.fsyncSync
      const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
        if (!witnessSyncFailed && fs.fstatSync(fd).isDirectory() && fs.existsSync(witnessFile)) {
          const cur = JSON.parse(fs.readFileSync(witnessFile, 'utf8'))
          if (cur.phase === 'PREPARED' && cur.revision === 1) {
            witnessSyncFailed = true
            throw Object.assign(new Error('EIO: post-rename initial witness syncDirectory failed'), { code: 'EIO' })
          }
        }
        return origFsync(fd)
      })
      try {
        assert.throws(
          () => ledger.compareAndSwap(0, () => ({ revision: 1, title: 'aborted-v1' })),
          { code: 'EIO' },
        )
      } finally {
        fsyncSpy.mock.restore()
      }

      assert.equal(witnessSyncFailed, true)
      assert.equal(fs.existsSync(witnessFile), false, 'unpublished rev-1 PREPARED witness must be unlinked')
      assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED')
      const doc1 = ledger.compareAndSwap(0, () => ({ revision: 1, title: 'clean-v1' }))
      assert.equal(doc1.revision, 1)
      assert.equal(ledger.inspect().presence.state, 'READY')
    } finally {
      await adapter.close()
    }
  }

  // Part C: Unmigrated legacy witness -> canonical rev-1 PREPARED post-rename syncDirectory EIO removes canonical PREPARED
  {
    const fx = makeFixture(t, 'dsh-r11-1c-legacy-migrate-')
    const winRoot = path.join(fx.base, 'WinLegacyRoot')
    const winDir = path.join(winRoot, 'WinLegacyDir')
    fs.mkdirSync(winDir, { recursive: true, mode: 0o700 })
    const fileName = 'dynamic-context.json'
    const doc1 = { revision: 1, title: 'legacy-rev1' }
    const legacyB = legacyGraphWitnessBinding(winRoot, winDir, fileName)
    const canonicalB = graphWitnessBinding(winRoot, winDir, fileName, 'win32')
    assert.notEqual(legacyB, canonicalB)

    const legacyDir = path.join(winRoot, '.dsh', 'workflow-witnesses-v1', legacyB)
    fs.mkdirSync(legacyDir, { recursive: true, mode: 0o700 })
    const legacyBody = {
      revision: 2,
      binding: legacyB,
      phase: 'COMMITTED',
      digestVersion: 2,
      committed: doc1,
      candidateChecksum: digest(doc1),
    }
    fs.writeFileSync(path.join(winDir, fileName), JSON.stringify(doc1) + '\n', { mode: 0o600 })
    fs.writeFileSync(
      path.join(legacyDir, 'witness.json'),
      JSON.stringify({ ...legacyBody, checksum: digest(legacyBody) }) + '\n',
      { mode: 0o600 },
    )

    const store = new TrackedGraphStore({
      projectRoot: winRoot,
      directory: winDir,
      fileName,
      platform: 'win32',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    assert.equal(store.inspect().presence.state, 'READY')

    const canonicalWitnessFile = path.join(winRoot, '.dsh', 'workflow-witnesses-v1', canonicalB, 'witness.json')
    let injected = false
    const origFsync = fs.fsyncSync
    const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
      if (!injected && fs.fstatSync(fd).isDirectory() && fs.existsSync(canonicalWitnessFile)) {
        const cur = JSON.parse(fs.readFileSync(canonicalWitnessFile, 'utf8'))
        if (cur.phase === 'PREPARED' && cur.revision === 1) {
          injected = true
          throw Object.assign(new Error('EIO: post-rename canonical migration syncDirectory failed'), { code: 'EIO' })
        }
      }
      return origFsync(fd)
    })
    try {
      assert.throws(
        () => store.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'aborted-migrate' })),
        { code: 'EIO' },
      )
    } finally {
      fsyncSpy.mock.restore()
    }

    assert.equal(injected, true)
    assert.equal(fs.existsSync(canonicalWitnessFile), false, 'unpublished canonical migration witness must be unlinked')
    assert.equal(store.inspect().presence.state, 'READY')
    assert.deepEqual(store.read(), doc1)
    const doc2 = store.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'migrated-v2' }))
    assert.equal(doc2.revision, 2)
    assert.equal(store.inspect().presence.state, 'READY')
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R11 P1 #2]
//    Case-sensitive Windows dirs `Jobs` (ino 3) vs `jobs` (ino 11) MUST lock
//    case-sensitive segments in expandWindowsPathSpellings, legacyStorageBindings,
//    and TrackedGraphStore legacy witness discovery so `jobs`'s witness and
//    SQLite bindings NEVER leak into `Jobs`!
// ---------------------------------------------------------------------------
test('DSH R11 #2: case-sensitive Windows Jobs vs jobs has zero cross-workspace witness or SQLite binding leakage', async t => {
  // Part A: Mocked Windows CS fixture C:\Sessions containing Jobs (ino 3n) and jobs (ino 11n)
  {
    const origLstat = fs.lstatSync
    const origReaddir = fs.readdirSync
    const mkDirStat = ino => ({
      dev: 1n,
      ino,
      isDirectory: () => true,
      isFile: () => false,
      isSymbolicLink: () => false,
    })
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const s = String(p)
      if (s.toLowerCase() === 'c:\\') return mkDirStat(1n)
      if (s.toLowerCase() === 'c:\\sessions') return mkDirStat(2n)
      if (s === 'C:\\Sessions\\Jobs' || s.toLowerCase() === 'c:\\sessions\\jobs' && s.endsWith('\\Jobs')) {
        return mkDirStat(3n)
      }
      if (s === 'C:\\Sessions\\jobs' || s.toLowerCase() === 'c:\\sessions\\jobs' && s.endsWith('\\jobs')) {
        return mkDirStat(11n)
      }
      if (s.toLowerCase().startsWith('c:\\')) return undefined
      return origLstat(p, opts)
    })
    const readdirSpy = t.mock.method(fs, 'readdirSync', (p, opts) => {
      const s = String(p)
      if (s.toLowerCase() === 'c:\\') return ['Sessions']
      if (s.toLowerCase() === 'c:\\sessions') return ['Jobs', 'jobs']
      return origReaddir(p, opts)
    })

    try {
      const root = 'C:\\Sessions'
      const dirUpper = 'C:\\Sessions\\Jobs'
      const dirLower = 'C:\\Sessions\\jobs'
      const fileName = 'dynamic-context.json'

      // expandWindowsPathSpellings MUST lock `Jobs` strictly to exact case while still varying CI parent `Sessions`
      const upperSpellings = expandWindowsPathSpellings(dirUpper, 'win32')
      assert.ok(upperSpellings.length > 0)
      for (const sp of upperSpellings) {
        assert.ok(
          sp.endsWith('\\Jobs'),
          `expandWindowsPathSpellings(${dirUpper}) MUST lock CS segment to 'Jobs', got: ${sp}`,
        )
        assert.notEqual(sp.toLowerCase().endsWith('\\jobs') && sp.endsWith('\\jobs'), true)
      }
      assert.ok(upperSpellings.includes('C:\\SESSIONS\\Jobs'), 'CI parent segment Sessions still varies')
      assert.ok(upperSpellings.includes('c:\\sessions\\Jobs'), 'canonical spelling is present')

      // SQLite binding isolation: jobs's canonical & raw legacy bindings MUST NOT appear in Jobs's legacyStorageBindings
      const lowerCanonicalSql = storageBinding(root, dirLower, 'win32')
      const lowerRawSql = legacyStorageBinding(root, dirLower)
      const upperCanonicalSql = storageBinding(root, dirUpper, 'win32')
      const upperLegacySql = new Set(legacyStorageBindings(root, dirUpper, 'win32'))
      assert.notEqual(upperCanonicalSql, lowerCanonicalSql)
      assert.equal(upperLegacySql.has(lowerCanonicalSql), false, 'jobs canonical SQLite binding MUST NOT leak into Jobs legacyStorageBindings')
      assert.equal(upperLegacySql.has(lowerRawSql), false, 'jobs raw SQLite binding MUST NOT leak into Jobs legacyStorageBindings')
      assert.equal(upperLegacySql.has(legacyStorageBinding('C:\\SESSIONS', 'C:\\SESSIONS\\Jobs')), true, 'valid Jobs CI-parent legacy binding still discovered')

      // Witness directory binding isolation (scope.json)
      const upperDirBinding = witnessDirectoryBinding(dirUpper, 'win32')
      const lowerDirBinding = witnessDirectoryBinding(dirLower, 'win32')
      assert.notEqual(upperDirBinding, lowerDirBinding)
      assert.equal(legacyWitnessDirectoryBindings(dirUpper, 'win32').includes(lowerDirBinding), false)

      // TrackedGraphStore witness isolation: ONLY `jobs` has a valid witness (`lower-only`)
      const lowerWitnessDoc = { revision: 1, label: 'lower-only' }
      const lowerCanonicalWitnessB = graphWitnessBinding(root, dirLower, fileName, 'win32')
      const lowerRawWitnessB = legacyGraphWitnessBinding(root, dirLower, fileName)
      const sealW = body => ({ ...body, checksum: digest(body) })
      const slotOf = b => storePathKey(path.win32.join(root, '.dsh', 'workflow-witnesses-v1', b, 'witness.json'), 'win32')

      const slots = new Map()
      for (const b of [lowerCanonicalWitnessB, lowerRawWitnessB]) {
        slots.set(slotOf(b), sealW({
          revision: 2,
          binding: b,
          phase: 'COMMITTED',
          digestVersion: 2,
          committed: lowerWitnessDoc,
          candidateChecksum: digest(lowerWitnessDoc),
        }))
      }

      const makeMemStore = fields => {
        const file = path.win32.join(fields.directory, fields.fileName)
        const slotKey = storePathKey(file, 'win32')
        return {
          projectRoot: fields.projectRoot,
          directory: fields.directory,
          file,
          read() {
            const val = slots.get(slotKey) ? structuredClone(slots.get(slotKey)) : null
            if (val) fields.validator(val)
            return val
          },
          compareAndSwap() { throw new Error('unused') },
        }
      }

      const storeUpper = new TrackedGraphStore(
        {
          projectRoot: root,
          directory: dirUpper,
          fileName,
          platform: 'win32',
          codec: null,
          validator: genericValidate,
          updateValidator: genericUpdateValidate,
        },
        makeMemStore,
      )
      const inspUpper = storeUpper.inspect()
      assert.equal(inspUpper.presence.state, 'NEVER_CREATED', 'Jobs MUST NOT see jobs witness as BOTH_GRAPHS_LOST')
      assert.equal(inspUpper.witness, undefined, 'Jobs MUST NEVER expose lower-only witness payload')
      assert.equal(storeUpper.recoveryPlan(inspUpper).canRestore, false, 'Jobs recoveryPlan().canRestore MUST be false')

      // Control: `jobs` itself DOES see its own surviving witness
      const storeLower = new TrackedGraphStore(
        {
          projectRoot: root,
          directory: dirLower,
          fileName,
          platform: 'win32',
          codec: null,
          validator: genericValidate,
          updateValidator: genericUpdateValidate,
        },
        makeMemStore,
      )
      const inspLower = storeLower.inspect()
      assert.equal(inspLower.presence.state, 'BOTH_GRAPHS_LOST')
      assert.equal(inspLower.witness.committed.label, 'lower-only')
      assert.equal(storeLower.recoveryPlan(inspLower).canRestore, true)
    } finally {
      readdirSpy.mock.restore()
      lstatSpy.mock.restore()
    }
  }

  // Part B: Real disk coexisting Jobs/ & jobs/ directories opened with platform:'win32'
  // (Only executes on volumes that physically support distinct Jobs and jobs sibling inodes.)
  {
    const fx = makeFixture(t, 'dsh-r11-2b-real-disk-')
    const dirUpper = path.join(fx.storageRoot, 'Jobs')
    const dirLower = path.join(fx.storageRoot, 'jobs')
    fs.mkdirSync(dirUpper, { recursive: true, mode: 0o700 })
    fs.mkdirSync(dirLower, { recursive: true, mode: 0o700 })
    const stU = fs.statSync(dirUpper, { bigint: true })
    const stL = fs.statSync(dirLower, { bigint: true })
    if (stU.dev !== stL.dev || stU.ino !== stL.ino) {
      // Commit a files-mode ledger ONLY in `jobs`
      const lowerAdapter = createDshStorageAdapter(
        {
          projectRoot: fx.projectRoot,
          storageRoot: fx.storageRoot,
          directory: dirLower,
          storageFormat: 'files',
        },
        { platform: 'win32' },
      )
      try {
        const lowerLedger = lowerAdapter.openLedger({
          fileName: 'dynamic-context.json',
          codec: null,
          validate: genericValidate,
          validateUpdate: genericUpdateValidate,
        })
        lowerLedger.compareAndSwap(0, () => ({ revision: 1, owner: 'lower-only-disk' }))
      } finally {
        await lowerAdapter.close()
      }

      // Jobs's legacy bindings & TrackedGraphStore must NOT match jobs!
      const upperLegacySql = new Set(legacyStorageBindings(fx.storageRoot, dirUpper, 'win32'))
      assert.equal(upperLegacySql.has(storageBinding(fx.storageRoot, dirLower, 'win32')), false)
      assert.equal(upperLegacySql.has(legacyStorageBinding(fx.storageRoot, dirLower)), false)

      const upperStore = new TrackedGraphStore({
        projectRoot: fx.storageRoot,
        directory: dirUpper,
        fileName: 'dynamic-context.json',
        platform: 'win32',
        codec: null,
        validator: genericValidate,
        updateValidator: genericUpdateValidate,
      })
      const inspUpper = upperStore.inspect()
      assert.equal(inspUpper.presence.state, 'NEVER_CREATED')
      assert.equal(upperStore.recoveryPlan(inspUpper).canRestore, false)

      // Auto-opening Jobs must NOT be forced into files mode by jobs's scope.json/witness
      const autoUpper = openWorkflowStorage({
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: dirUpper,
        storageFormat: 'auto',
        platform: 'win32',
      })
      try {
        assert.ok(autoUpper, 'empty Jobs directory must open cleanly in SQLite auto mode without seeing jobs witness')
      } finally {
        autoUpper?.close()
      }
    }
  }

  // Part C: Case-sensitive Windows parent where ONLY `jobs` exists and `Jobs` is absent
  {
    const origLstat = fs.lstatSync
    const origReaddir = fs.readdirSync
    const mkDirStat = ino => ({
      dev: 1n,
      ino,
      isDirectory: () => true,
      isFile: () => false,
      isSymbolicLink: () => false,
    })
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const s = String(p)
      if (s.toLowerCase() === 'c:\\') return mkDirStat(1n)
      if (s.toLowerCase() === 'c:\\sessions') return mkDirStat(2n)
      if (s === 'C:\\Sessions\\jobs') return mkDirStat(11n)
      if (s.toLowerCase().startsWith('c:\\')) return undefined
      return origLstat(p, opts)
    })
    const readdirSpy = t.mock.method(fs, 'readdirSync', (p, opts) => {
      const s = String(p)
      if (s.toLowerCase() === 'c:\\') return ['Sessions']
      if (s.toLowerCase() === 'c:\\sessions') return ['jobs']
      return origReaddir(p, opts)
    })
    try {
      assert.equal(storePathKey('C:\\Sessions\\Jobs', 'win32'), 'c:\\sessions\\Jobs')
      assert.equal(storePathKey('C:\\Sessions\\jobs', 'win32'), 'c:\\sessions\\jobs')
      const spellings = expandWindowsPathSpellings('C:\\Sessions\\Jobs', 'win32')
      assert.ok(spellings.every(sp => sp.endsWith('\\Jobs')), `expected all spellings to lock Jobs, got: ${spellings}`)
    } finally {
      readdirSpy.mock.restore()
      lstatSpy.mock.restore()
    }
  }
})

// ---------------------------------------------------------------------------
// 3. [DSH R11 P2 #6]
//    Nested rollback preserves hard-link inode identity (shared inode &
//    exact nlink) across outer replace `a` + inner replace `b` abort + outer
//    abort, 3-way hard links, and post-inner-abort re-mutation.
// ---------------------------------------------------------------------------
test('DSH R11 #6: nested rollback preserves hard-link inode identity & nlink across inner+outer aborts, 3-way hard links, and post-inner re-mutation', t => {
  // Part A: Exact repro — a & b share inode 4 (nlink=2); outer replaces a; inner replaces b & aborts; outer aborts -> ONE shared inode, nlink===2!
  {
    const fx = makeFixture(t, 'dsh-r11-6a-nested-hl-')
    const aPath = path.join(fx.directory, 'a')
    const bPath = path.join(fx.directory, 'b')
    fs.writeFileSync(aPath, 'shared-hl-v1')
    fs.chmodSync(aPath, 0o640)
    fs.linkSync(aPath, bPath)
    const origA = fs.lstatSync(aPath, { bigint: true })
    const origB = fs.lstatSync(bPath, { bigint: true })
    assert.equal(origA.ino, origB.ino)
    assert.equal(origA.nlink, 2n)
    const expectedMode = Number(origA.mode & 0o7777n)

    const store = new DshBlobStore({ directory: fx.directory })
    let restoredBIno = null
    // Hold an open fd on origIno on POSIX so POSIX/tmpfs cannot recycle origIno when inner rollback recreates `b`.
    // (On Windows, holding an open handle blocks MoveFileExW onto aPath; NTFS allocates a fresh File-ID sequence.)
    const holdFd = process.platform === 'win32' ? null : fs.openSync(aPath, 'r')
    try {
      assert.throws(
        () => store.tx(() => {
          store.writeBytes('a', Buffer.from('outer-a'))
          assert.notEqual(fs.lstatSync(aPath, { bigint: true }).ino, origA.ino)
          assert.equal(fs.lstatSync(bPath, { bigint: true }).ino, origA.ino)
          try {
            store.tx(() => {
              store.writeBytes('b', Buffer.from('inner-b'))
              throw new Error('inner-abort')
            })
          } catch (innerErr) {
            assert.match(innerErr.message, /inner-abort/)
          }
          restoredBIno = fs.lstatSync(bPath, { bigint: true }).ino
          assert.equal(restoredBIno, origA.ino, 'hard-link pin restores exact original inode on inner abort')
          assert.equal(store.readText('b'), 'shared-hl-v1')
          assert.equal(store.readText('a'), 'outer-a')
          throw new Error('outer-abort')
        }),
        /outer-abort/,
      )
    } finally {
      if (holdFd !== null) fs.closeSync(holdFd)
    }

    const finalA = fs.lstatSync(aPath, { bigint: true })
    const finalB = fs.lstatSync(bPath, { bigint: true })
    assert.equal(finalA.dev, finalB.dev, 'a and b must be on the same device')
    assert.equal(finalA.ino, finalB.ino, 'a and b MUST share ONE single inode after nested rollback')
    assert.equal(finalA.ino, restoredBIno, 'outer rollback must link a directly onto inner-restored b inode')
    assert.equal(finalA.nlink, 2n, 'restored hard-link pair MUST have nlink === 2')
    assert.equal(finalB.nlink, 2n)
    assert.equal(Number(finalA.mode & 0o7777n), expectedMode)
    assert.equal(fs.readFileSync(aPath, 'utf8'), 'shared-hl-v1')
    assert.equal(fs.readFileSync(bPath, 'utf8'), 'shared-hl-v1')
  }

  // Part B: 3-way hard link (a, b, c with nlink=3) across 3 nested tx levels
  {
    const fx = makeFixture(t, 'dsh-r11-6b-3way-hl-')
    const aPath = path.join(fx.directory, 'a')
    const bPath = path.join(fx.directory, 'b')
    const cPath = path.join(fx.directory, 'c')
    fs.writeFileSync(aPath, 'triple-hl-payload', { mode: 0o600 })
    fs.linkSync(aPath, bPath)
    fs.linkSync(aPath, cPath)
    assert.equal(fs.lstatSync(aPath, { bigint: true }).nlink, 3n)

    const store = new DshBlobStore({ directory: fx.directory })
    assert.throws(
      () => store.tx(() => {
        store.delete('a')
        try {
          store.tx(() => {
            store.writeBytes('b', Buffer.from('mid-b'))
            try {
              store.tx(() => {
                store.writeBytes('c', Buffer.from('inner-c'))
                throw new Error('abort-3')
              })
            } catch {}
            throw new Error('abort-2')
          })
        } catch {}
        throw new Error('abort-1')
      }),
      /abort-1/,
    )

    const stA = fs.lstatSync(aPath, { bigint: true })
    const stB = fs.lstatSync(bPath, { bigint: true })
    const stC = fs.lstatSync(cPath, { bigint: true })
    assert.equal(stA.ino, stB.ino)
    assert.equal(stB.ino, stC.ino)
    assert.equal(stA.nlink, 3n, 'all three links MUST reunite on one inode with nlink === 3')
    assert.equal(fs.readFileSync(aPath, 'utf8'), 'triple-hl-payload')
    assert.equal(fs.readFileSync(bPath, 'utf8'), 'triple-hl-payload')
    assert.equal(fs.readFileSync(cPath, 'utf8'), 'triple-hl-payload')
  }

  // Part C: Outer re-mutates b AFTER inner abort restored b, then outer aborts -> both restore to orig on ONE shared inode!
  {
    const fx = makeFixture(t, 'dsh-r11-6c-remutate-')
    const aPath = path.join(fx.directory, 'a')
    const bPath = path.join(fx.directory, 'b')
    fs.writeFileSync(aPath, 'orig-remutate', { mode: 0o600 })
    fs.linkSync(aPath, bPath)

    const store = new DshBlobStore({ directory: fx.directory })
    assert.throws(
      () => store.tx(() => {
        store.writeBytes('a', Buffer.from('outer-a'))
        try {
          store.tx(() => {
            store.writeBytes('b', Buffer.from('inner-b'))
            throw new Error('inner-abort')
          })
        } catch {}
        // Outer mutates b AFTER inner rollback restored b to a new inode!
        store.writeBytes('b', Buffer.from('outer-b-after-inner'))
        throw new Error('outer-abort')
      }),
      /outer-abort/,
    )

    const stA = fs.lstatSync(aPath, { bigint: true })
    const stB = fs.lstatSync(bPath, { bigint: true })
    assert.equal(stA.ino, stB.ino, 'a and re-mutated b MUST still reunite on one shared inode')
    assert.equal(stA.nlink, 2n)
    assert.equal(fs.readFileSync(aPath, 'utf8'), 'orig-remutate')
    assert.equal(fs.readFileSync(bPath, 'utf8'), 'orig-remutate')
  }

  // Part D: Control — inner aborts, outer COMMITS -> a keeps outer-a, b keeps orig, and map clears cleanly
  {
    const fx = makeFixture(t, 'dsh-r11-6d-outer-commit-')
    const aPath = path.join(fx.directory, 'a')
    const bPath = path.join(fx.directory, 'b')
    fs.writeFileSync(aPath, 'orig-commit-ctrl', { mode: 0o600 })
    fs.linkSync(aPath, bPath)

    const store = new DshBlobStore({ directory: fx.directory })
    store.tx(() => {
      store.writeBytes('a', Buffer.from('committed-outer-a'))
      try {
        store.tx(() => {
          store.writeBytes('b', Buffer.from('rolled-back-inner-b'))
          throw new Error('inner-only-abort')
        })
      } catch {}
    })

    const stA = fs.lstatSync(aPath, { bigint: true })
    const stB = fs.lstatSync(bPath, { bigint: true })
    assert.notEqual(stA.ino, stB.ino)
    assert.equal(stA.nlink, 1n)
    assert.equal(stB.nlink, 1n)
    assert.equal(fs.readFileSync(aPath, 'utf8'), 'committed-outer-a')
    assert.equal(fs.readFileSync(bPath, 'utf8'), 'orig-commit-ctrl')
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R11 P2 #7]
//    isInMemoryReservedLedgerKey & isReservedLedgerKey isolate case-sensitive
//    Windows `Jobs` vs `jobs` instead of blindly lowercasing `ledgerDirKeys`.
// ---------------------------------------------------------------------------
test('DSH R11 #7: isInMemoryReservedLedgerKey and isReservedLedgerKey isolate case-sensitive Windows Jobs vs jobs', t => {
  // Part A: Mocked Windows CS C:\Sessions\Jobs (ino 3) vs C:\Sessions\jobs (ino 11)
  {
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const origReaddir = fs.readdirSync
    const mkDirStat = ino => ({
      dev: 7n,
      ino,
      isDirectory: () => true,
      isFile: () => false,
      isSymbolicLink: () => false,
    })
    const statImpl = (orig, p, opts) => {
      const s = String(p)
      if (s.toLowerCase() === 'c:\\') return mkDirStat(1n)
      if (s.toLowerCase() === 'c:\\sessions') return mkDirStat(2n)
      if (s.toLowerCase() === 'c:\\sessions\\jobs' && s.endsWith('\\Jobs')) return mkDirStat(3n)
      if (s.toLowerCase() === 'c:\\sessions\\jobs' && s.endsWith('\\jobs')) return mkDirStat(11n)
      if (s.toLowerCase().startsWith('c:\\')) return undefined
      return orig(p, opts)
    }
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => statImpl(origLstat, p, opts))
    const statSpy = t.mock.method(fs, 'statSync', (p, opts) => statImpl(origStat, p, opts))
    const readdirSpy = t.mock.method(fs, 'readdirSync', (p, opts) => {
      const s = String(p)
      if (s.toLowerCase() === 'c:\\') return ['Sessions']
      if (s.toLowerCase() === 'c:\\sessions') return ['Jobs', 'jobs']
      return origReaddir(p, opts)
    })
    try {
      const jobsUpper = 'C:\\Sessions\\Jobs'
      const jobsLower = 'C:\\Sessions\\jobs'
      registerReservedLedgerFile(jobsUpper, 'reserved-r11-7a.json', 'win32')

      assert.equal(isInMemoryReservedLedgerKey(jobsUpper, 'reserved-r11-7a.json', 'win32'), true)
      assert.equal(
        isInMemoryReservedLedgerKey('c:\\sessions\\Jobs', 'reserved-r11-7a.json', 'win32'),
        true,
        'case-insensitive parent variation with exact CS child must still match Jobs',
      )
      assert.equal(
        isInMemoryReservedLedgerKey(jobsLower, 'reserved-r11-7a.json', 'win32'),
        false,
        'registering reserved.json in Jobs MUST NOT mark reserved.json reserved in jobs',
      )
      assert.equal(isReservedLedgerKey(jobsLower, 'reserved-r11-7a.json', 'win32'), false)
    } finally {
      readdirSpy.mock.restore()
      statSpy.mock.restore()
      lstatSpy.mock.restore()
    }
  }

  // Part B: Real disk sibling dirs Jobs/ & jobs/ under win32 (both pre-creation and coexisting!)
  // (Only executes when host temp volume physically distinguishes Jobs and jobs inodes.)
  {
    const fx = makeFixture(t, 'dsh-r11-7b-real-')
    const dirUpper = path.join(fx.storageRoot, 'Jobs')
    const dirLower = path.join(fx.storageRoot, 'jobs')
    fs.mkdirSync(dirUpper, { recursive: true, mode: 0o700 })

    // Register in Jobs BEFORE jobs even exists on disk!
    registerReservedLedgerFile(dirUpper, 'before-lower-exists.json', 'win32')
    fs.mkdirSync(dirLower, { recursive: true, mode: 0o700 })
    const stU = fs.statSync(dirUpper, { bigint: true })
    const stL = fs.statSync(dirLower, { bigint: true })
    if (stU.dev !== stL.dev || stU.ino !== stL.ino) {
      assert.equal(isInMemoryReservedLedgerKey(dirUpper, 'before-lower-exists.json', 'win32'), true)
      assert.equal(
        isInMemoryReservedLedgerKey(dirLower, 'before-lower-exists.json', 'win32'),
        false,
        'physical (dev, ino) isolation must prevent Jobs pre-creation cache entry from matching jobs',
      )

      // Register in Jobs while BOTH exist on disk
      registerReservedLedgerFile(dirUpper, 'both-exist.json', 'win32')
      assert.equal(isInMemoryReservedLedgerKey(dirUpper, 'both-exist.json', 'win32'), true)
      assert.equal(isInMemoryReservedLedgerKey(dirLower, 'both-exist.json', 'win32'), false)
    }
  }

  // Part C: Control — case-insensitive Windows paths (C:\Data\Work vs c:\data\work) still share cache
  {
    registerReservedLedgerFile('C:\\Data\\WorkR11Ctrl', 'ci-shared-r11.json', 'win32')
    assert.equal(isInMemoryReservedLedgerKey('c:\\data\\workr11ctrl', 'ci-shared-r11.json', 'win32'), true)
  }
})

// ---------------------------------------------------------------------------
// 5. [DSH R11 P2 #8]
//    Closed adapter (both files and sqlite modes) rejects openJournal(),
//    openLedger(), admitRelease(), acquireLease(), blobs.*, evidence.*, and
//    in-flight close() calls with WORKFLOW_STORAGE_CLOSED without leaking a
//    new open journal.
// ---------------------------------------------------------------------------
test('DSH R11 #8: closed files and sqlite adapters reject openJournal(), openLedger(), and all storage ops with WORKFLOW_STORAGE_CLOSED', async t => {
  // Part A: Post-close rejection in BOTH files and sqlite modes
  for (const storageFormat of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-r11-8a-closed-${storageFormat}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat,
    })

    const j1 = adapter.openJournal()
    j1.setIndexVersion('k', 'v1')
    const l1 = adapter.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    l1.compareAndSwap(0, () => ({ revision: 1, tag: 'before-close' }))
    adapter.blobs.writeBytes('note.txt', Buffer.from('hello'))

    await adapter.close()
    // Idempotent subsequent close() resolves cleanly
    await adapter.close()

    assert.throws(() => adapter.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(
      () => adapter.openLedger({
        fileName: 'dynamic-context.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      }),
      { code: 'WORKFLOW_STORAGE_CLOSED' },
    )
    assert.throws(
      () => adapter.admitRelease({ workflowCompatibilityEpoch: 1, pluginVersions: { 'unitflow-core': '1.0.0' } }),
      { code: 'WORKFLOW_STORAGE_CLOSED' },
    )
    await assert.rejects(() => adapter.acquireLease('workflow'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.hasFrozenRelease(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    await assert.rejects(() => adapter.backupAtBoundary('after-close'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    await assert.rejects(() => adapter.flushBackup(), { code: 'WORKFLOW_STORAGE_CLOSED' })

    // All blobs entry points reject with WORKFLOW_STORAGE_CLOSED
    assert.throws(() => adapter.blobs.exists('note.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.readText('note.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.writeBytes('after.txt', Buffer.from('v2')), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.list(''), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.delete('note.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.tx(() => 'nope'), { code: 'WORKFLOW_STORAGE_CLOSED' })

    // All evidence entry points (including evidence.same!) reject with WORKFLOW_STORAGE_CLOSED
    assert.throws(() => adapter.evidence.verify('ledger', 'note.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.evidence.current('ledger', 'note.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.evidence.same('ledger', 'note.txt', 'note.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.evidence.readText('ledger', 'note.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })

    // Previously opened handles also reject
    assert.throws(() => j1.setIndexVersion('k', 'v2'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => l1.read(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => l1.inspect(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => l1.compareAndSwap(1, prev => ({ revision: prev.revision + 1 })), { code: 'WORKFLOW_STORAGE_CLOSED' })

    // Second close() remains idempotent & does not leave anything dangling
    await adapter.close()
  }

  // Part A2: Fresh files adapter closed before any journal exists -> openJournal() rejects WITHOUT creating flow-journal.sqlite!
  {
    const fx = makeFixture(t, 'dsh-r11-8a2-no-journal-leak-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    await adapter.close()
    assert.throws(() => adapter.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.equal(fs.existsSync(path.join(fx.directory, 'flow-journal.sqlite')), false)
    await adapter.close()
  }

  // Part B: During in-flight async close() (flushBackup pending), adapterClosing rejects new openJournal()/openLedger()/blobs!
  {
    const fx = makeFixture(t, 'dsh-r11-8b-closing-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
    })
    let releaseFlush
    adapter._storage.flushBackup = () => new Promise(resolve => { releaseFlush = resolve })

    const closePromise = adapter.close()
    assert.throws(() => adapter.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(
      () => adapter.openLedger({ codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate }),
      { code: 'WORKFLOW_STORAGE_CLOSED' },
    )
    assert.throws(() => adapter.blobs.exists('x'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    releaseFlush()
    await closePromise
    assert.throws(() => adapter.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
  }

  // Part C: Rejected close() inside journal.tx() clears adapterClosing cleanly so adapter stays usable until retry close()
  {
    const fx = makeFixture(t, 'dsh-r11-8c-close-retry-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    const journal = adapter.openJournal()
    let rejectedClose = null
    journal.tx(() => {
      journal.setIndexVersion('inTx', 'v1')
      rejectedClose = adapter.close()
    })
    await assert.rejects(rejectedClose, { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    // Adapter was NOT closed -> operations still succeed before retry close
    assert.equal(adapter.blobs.exists('missing.txt'), false)
    const j2 = adapter.openJournal()
    assert.equal(j2.getIndexVersion('inTx'), 'v1')

    // Now real close() closes both journals and marks adapter closed
    await adapter.close()
    assert.throws(() => j2.getIndexVersion('inTx'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
  }
})

// ---------------------------------------------------------------------------
// 6. [OC R8 #2 proactive hardening]
//    Writable `auto` open selecting files mode (e.g. while transient
//    .unitflow-probe-* exists) durably stamps .workflow-format-v1 under
//    .workflow-open.lock (without touching .workflow-storage-v1 and hidden
//    from blobs.list()) so a subsequent `auto` open NEVER flips to SQLite
//    and selects a different journal!
// ---------------------------------------------------------------------------
test('OC R8 #2: writable auto open with transient .unitflow-probe-* stamps .workflow-format-v1 so subsequent auto open shares the same journal', async t => {
  const fx = makeFixture(t, 'dsh-r11-ocr8-2-auto-probe-')
  const probeDir = path.join(fx.directory, '.unitflow-probe-ephemeral')
  fs.mkdirSync(probeDir, { mode: 0o700 })

  const adapter1 = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'auto',
  })
  let adapter2 = null
  try {
    assert.equal(adapter1._storage, null, 'open #1 must select files mode while probe artifact is present')
    assert.equal(
      fs.existsSync(path.join(fx.directory, WORKFLOW_FORMAT_FILE)),
      true,
      'writable auto open selecting files mode must durably stamp .workflow-format-v1',
    )
    assert.equal(fs.existsSync(path.join(fx.directory, '.workflow-storage-v1')), false, 'must NOT touch .workflow-storage-v1')
    assert.equal(adapter1.blobs.list('').includes(WORKFLOW_FORMAT_FILE), false, '.workflow-format-v1 must be hidden from blobs.list()')

    // Ephemeral probe dir is cleaned up BEFORE open #2 runs
    fs.rmSync(probeDir, { recursive: true, force: true })

    adapter2 = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'auto',
    })
    assert.equal(adapter2._storage, null, 'open #2 MUST stay in files mode, never flip to SQLite')
    assert.equal(fs.existsSync(path.join(fx.directory, 'workflow.sqlite')), false)

    // Both adapters share the exact same journal
    const j1 = adapter1.openJournal()
    const j2 = adapter2.openJournal()
    j1.setIndexVersion('probe-shared', 'v1')
    assert.equal(j2.getIndexVersion('probe-shared'), 'v1')
  } finally {
    await adapter1.close()
    if (adapter2) await adapter2.close()
  }

  // Defense-in-depth: files-mode openJournal() rejects if workflow.sqlite exists
  const fxSplit = makeFixture(t, 'dsh-r11-ocr8-2-split-journal-')
  const filesAd = createDshStorageAdapter({
    projectRoot: fxSplit.projectRoot,
    storageRoot: fxSplit.storageRoot,
    directory: fxSplit.directory,
    storageFormat: 'files',
  })
  try {
    fs.writeFileSync(path.join(fxSplit.directory, 'workflow.sqlite'), 'stub', { mode: 0o600 })
    assert.throws(() => filesAd.openJournal(), { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' })
  } finally {
    await filesAd.close()
  }
})

// ---------------------------------------------------------------------------
// 7. [OC R8 #4 proactive hardening]
//    Hard-link rollback scan readdirSync/lstatSync EIO and restored-anchor
//    lstatSync EIO MUST be caught into rollbackErrors -> throw AggregateError,
//    leave .blobs-tx.epoch ODD rollback_failed, and NEVER publish clean even epoch!
// ---------------------------------------------------------------------------
test('OC R8 #4: hard-link rollback readdirSync/lstatSync EIO and restored-anchor lstatSync EIO poison tx and leave epoch ODD rollback_failed', t => {
  const blockPinLink = () => {
    const origLink = fs.linkSync
    return t.mock.method(fs, 'linkSync', (src, dst) => {
      if (String(dst).includes('.blobs-tx-pins-')) {
        throw Object.assign(new Error('EMLINK: force scan/anchor fallback for EIO verification'), { code: 'EMLINK' })
      }
      return origLink(src, dst)
    })
  }

  // Part A: readdirSync EIO during findSurvivingHardLinkInRoot (when pin creation falls back on EMLINK)
  {
    const fx = makeFixture(t, 'dsh-r11-ocr8-4a-readdir-eio-')
    const aPath = path.join(fx.directory, 'a')
    const bPath = path.join(fx.directory, 'b')
    fs.writeFileSync(aPath, 'hl-scan-a', { mode: 0o600 })
    fs.linkSync(aPath, bPath)

    const store = new DshBlobStore({ directory: fx.directory })
    let armFail = false
    let injected = false
    const pinSpy = blockPinLink()
    const origReaddir = fs.readdirSync
    const spy = t.mock.method(fs, 'readdirSync', (p, opts) => {
      if (armFail && !injected && path.resolve(String(p)) === fx.directory) {
        injected = true
        throw Object.assign(new Error('EIO: hard-link rollback readdirSync failed'), { code: 'EIO' })
      }
      return origReaddir(p, opts)
    })
    let caught = null
    try {
      try {
        store.tx(() => {
          store.delete('a')
          armFail = true
          throw new Error('abort-hl-readdir-eio')
        })
      } catch (err) {
        caught = err
      }
    } finally {
      spy.mock.restore()
      pinSpy.mock.restore()
    }
    assert.equal(injected, true)
    assert.ok(caught instanceof AggregateError, 'readdirSync EIO in rollback scan must throw AggregateError')
    assert.ok(caught.errors.some(e => e?.code === 'EIO'))
    const ep = readBlobsTxEpoch(fx.directory)
    assert.equal(ep.seq % 2, 1, 'epoch MUST remain ODD')
    assert.equal(ep.state, 'rollback_failed')
    assert.throws(() => store.exists('b'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  }

  // Part B: lstatSync EIO on sibling entry during findSurvivingHardLinkInRoot (when pin creation falls back on EMLINK)
  {
    const fx = makeFixture(t, 'dsh-r11-ocr8-4b-lstat-eio-')
    const aPath = path.join(fx.directory, 'a')
    const bPath = path.join(fx.directory, 'b')
    const otherPath = path.join(fx.directory, 'zzz-other')
    fs.writeFileSync(aPath, 'hl-scan-b', { mode: 0o600 })
    fs.linkSync(aPath, bPath)
    fs.writeFileSync(otherPath, 'unrelated', { mode: 0o600 })

    const store = new DshBlobStore({ directory: fx.directory })
    let armFail = false
    let injected = false
    const pinSpy = blockPinLink()
    const origLstat = fs.lstatSync
    const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (armFail && !injected && (path.resolve(String(p)) === otherPath || path.resolve(String(p)) === bPath)) {
        injected = true
        throw Object.assign(new Error('EIO: hard-link rollback lstatSync failed'), { code: 'EIO' })
      }
      return origLstat(p, opts)
    })
    let caught = null
    try {
      try {
        store.tx(() => {
          store.delete('a')
          armFail = true
          throw new Error('abort-hl-lstat-eio')
        })
      } catch (err) {
        caught = err
      }
    } finally {
      spy.mock.restore()
      pinSpy.mock.restore()
    }
    assert.equal(injected, true)
    assert.ok(caught instanceof AggregateError, 'lstatSync EIO in rollback scan must throw AggregateError')
    assert.ok(caught.errors.some(e => e?.code === 'EIO'))
    const ep = readBlobsTxEpoch(fx.directory)
    assert.equal(ep.seq % 2, 1)
    assert.equal(ep.state, 'rollback_failed')
  }

  // Part C: lstatSync EIO inside findRestoredHardLinkAnchor during nested outer rollback (when pin creation falls back on EMLINK)
  {
    const fx = makeFixture(t, 'dsh-r11-ocr8-4c-anchor-eio-')
    const aPath = path.join(fx.directory, 'a')
    const bPath = path.join(fx.directory, 'b')
    fs.writeFileSync(aPath, 'hl-anchor-eio', { mode: 0o600 })
    fs.linkSync(aPath, bPath)
    const origIno = fs.lstatSync(aPath, { bigint: true }).ino

    const store = new DshBlobStore({ directory: fx.directory })
    let armAnchorFail = false
    let injected = false
    const pinSpy = blockPinLink()
    const origLstat = fs.lstatSync
    let bScanCount = 0
    const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (armAnchorFail && !injected && path.resolve(String(p)) === bPath) {
        bScanCount++
        // First lstatSync on `b` is during findSurvivingHardLinkInRoot (different ino -> miss);
        // second lstatSync on `b` is inside findRestoredHardLinkAnchor!
        if (bScanCount === 2) {
          injected = true
          throw Object.assign(new Error('EIO: restored-anchor lstatSync failed'), { code: 'EIO' })
        }
      }
      return origLstat(p, opts)
    })
    // Hold an open fd on origIno on POSIX so the kernel CANNOT recycle origIno for inner-restored `b`!
    // (On Windows, holding an open handle blocks MoveFileExW onto aPath; NTFS allocates a fresh File-ID sequence.)
    const holdFd = process.platform === 'win32' ? null : fs.openSync(aPath, 'r')
    let caught = null
    try {
      try {
        store.tx(() => {
          store.writeBytes('a', Buffer.from('outer-a'))
          try {
            store.tx(() => {
              store.writeBytes('b', Buffer.from('inner-b'))
              throw new Error('inner-abort')
            })
          } catch {}
          assert.notEqual(fs.lstatSync(bPath, { bigint: true }).ino, origIno)
          armAnchorFail = true
          throw new Error('outer-abort')
        })
      } catch (err) {
        caught = err
      }
    } finally {
      spy.mock.restore()
      pinSpy.mock.restore()
      if (holdFd !== null) fs.closeSync(holdFd)
    }
    assert.equal(injected, true)
    assert.ok(caught instanceof AggregateError, 'findRestoredHardLinkAnchor EIO must throw AggregateError, never escape cleanly')
    assert.ok(caught.errors.some(e => e?.code === 'EIO'))
    const ep = readBlobsTxEpoch(fx.directory)
    assert.equal(ep.seq % 2, 1, 'restored-anchor EIO MUST leave epoch ODD rollback_failed')
    assert.equal(ep.state, 'rollback_failed')
  }
})

// ---------------------------------------------------------------------------
// 8. [OC R8 #5 proactive hardening]
//    Case-insensitive directory that distinguishes NFC and NFD filenames
//    (NTFS semantics) probes CI and Unicode normalization INDEPENDENTLY,
//    tracking NFC & NFD pre-images distinctly and rolling back both cleanly!
// ---------------------------------------------------------------------------
test('OC R8 #5: case-insensitive non-Unicode-normalizing dir (NTFS model) tracks NFC and NFD filenames distinctly on tx abort', t => {
  const nfc = 'Caf\u00e9'
  const nfd = 'Cafe\u0301'
  const nfcUpper = 'CAF\u00c9'
  const nfdUpper = 'CAFE\u0301'
  assert.notEqual(nfc, nfd)
  assert.equal(nfc.normalize('NFC'), nfd.normalize('NFC'))

  const encodeDisk = seg => (process.platform === 'darwin' ? seg.replace(/\u0301/g, '__U0301__') : seg)
  const decodeDisk = seg => (process.platform === 'darwin' ? seg.replace(/__U0301__/g, '\u0301') : seg)

  const runWithNtfsMock = (dir, fn) => {
    // Model NTFS: case-insensitive (toLowerCase() ONLY, NO NFC normalization!)
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const origOpen = fs.openSync
    const origRename = fs.renameSync
    const origUnlink = fs.unlinkSync
    const origLink = fs.linkSync
    const origRealpath = fs.realpathSync
    const origReaddir = fs.readdirSync
    const origReadFile = fs.readFileSync
    const resolveNtfs = p => {
      const str = path.resolve(String(p))
      if (path.dirname(str) !== dir) return p
      const base = path.basename(str)
      if (base.startsWith('.')) return p
      try {
        const entries = origReaddir(dir)
        const baseLower = base.toLowerCase()
        const match = entries.find(e => decodeDisk(e) === base)
          ?? entries.find(e => decodeDisk(e).toLowerCase() === baseLower)
        if (match) return path.join(dir, match)
      } catch {}
      return path.join(dir, encodeDisk(base))
    }
    const spies = [
      t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(resolveNtfs(p), opts)),
      t.mock.method(fs, 'statSync', (p, opts) => origStat(resolveNtfs(p), opts)),
      t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(resolveNtfs(p), flags, mode)),
      t.mock.method(fs, 'renameSync', (a, b) => origRename(resolveNtfs(a), resolveNtfs(b))),
      t.mock.method(fs, 'unlinkSync', p => origUnlink(resolveNtfs(p))),
      t.mock.method(fs, 'linkSync', (a, b) => origLink(resolveNtfs(a), resolveNtfs(b))),
      t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(resolveNtfs(p), opts)),
      t.mock.method(fs, 'readFileSync', (p, opts) => origReadFile(typeof p === 'string' ? resolveNtfs(p) : p, opts)),
      t.mock.method(fs, 'readdirSync', (p, opts) => {
        const res = origReaddir(resolveNtfs(p), opts)
        if (process.platform !== 'darwin' || !Array.isArray(res)) return res
        return res.map(e => (typeof e === 'string'
          ? decodeDisk(e)
          : Object.create(e, { name: { value: decodeDisk(e.name), enumerable: true } })))
      }),
    ]
    try {
      return fn()
    } finally {
      for (let i = spies.length - 1; i >= 0; i--) spies[i].mock.restore()
    }
  }

  // Part A: Create BOTH NFC and NFD in a tx and abort -> BOTH are unlinked cleanly!
  {
    const fx = makeFixture(t, 'dsh-r11-ocr8-5a-ntfs-create-')
    runWithNtfsMock(fx.directory, () => {
      const store = new DshBlobStore({ directory: fx.directory })
      assert.throws(
        () => store.tx(() => {
          store.writeBytes(nfc, Buffer.from('nfc-created'))
          store.writeBytes(nfd, Buffer.from('nfd-created'))
          assert.equal(store.readText(nfc), 'nfc-created')
          assert.equal(store.readText(nfd), 'nfd-created')
          throw new Error('abort-ntfs-create')
        }),
        /abort-ntfs-create/,
      )
    })
    const remaining = fs.readdirSync(fx.directory).filter(n => !n.startsWith('.'))
    assert.deepEqual(remaining, [], 'aborting creation of both NFC and NFD on NTFS must remove BOTH files')
  }

  // Part B: Pre-existing BOTH NFC and NFD, mutated via uppercase case-variants CAFÉ and CAFE\u0301, then aborted!
  {
    const fx = makeFixture(t, 'dsh-r11-ocr8-5b-ntfs-mutate-')
    const nfdDisk = encodeDisk(nfd)
    fs.writeFileSync(path.join(fx.directory, nfc), 'orig-nfc-body', { mode: 0o600 })
    fs.writeFileSync(path.join(fx.directory, nfdDisk), 'orig-nfd-body', { mode: 0o600 })
    runWithNtfsMock(fx.directory, () => {
      const store = new DshBlobStore({ directory: fx.directory })
      assert.throws(
        () => store.tx(() => {
          store.writeBytes(nfcUpper, Buffer.from('mut-nfc-body'))
          store.writeBytes(nfdUpper, Buffer.from('mut-nfd-body'))
          assert.equal(store.readText(nfc), 'mut-nfc-body')
          assert.equal(store.readText(nfd), 'mut-nfd-body')
          throw new Error('abort-ntfs-mutate')
        }),
        /abort-ntfs-mutate/,
      )
    })
    const remaining = fs.readdirSync(fx.directory).filter(n => !n.startsWith('.')).map(decodeDisk).sort()
    assert.deepEqual(remaining, [nfc, nfd].sort())
    assert.equal(fs.readFileSync(path.join(fx.directory, nfc), 'utf8'), 'orig-nfc-body')
    assert.equal(fs.readFileSync(path.join(fx.directory, nfdDisk), 'utf8'), 'orig-nfd-body')
  }
})

// ---------------------------------------------------------------------------
// 9. [OC R8 #6 proactive hardening]
//    Under a CS parent with distinct sibling stores `Jobs` and `jobs` whose
//    own children are CI, `Jobs` and `jobs` NEVER share blobsTxOwnerKeys,
//    reentrant read exemptions, or ledger reservation keys on win32 or darwin!
// ---------------------------------------------------------------------------
test('OC R8 #6: CS parent + CI child sibling stores Jobs vs jobs isolate reentrant read exemption and reservations on win32 and darwin', async t => {
  for (const plat of ['win32', 'darwin']) {
    const fx = makeFixture(t, `dsh-r11-ocr8-6-cs-ci-${plat}-`)
    const dirUpper = path.join(fx.storageRoot, 'Jobs')
    const dirLower = path.join(fx.storageRoot, 'jobs')
    fs.mkdirSync(dirUpper, { recursive: true, mode: 0o700 })
    fs.mkdirSync(dirLower, { recursive: true, mode: 0o700 })
    const stUpper = fs.lstatSync(dirUpper, { bigint: true })
    const stLower = fs.lstatSync(dirLower, { bigint: true })
    if (stUpper.dev === stLower.dev && stUpper.ino === stLower.ino) {
      t.skip('Requires a case-sensitive parent directory so sibling stores Jobs and jobs are distinct inodes (covered on ubuntu-latest & macos-latest)')
      return
    }
    fs.writeFileSync(path.join(dirUpper, 'Item.txt'), 'upper-ci-child', { mode: 0o600 })
    fs.writeFileSync(path.join(dirLower, 'Item.txt'), 'lower-ci-child', { mode: 0o600 })

    // Model CI child lookups inside BOTH Jobs/ and jobs/ while keeping storageRoot CS!
    const resolveChildCi = p => {
      const s = path.resolve(String(p))
      for (const storeDir of [dirUpper, dirLower]) {
        if (path.dirname(s) === storeDir) {
          const base = path.basename(s)
          if (!base.startsWith('.')) {
            const match = fs.readdirSync(storeDir).find(e => e.toLowerCase() === base.toLowerCase())
            if (match) return path.join(storeDir, match)
          }
        }
      }
      return p
    }
    const origLstat = fs.lstatSync
    const spy = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(resolveChildCi(p), opts))
    try {
      const upperKeys = blobsTxOwnerKeys(dirUpper, plat)
      const lowerKeys = blobsTxOwnerKeys(dirLower, plat)
      for (const k of upperKeys) {
        assert.equal(lowerKeys.includes(k), false, `${plat}: Jobs and jobs must share ZERO blobsTxOwnerKeys (leaked: ${k})`)
      }

      // Same-thread reentrant read exemption registered on Jobs MUST NOT apply to jobs!
      const ownerA = Symbol(`owner-${plat}`)
      const reg = registerSameThreadBlobsTxOwner(upperKeys, ownerA, 'ledger-commit')
      try {
        assert.equal(findSameThreadBlobsTxOwner(upperKeys)?.owner, ownerA)
        assert.equal(findSameThreadBlobsTxOwner(lowerKeys), null, `${plat}: Jobs ledger-commit exemption MUST NOT match jobs`)
      } finally {
        unregisterSameThreadBlobsTxOwner(upperKeys, reg)
      }

      // Ledger reservation key registered on Jobs MUST NOT leak to jobs!
      registerReservedLedgerFile(dirUpper, `cs-ci-res-${plat}.json`, plat)
      assert.equal(isInMemoryReservedLedgerKey(dirUpper, `cs-ci-res-${plat}.json`, plat), true)
      assert.equal(isInMemoryReservedLedgerKey(dirLower, `cs-ci-res-${plat}.json`, plat), false)
      assert.equal(isReservedLedgerKey(dirLower, `cs-ci-res-${plat}.json`, plat), false)
    } finally {
      spy.mock.restore()
    }
  }
})

// ---------------------------------------------------------------------------
// 10. [OC R8 #7 proactive hardening]
//     Files-mode ledger.restore(checksum) fails closed with
//     WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION during a stranded ODD /
//     rollback_failed .blobs-tx.epoch without publishing the graph!
// ---------------------------------------------------------------------------
test('OC R8 #7: files-mode ledger.restore() fails closed during stranded ODD .blobs-tx.epoch without publishing graph', async t => {
  const fx = makeFixture(t, 'dsh-r11-ocr8-7-restore-odd-epoch-')
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'files',
  })
  try {
    const ledger = adapter.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const doc1 = ledger.compareAndSwap(0, () => ({ revision: 1, label: 'committed-v1' }))
    const graphPath = path.join(fx.directory, 'dynamic-context.json')
    fs.unlinkSync(graphPath)

    const insp = ledger.inspect()
    assert.equal(insp.presence.state, 'BOTH_GRAPHS_LOST')
    const plan = ledger.recoveryPlan(insp)
    assert.equal(plan.canRestore, true)

    // Plant a stranded ODD rollback_failed .blobs-tx.epoch
    const epochPath = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)
    fs.writeFileSync(
      epochPath,
      JSON.stringify({ seq: 3, state: 'rollback_failed', txId: 'stranded-odd-tx' }) + '\n',
      { mode: 0o600 },
    )

    assert.throws(
      () => ledger.restore(plan.expectedWitnessChecksum),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
      'ledger.restore() MUST fail closed on stranded ODD .blobs-tx.epoch',
    )
    assert.equal(fs.existsSync(graphPath), false, 'failed restore() must NOT publish dynamic-context.json')
    assert.equal(
      fs.readdirSync(fx.directory).some(n => n.startsWith('.restore-')),
      false,
      'failed restore() must leave zero .restore-*.tmp files',
    )
    const epAfter = readBlobsTxEpoch(fx.directory)
    assert.equal(epAfter.seq, 3)
    assert.equal(epAfter.state, 'rollback_failed')

    // Once epoch is repaired to clean even (seq 4), restore() succeeds cleanly!
    fs.writeFileSync(epochPath, JSON.stringify({ seq: 4, txId: 'repaired-tx' }) + '\n', { mode: 0o600 })
    const res = ledger.restore(plan.expectedWitnessChecksum)
    assert.equal(res.restored, true)
    assert.deepEqual(ledger.read(), doc1)
    assert.equal(readBlobsTxEpoch(fx.directory).seq % 2, 0)
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 11. [OC R8 #8 & #9 proactive hardening]
//     Public Host Protocol createDshHost().storage.close() retries cleanly
//     after an in-tx rejection, drains all tracked journals, and rejects new
//     opens with WORKFLOW_STORAGE_CLOSED.
// ---------------------------------------------------------------------------
test('OC R8 #8 & #9: createDshHost().storage.close() retries cleanly after in-tx rejection and drains all tracked journals', async t => {
  for (const storageFormat of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-r11-ocr8-8-host-close-${storageFormat}-`)
    const host = createDshHost({
      config: {
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat,
      },
    })
    const j1 = host.storage.openJournal()
    const j2 = host.storage.openJournal()
    j1.setIndexVersion('host-k', 'v1')

    let inTxClose = null
    j1.tx(() => {
      j1.setIndexVersion('host-tx', 'v2')
      inTxClose = host.storage.close()
    })

    const origClose = DatabaseSync.prototype.close
    let dbClosed = 0
    const spy = t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
      dbClosed++
      return origClose.apply(this, args)
    })
    try {
      await assert.rejects(inTxClose, { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      // Retry close() through public Host Protocol storage.close() MUST succeed & drain both j1 and j2!
      await host.storage.close()
      assert.ok(dbClosed >= 1, `${storageFormat}: retry host.storage.close() must close underlying DatabaseSync`)
      assert.throws(() => j1.getIndexVersion('host-tx'), { code: 'WORKFLOW_STORAGE_CLOSED' })
      assert.throws(() => j2.getIndexVersion('host-tx'), { code: 'WORKFLOW_STORAGE_CLOSED' })
      assert.throws(() => host.storage.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
      assert.throws(
        () => host.storage.openLedger({ codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate }),
        { code: 'WORKFLOW_STORAGE_CLOSED' },
      )
      assert.throws(() => host.storage.blobs.exists('x'), { code: 'WORKFLOW_STORAGE_CLOSED' })
      await host.storage.close()
    } finally {
      spy.mock.restore()
    }
  }
})

// ---------------------------------------------------------------------------
// 12. [Pi R8 #1 proactive hardening]
//     Live rev-2 graph + canonical rev-1 witness + legacy rev-2 witness:
//     inspect() MUST honor legacy rev-2 (READY, never delete it, never propose
//     rev-1 downgrade in recoveryPlan), and rev-3 commit succeeds cleanly!
// ---------------------------------------------------------------------------
test('Pi R8 #1: inspect() honors higher-revision legacy rev-2 witness over stale canonical rev-1 witness without deleting it or proposing downgrade', t => {
  const fx = makeFixture(t, 'dsh-r11-pir8-1-legacy-rev2-')
  const winRoot = path.join(fx.base, 'WinPi1Root')
  const winDir = path.join(winRoot, 'WinPi1Dir')
  fs.mkdirSync(winDir, { recursive: true, mode: 0o700 })
  const fileName = 'dynamic-context.json'
  const doc1 = { revision: 1, label: 'rev1-stale-canonical' }
  const doc2 = { revision: 2, label: 'rev2-live-legacy' }
  const canonicalB = graphWitnessBinding(winRoot, winDir, fileName, 'win32')
  const legacyB = legacyGraphWitnessBinding(winRoot, winDir, fileName)
  assert.notEqual(canonicalB, legacyB)

  const sealW = body => ({ ...body, checksum: digest(body) })
  const canonicalFile = path.join(winRoot, '.dsh', 'workflow-witnesses-v1', canonicalB, 'witness.json')
  const legacyFile = path.join(winRoot, '.dsh', 'workflow-witnesses-v1', legacyB, 'witness.json')
  fs.mkdirSync(path.dirname(canonicalFile), { recursive: true, mode: 0o700 })
  fs.mkdirSync(path.dirname(legacyFile), { recursive: true, mode: 0o700 })

  // Write live rev-2 graph, stale canonical rev-1 witness, and authoritative legacy rev-2 witness
  fs.writeFileSync(path.join(winDir, fileName), JSON.stringify(doc2) + '\n', { mode: 0o600 })
  fs.writeFileSync(
    canonicalFile,
    JSON.stringify(sealW({ revision: 2, binding: canonicalB, phase: 'COMMITTED', digestVersion: 2, committed: doc1, candidateChecksum: digest(doc1) })) + '\n',
    { mode: 0o600 },
  )
  fs.writeFileSync(
    legacyFile,
    JSON.stringify(sealW({ revision: 4, binding: legacyB, phase: 'COMMITTED', digestVersion: 2, committed: doc2, candidateChecksum: digest(doc2) })) + '\n',
    { mode: 0o600 },
  )

  const store = new TrackedGraphStore({
    projectRoot: winRoot,
    directory: winDir,
    fileName,
    platform: 'win32',
    codec: null,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  const insp = store.inspect()
  assert.equal(insp.presence.state, 'READY', 'legacy rev-2 witness matching live rev-2 graph must report READY')
  assert.equal(insp.presence.revision, 2)
  assert.equal(fs.existsSync(legacyFile), true, 'inspect() must NEVER delete the legacy rev-2 witness proving the live graph')
  const plan = store.recoveryPlan(insp)
  assert.equal(plan.recoveryRequired, false)
  assert.equal(plan.restoreRevision, 2, 'recoveryPlan() must NEVER propose downgrading rev 2 back to rev 1')
  assert.deepEqual(store.read(), doc2)

  // Advancing to rev 3 migrates cleanly over the stale canonical witness!
  const doc3 = store.compareAndSwap(2, prev => ({ revision: prev.revision + 1, label: 'rev3-canonical' }))
  assert.equal(doc3.revision, 3)
  assert.equal(store.inspect().presence.state, 'READY')
  assert.deepEqual(store.read(), doc3)
})

// ---------------------------------------------------------------------------
// 13. [Pi R8 #3 proactive hardening]
//     openWorkflowStorage({ readOnly: true }) never creates absent dirs/SQLite/
//     markers/locks, opens existing SQLite read-only, and never shares cache
//     with writable handles!
// ---------------------------------------------------------------------------
test('Pi R8 #3: openWorkflowStorage({ readOnly: true }) creates zero files/dirs, opens existing SQLite read-only, and isolates cache from writers', async t => {
  const fx = makeFixture(t, 'dsh-r11-pir8-3-readonly-')

  // Part A: Absent directory -> returns null without creating directory or any files!
  const absentDir = path.join(fx.storageRoot, 'never-created-dir')
  assert.equal(
    openWorkflowStorage({ projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, directory: absentDir, storageFormat: 'auto', readOnly: true }),
    null,
  )
  assert.equal(fs.existsSync(absentDir), false, 'readOnly open must NEVER mkdirSync absent dir')
  assert.throws(
    () => openWorkflowStorage({ projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, directory: absentDir, storageFormat: 'sqlite', readOnly: true }),
    { code: 'WORKFLOW_STORAGE_DATABASE_MISSING' },
  )
  assert.equal(fs.existsSync(absentDir), false)

  // Part B: Existing empty directory -> auto readOnly returns null and leaves dir 100% empty (no sqlite, no lock, no format marker)
  const emptyDir = path.join(fx.storageRoot, 'empty-ro-dir')
  fs.mkdirSync(emptyDir, { recursive: true, mode: 0o700 })
  assert.equal(
    openWorkflowStorage({ projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, directory: emptyDir, storageFormat: 'auto', readOnly: true }),
    null,
  )
  assert.deepEqual(fs.readdirSync(emptyDir), [], 'readOnly auto open on empty dir must create ZERO files')

  // Part C: Existing SQLite store with active writable handle -> readOnly open returns distinct read-only handle (never cached writer!)
  const writer = openWorkflowStorage({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    writer.db.put('hello.txt', Buffer.from('from-writer'), { publicBlob: true })
    const ro = openWorkflowStorage({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'auto',
      readOnly: true,
    })
    try {
      assert.ok(ro)
      assert.notEqual(ro, writer, 'readOnly open MUST NEVER return the cached writable handle')
      assert.notEqual(ro.db, writer.db)
      assert.equal(ro.readOnly, true)
      assert.equal(ro.db.readOnly, true)
      assert.equal(ro.db.read('hello.txt').toString('utf8'), 'from-writer')
      assert.throws(() => ro.db.put('ro-write.txt', Buffer.from('nope'), { publicBlob: true }))
      assert.throws(() => ro.backup(), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
      await assert.rejects(() => ro.backupAtBoundary(), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    } finally {
      ro.close()
    }
    // Closing the isolated read-only handle must NOT close the live writer!
    writer.db.put('still-open.txt', Buffer.from('writer-alive'), { publicBlob: true })
    assert.equal(writer.db.read('still-open.txt').toString('utf8'), 'writer-alive')
  } finally {
    writer.close()
  }
})

// ---------------------------------------------------------------------------
// 14. [Pi R8 #4 proactive hardening]
//     Read-only TrackedGraphStore propagates readOnly to witness stores,
//     never creates .dsh/ or rewrites PREPARED witness on inspect(), and
//     rejects restore() / compareAndSwap() / writeWitness()!
// ---------------------------------------------------------------------------
test('Pi R8 #4: read-only TrackedGraphStore never creates witness dirs, never reconciles PREPARED witness on inspect(), and rejects mutations', t => {
  // Part A: Absent witness dir -> readOnly TrackedGraphStore creates ZERO .dsh/ dirs
  {
    const fx = makeFixture(t, 'dsh-r11-pir8-4a-ro-absent-')
    const roStore = new TrackedGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'dynamic-context.json',
      readOnly: true,
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    assert.equal(roStore.inspect().presence.state, 'NEVER_CREATED')
    assert.equal(fs.existsSync(path.join(fx.storageRoot, '.dsh')), false, 'readOnly TrackedGraphStore must NEVER create .dsh/')
    assert.throws(() => roStore.compareAndSwap(0, () => ({ revision: 1 })), { code: 'READ_ONLY_TRANSACTION_STORE' })
    assert.throws(() => roStore.writeWitness(null, 'PREPARED', null, digest({ revision: 1 })), { code: 'READ_ONLY_TRANSACTION_STORE' })
    assert.throws(() => roStore.restore('deadbeef'), { code: 'READ_ONLY_TRANSACTION_STORE' })
  }

  // Part B: Matching PREPARED witness + live graph -> readOnly inspect() MUST NOT rewrite witness.json to COMMITTED!
  {
    const fx = makeFixture(t, 'dsh-r11-pir8-4b-ro-prepared-')
    const rwStore = new TrackedGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    const doc1 = rwStore.compareAndSwap(0, () => ({ revision: 1, title: 'v1' }))
    const doc2 = { revision: 2, title: 'v2-published-prepared' }
    // Simulate post-publish crash with rev-2 graph on disk and rev-3 PREPARED witness on disk
    const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'dynamic-context.json')
    const witnessFile = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding, 'witness.json')
    const prevWitness = JSON.parse(fs.readFileSync(witnessFile, 'utf8'))
    const prepBody = {
      revision: prevWitness.revision + 1,
      binding,
      phase: 'PREPARED',
      digestVersion: 2,
      committed: doc1,
      candidateChecksum: digest(doc2),
    }
    const prepSealed = { ...prepBody, checksum: digest(prepBody) }
    fs.writeFileSync(path.join(fx.directory, 'dynamic-context.json'), JSON.stringify(doc2) + '\n', { mode: 0o600 })
    fs.writeFileSync(witnessFile, JSON.stringify(prepSealed) + '\n', { mode: 0o600 })
    const rawBefore = fs.readFileSync(witnessFile, 'utf8')

    const roStore = new TrackedGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'dynamic-context.json',
      readOnly: true,
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    const insp = roStore.inspect()
    assert.equal(insp.presence.state, 'COMMIT_REQUIRES_RECONCILIATION')
    assert.equal(fs.readFileSync(witnessFile, 'utf8'), rawBefore, 'readOnly inspect() MUST NOT rewrite PREPARED witness.json')
    assert.throws(() => roStore.restore(prevWitness.checksum), { code: 'READ_ONLY_TRANSACTION_STORE' })
  }
})

// ---------------------------------------------------------------------------
// 15. [Pi R8 #5 proactive hardening]
//     Files-mode restore() quarantines displaced damaged ledger outside public
//     blob dir (inside private witness dir) AND reserves damaged-graph-* keys!
// ---------------------------------------------------------------------------
test('Pi R8 #5: files-mode restore() quarantines displaced damaged graph outside public blob namespace and reserves damaged-graph-*', async t => {
  const fx = makeFixture(t, 'dsh-r11-pir8-5-quarantine-')
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'files',
  })
  try {
    const ledger = adapter.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const doc1 = ledger.compareAndSwap(0, () => ({ revision: 1, secret: 'private-ledger-v1' }))
    // Corrupt the live ledger file on disk
    fs.writeFileSync(path.join(fx.directory, 'dynamic-context.json'), '{"corrupt": true}\n', { mode: 0o600 })
    const insp = ledger.inspect()
    assert.equal(insp.presence.state, 'INVALID_AFTER_COMMIT')
    const plan = ledger.recoveryPlan(insp)
    const restored = ledger.restore(plan.expectedWitnessChecksum)
    assert.equal(restored.restored, true)
    assert.ok(restored.preservedDamagedFile && fs.existsSync(restored.preservedDamagedFile))
    assert.equal(
      pathContains(fx.directory, restored.preservedDamagedFile),
      false,
      'displaced damaged ledger MUST be quarantined OUTSIDE the public blob directory',
    )
    assert.equal(
      fs.readdirSync(fx.directory).some(n => n.includes('damaged-graph-')),
      false,
      'no damaged-graph-* file may appear inside the public blob directory',
    )
    assert.equal(adapter.blobs.list('').some(n => n.includes('damaged-graph-')), false)
    assert.deepEqual(ledger.read(), doc1)

    // Pre-existing/legacy damaged-graph-* in blob dir is ALSO reserved & hidden!
    assert.equal(isReservedPhysicalStorageKey('damaged-graph-1234.json'), true)
    assert.equal(isReservedPhysicalStorageKey('.damaged-graph-1234.json'), true)
    assert.throws(() => adapter.blobs.writeBytes('damaged-graph-1234.json', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 16. [Pi R8 #8 proactive hardening]
//     Hard-link rollback scan descends into nested subdirectories (sub/A +
//     sub/keep/B) instead of skipping sub on fallback deep walk!
// ---------------------------------------------------------------------------
test('Pi R8 #8: hard-link rollback scan finds nested sibling sub/keep/B after deleting sub/A and aborting', t => {
  const fx = makeFixture(t, 'dsh-r11-pir8-8-nested-hl-scan-')
  const subDir = path.join(fx.directory, 'sub')
  const keepDir = path.join(subDir, 'keep')
  fs.mkdirSync(keepDir, { recursive: true, mode: 0o700 })
  const aPath = path.join(subDir, 'A')
  const bPath = path.join(keepDir, 'B')
  fs.writeFileSync(aPath, 'nested-hardlink-body', { mode: 0o600 })
  fs.linkSync(aPath, bPath)
  const origIno = fs.lstatSync(aPath, { bigint: true }).ino
  assert.equal(fs.lstatSync(bPath, { bigint: true }).ino, origIno)
  assert.equal(fs.lstatSync(aPath, { bigint: true }).nlink, 2n)

  const store = new DshBlobStore({ directory: fx.directory })
  // Force EMLINK on pin creation so the deep scan path (sub/keep/B) is genuinely exercised too!
  const origLink = fs.linkSync
  const pinSpy = t.mock.method(fs, 'linkSync', (src, dst) => {
    if (String(dst).includes('.blobs-tx-pins-')) {
      throw Object.assign(new Error('EMLINK: exercise nested hard-link rollback scan'), { code: 'EMLINK' })
    }
    return origLink(src, dst)
  })
  try {
    assert.throws(
      () => store.tx(() => {
        store.delete('sub/A')
        assert.equal(fs.lstatSync(bPath, { bigint: true }).nlink, 1n)
        throw new Error('abort-nested-hl-scan')
      }),
      /abort-nested-hl-scan/,
    )
  } finally {
    pinSpy.mock.restore()
  }

  const stA = fs.lstatSync(aPath, { bigint: true })
  const stB = fs.lstatSync(bPath, { bigint: true })
  assert.equal(stA.ino, origIno, 'sub/A MUST re-link directly to surviving nested sub/keep/B original inode')
  assert.equal(stB.ino, origIno)
  assert.equal(stA.nlink, 2n)
  assert.equal(stB.nlink, 2n)
})

// ---------------------------------------------------------------------------
// 17. [Pi R8 #11 proactive hardening]
//     evidence.same('ledger', ...) fails closed with
//     WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on stranded ODD .blobs-tx.epoch
//     (never swallowing it into false) and stays fenced during ledger commit!
// ---------------------------------------------------------------------------
test('Pi R8 #11: evidence.same("ledger", ...) propagates WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on odd epoch and fences active ledger commit', async t => {
  const fx = makeFixture(t, 'dsh-r11-pir8-11-evidence-same-')
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'files',
  })
  try {
    adapter.blobs.writeBytes('item.txt', Buffer.from('ok'))
    assert.equal(adapter.evidence.same('ledger', 'item.txt', 'item.txt'), true)
    assert.equal(adapter.evidence.same('ledger', '../escape.txt', 'item.txt'), false)

    // Plant stranded ODD rollback_failed epoch -> evidence.same('ledger', ...) MUST throw, NEVER return false!
    const epochPath = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)
    fs.writeFileSync(
      epochPath,
      JSON.stringify({ seq: 5, state: 'rollback_failed', txId: 'odd-same-test' }) + '\n',
      { mode: 0o600 },
    )
    assert.throws(
      () => adapter.evidence.same('ledger', 'item.txt', 'item.txt'),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
      'evidence.same("ledger", ...) MUST fail closed on stranded ODD .blobs-tx.epoch',
    )
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 18. [Pi R8 #12 proactive hardening]
//     pathContains & withinWorkspace distinguish case-sensitive NTFS siblings
//     C:/Data/Jobs (ino 3) vs C:/Data/jobs (ino 11) on win32!
// ---------------------------------------------------------------------------
test('Pi R8 #12: pathContains and withinWorkspace distinguish case-sensitive NTFS siblings C:/Data/Jobs vs C:/Data/jobs', t => {
  const origStat = fs.statSync
  const origLstat = fs.lstatSync
  const origReaddir = fs.readdirSync
  const mkDirStat = ino => ({
    dev: 9n,
    ino,
    isDirectory: () => true,
    isFile: () => false,
    isSymbolicLink: () => false,
  })
  const statImpl = (orig, p, opts) => {
    const s = String(p)
    if (s.toLowerCase() === 'c:\\') return mkDirStat(1n)
    if (s.toLowerCase() === 'c:\\data') return mkDirStat(2n)
    if (s.toLowerCase() === 'c:\\data\\jobs' && s.endsWith('\\Jobs')) return mkDirStat(3n)
    if (s.toLowerCase() === 'c:\\data\\jobs' && s.endsWith('\\jobs')) return mkDirStat(11n)
    if (s.toLowerCase().startsWith('c:\\')) return undefined
    return orig(p, opts)
  }
  const statSpy = t.mock.method(fs, 'statSync', (p, opts) => statImpl(origStat, p, opts))
  const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => statImpl(origLstat, p, opts))
  const readdirSpy = t.mock.method(fs, 'readdirSync', (p, opts) => {
    const s = String(p)
    if (s.toLowerCase() === 'c:\\') return ['Data']
    if (s.toLowerCase() === 'c:\\data') return ['Jobs', 'jobs']
    return origReaddir(p, opts)
  })
  try {
    assert.equal(pathContains('C:/Data/Jobs', 'C:/Data/jobs/secret.txt', 'win32'), false)
    assert.equal(pathContains('C:/Data/jobs', 'C:/Data/Jobs/secret.txt', 'win32'), false)
    assert.equal(withinWorkspace('C:/Data/Jobs', 'C:/Data/jobs/secret.txt', 'win32'), false)
    assert.equal(withinWorkspace('C:/Data/jobs', 'C:/Data/Jobs/secret.txt', 'win32'), false)

    // Case-insensitive parent `Data` vs `data` with exact CS child `Jobs` (same ino 3n) STILL matches!
    assert.equal(pathContains('C:/Data/Jobs', 'c:/data/Jobs/inside.txt', 'win32'), true)
    assert.equal(withinWorkspace('C:/Data/Jobs', 'c:/data/Jobs/inside.txt', 'win32'), true)
  } finally {
    readdirSpy.mock.restore()
    lstatSpy.mock.restore()
    statSpy.mock.restore()
  }
})

// ---------------------------------------------------------------------------
// 19. [Pi R8 #13 proactive hardening]
//     Transient EIO/EACCES on Windows alternate-spelling lstat case-probe
//     propagates out of storePathKey() instead of silently altering durable key!
// ---------------------------------------------------------------------------
test('Pi R8 #13: transient EIO/EACCES on Windows alternate-spelling lstat case-probe propagates out of storePathKey()', t => {
  const origLstat = fs.lstatSync
  const origReaddir = fs.readdirSync
  const mkDirStat = ino => ({
    dev: 1n,
    ino,
    isDirectory: () => true,
    isFile: () => false,
    isSymbolicLink: () => false,
  })
  for (const errCode of ['EIO', 'EACCES']) {
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const s = String(p)
      if (s.toLowerCase() === 'c:\\') return mkDirStat(1n)
      if (s.toLowerCase() === 'c:\\sessions') return mkDirStat(2n)
      if (s === 'C:\\Sessions\\Jobs') return mkDirStat(3n)
      if (s === 'C:\\Sessions\\jOBS') {
        throw Object.assign(new Error(`${errCode}: transient lstat failure on alternate spelling`), { code: errCode })
      }
      if (s.toLowerCase().startsWith('c:\\')) return undefined
      return origLstat(p, opts)
    })
    const readdirSpy = t.mock.method(fs, 'readdirSync', (p, opts) => {
      const s = String(p)
      if (s.toLowerCase() === 'c:\\') return ['Sessions']
      if (s.toLowerCase() === 'c:\\sessions') return ['Jobs']
      return origReaddir(p, opts)
    })
    try {
      assert.throws(
        () => storePathKey('C:\\Sessions\\Jobs', 'win32'),
        { code: errCode },
        `${errCode} on alternate-spelling lstat MUST propagate instead of silently altering durable storePathKey()`,
      )
    } finally {
      readdirSpy.mock.restore()
      lstatSpy.mock.restore()
    }
  }
})
