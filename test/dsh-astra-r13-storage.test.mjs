// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { DshBlobStore } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { TrackedGraphStore, graphWitnessBinding } from '../graph-presence.mjs'
import {
  assertDirectoryChain,
  assertNoReparse,
  logicalKey,
  openNoFollow,
} from '../platform/fs.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  BLOBS_TX_PIN_DIR_RE,
  FileGraphStore,
  WORKFLOW_FORMAT_FILE,
  acquireBlobsTxLease,
  blobsTxOwnerKeys,
  expandDarwinVerifiedPathSpellings,
  hasLiveBlobsTxWriter,
  isReservedLedgerFileName,
  isReservedLedgerKey,
  isReservedPhysicalStorageKey,
  readBlobsTxEpoch,
  registerSameThreadBlobsTxOwner,
  storePathKey,
  unregisterSameThreadBlobsTxOwner,
} from '../platform/store.mjs'
import { openPrivateDatabase, WorkflowDatabase } from '../workflow-database.mjs'
import { digest } from 'unitflow-core/graph'
import {
  openWorkflowStorage,
  storageBinding,
  workflowLocation,
} from '../workflow-io.mjs'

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


function makeFixture(t, prefix = 'dsh-r13-storage-') {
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

function makeRelease(version) {
  return {
    workflowCompatibilityEpoch: 1,
    pluginVersions: {
      'dsh-unitflow': version,
      'unitflow-core': version,
    },
  }
}

// ---------------------------------------------------------------------------
// 1. [DSH R13 #3 (P1)]
//    Two transient ESTALE (or any non-corruption OS/FS error like EIO, EACCES,
//    EPERM, EBUSY, EMFILE, ENFILE, ENOMEM, EAGAIN, ETIMEDOUT, ELOOP, EINTR)
//    reads MUST ALWAYS PROPAGATE and MUST NEVER classify a valid rev-2 ledger
//    as damaged / null or permit a stale rev-1 witness to downgrade rev 2 -> rev 1!
// ---------------------------------------------------------------------------
test('DSH R13 #3: transient ESTALE and other OS/FS read errors propagate and never allow stale rev-1 witness to downgrade rev-2 ledger', async t => {
  const transientCodes = ['ESTALE', 'EIO', 'EACCES', 'EPERM', 'EBUSY', 'EMFILE', 'ENFILE', 'ENOMEM', 'EAGAIN', 'ETIMEDOUT', 'ELOOP', 'EINTR']

  // Part A: Exact R13 #3 counterexample — sealed rev-1 witness + valid rev-2 live graph,
  // injecting ESTALE (and every other transient OS/FS code) on 2 opens of live graph.
  for (const errCode of transientCodes) {
    const fx = makeFixture(t, `dsh-r13-3-${errCode.toLowerCase()}-`)
    const store = new TrackedGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    const doc1 = store.compareAndSwap(0, () => ({ revision: 1, label: 'rev-1' }))
    const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'dynamic-context.json')
    const witnessFile = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding, 'witness.json')
    const rev1WitnessRaw = fs.readFileSync(witnessFile, 'utf8')
    const rev1WitnessChecksum = JSON.parse(rev1WitnessRaw).checksum

    const doc2 = store.compareAndSwap(1, () => ({ revision: 2, label: 'rev-2-authoritative' }))
    // Plant stale sealed rev-1 witness while live graph remains valid rev 2
    fs.writeFileSync(witnessFile, rev1WitnessRaw, { mode: 0o600 })

    const liveGraphFile = path.join(fx.directory, 'dynamic-context.json')
    const baselinePlan = store.recoveryPlan()
    assert.equal(baselinePlan.canRestore, false, `${errCode}: healthy rev-2 must refuse downgrade`)

    // Inject transient error on the next 2 opens of liveGraphFile (exact counterexample!)
    const origOpen = fs.openSync
    let failRemaining = 2
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (failRemaining > 0 && path.resolve(String(p)) === liveGraphFile) {
        failRemaining--
        throw Object.assign(new Error(`${errCode}: transient read failure on live graph`), { code: errCode })
      }
      return origOpen(p, flags, mode)
    })
    try {
      assert.throws(
        () => store.restore(rev1WitnessChecksum),
        { code: errCode },
        `${errCode}: restore() MUST propagate transient read error, never downgrade rev 2 -> rev 1`,
      )
      // Also verify inspect() propagates transient errors rather than reporting INVALID_AFTER_COMMIT
      failRemaining = 1
      assert.throws(
        () => store.inspect(),
        { code: errCode },
        `${errCode}: inspect() MUST propagate transient read error`,
      )
      // Witness read transient error MUST also propagate rather than reporting WITNESS_INVALID
      const origOpen2 = origOpen
      openSpy.mock.restore()
      const witSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
        if (path.resolve(String(p)) === witnessFile) {
          throw Object.assign(new Error(`${errCode}: transient witness open`), { code: errCode })
        }
        return origOpen2(p, flags, mode)
      })
      try {
        assert.throws(
          () => store.inspect(),
          { code: errCode },
          `${errCode}: witness open error MUST propagate, never report WITNESS_INVALID`,
        )
      } finally {
        witSpy.mock.restore()
      }
    } finally {
      openSpy.mock.restore()
    }

    // Live graph MUST still be rev 2 (never downgraded to rev 1!)
    assert.deepEqual(JSON.parse(fs.readFileSync(liveGraphFile, 'utf8')), doc2)
    assert.notDeepEqual(JSON.parse(fs.readFileSync(liveGraphFile, 'utf8')), doc1)
    assert.equal(store.recoveryPlan().canRestore, false)
  }

  // Part B: Deterministic corruption (SyntaxError, zero-byte truncation, invalid schema)
  // AND deterministic missing (ENOENT) still classify cleanly as damaged/missing and restore!
  {
    const fx = makeFixture(t, 'dsh-r13-3-deterministic-')
    const store = new TrackedGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    const doc1 = store.compareAndSwap(0, () => ({ revision: 1, label: 'rev-1' }))
    const liveGraphFile = path.join(fx.directory, 'dynamic-context.json')

    // 1. Corrupt JSON (SyntaxError) -> INVALID_AFTER_COMMIT -> restore succeeds
    fs.writeFileSync(liveGraphFile, '{corrupt json', { mode: 0o600 })
    let plan = store.recoveryPlan()
    assert.equal(plan.state, 'INVALID_AFTER_COMMIT')
    assert.equal(plan.canRestore, true)
    assert.equal(store.restore(plan.expectedWitnessChecksum).restored, true)
    assert.deepEqual(store.read(), doc1)

    // 2. Zero-byte truncation (INVALID_STORE_FILE) -> INVALID_AFTER_COMMIT -> restore succeeds
    fs.writeFileSync(liveGraphFile, '', { mode: 0o600 })
    plan = store.recoveryPlan()
    assert.equal(plan.state, 'INVALID_AFTER_COMMIT')
    assert.equal(plan.canRestore, true)
    assert.equal(store.restore(plan.expectedWitnessChecksum).restored, true)
    assert.deepEqual(store.read(), doc1)

    // 3. Invalid schema (custom validator error) -> INVALID_AFTER_COMMIT -> restore succeeds
    fs.writeFileSync(liveGraphFile, JSON.stringify({ revision: 'bad' }) + '\n', { mode: 0o600 })
    plan = store.recoveryPlan()
    assert.equal(plan.state, 'INVALID_AFTER_COMMIT')
    assert.equal(plan.canRestore, true)
    assert.equal(store.restore(plan.expectedWitnessChecksum).restored, true)
    assert.deepEqual(store.read(), doc1)

    // 4. Deterministic missing (ENOENT) -> BOTH_GRAPHS_LOST -> restore succeeds
    fs.unlinkSync(liveGraphFile)
    plan = store.recoveryPlan()
    assert.equal(plan.state, 'BOTH_GRAPHS_LOST')
    assert.equal(plan.canRestore, true)
    assert.equal(store.restore(plan.expectedWitnessChecksum).restored, true)
    assert.deepEqual(store.read(), doc1)
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R13 #4 (P1)]
//    Unrelated blob write MUST NEVER delete pre-existing user files whose
//    directory resembles a pin directory (.blobs-tx-pins-notes/summary.txt) OR
//    any UUID-shaped pin directory containing unexpected non-pin children.
// ---------------------------------------------------------------------------
test('DSH R13 #4: blob sweeper only removes strict UUID pin dirs containing exclusively regular pin-<digits> files and preserves .blobs-tx-pins-notes/summary.txt', t => {
  const fx = makeFixture(t, 'dsh-r13-4-pin-sweeper-')
  const store = new DshBlobStore({ directory: fx.directory })

  // 1. Exact R13 #4 counterexample: non-UUID `.blobs-tx-pins-notes/summary.txt`
  const userNotesDir = path.join(fx.directory, '.blobs-tx-pins-notes')
  const userNotesFile = path.join(userNotesDir, 'summary.txt')
  fs.mkdirSync(userNotesDir, { mode: 0o700 })
  fs.writeFileSync(userNotesFile, 'important-user-notes', { mode: 0o600 })

  // 2. UUID-shaped dir containing unexpected user file alongside valid `pin-1`
  const mixedUuidDir = path.join(fx.directory, '.blobs-tx-pins-11111111-1111-4111-8111-111111111111')
  fs.mkdirSync(mixedUuidDir, { mode: 0o700 })
  fs.writeFileSync(path.join(mixedUuidDir, 'pin-1'), 'pin-data', { mode: 0o600 })
  fs.writeFileSync(path.join(mixedUuidDir, 'summary.txt'), 'unexpected-child', { mode: 0o600 })

  // 3. UUID-shaped dir containing a subdirectory alongside `pin-1`
  const subdirUuidDir = path.join(fx.directory, '.blobs-tx-pins-22222222-2222-4222-8222-222222222222')
  fs.mkdirSync(path.join(subdirUuidDir, 'nested'), { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(subdirUuidDir, 'pin-1'), 'pin-data', { mode: 0o600 })

  // 4. UUID-shaped dir containing a symlink named `pin-1`
  const symUuidDir = path.join(fx.directory, '.blobs-tx-pins-33333333-3333-4333-8333-333333333333')
  const outsideTarget = path.join(fx.base, 'outside-target.txt')
  fs.writeFileSync(outsideTarget, 'do-not-touch', { mode: 0o600 })
  fs.mkdirSync(symUuidDir, { mode: 0o700 })
  fs.symlinkSync(outsideTarget, path.join(symUuidDir, 'pin-1'))

  // 5. Genuine stale UUID pin directory with strictly regular `pin-1` & `pin-2` files
  const genuineStaleDir = path.join(fx.directory, '.blobs-tx-pins-44444444-4444-4444-8444-444444444444')
  fs.mkdirSync(genuineStaleDir, { mode: 0o700 })
  fs.writeFileSync(path.join(genuineStaleDir, 'pin-1'), 'stale-pin-1', { mode: 0o600 })
  fs.writeFileSync(path.join(genuineStaleDir, 'pin-2'), 'stale-pin-2', { mode: 0o600 })

  // 6. Empty genuine stale UUID pin directory
  const emptyStaleDir = path.join(fx.directory, '.blobs-tx-pins-55555555-5555-4555-8555-555555555555')
  fs.mkdirSync(emptyStaleDir, { mode: 0o700 })

  // Non-UUID user dir MUST NOT be reserved; genuine UUID pin dir MUST remain reserved
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx-pins-notes/summary.txt'), false)
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx-pins-44444444-4444-4444-8444-444444444444/pin-1'), true)

  // Trigger sweeper via unrelated blob write
  store.writeBytes('fresh.txt', Buffer.from('hello-fresh'))

  // Verify user files & non-pure dirs are 100% intact (NOT a single child unlinked!)
  assert.equal(fs.readFileSync(userNotesFile, 'utf8'), 'important-user-notes')
  assert.equal(store.readText('.blobs-tx-pins-notes/summary.txt'), 'important-user-notes')
  assert.equal(fs.readFileSync(path.join(mixedUuidDir, 'pin-1'), 'utf8'), 'pin-data')
  assert.equal(fs.readFileSync(path.join(mixedUuidDir, 'summary.txt'), 'utf8'), 'unexpected-child')
  assert.equal(fs.readFileSync(path.join(subdirUuidDir, 'pin-1'), 'utf8'), 'pin-data')
  assert.equal(fs.existsSync(path.join(subdirUuidDir, 'nested')), true)
  assert.equal(fs.lstatSync(path.join(symUuidDir, 'pin-1')).isSymbolicLink(), true)
  assert.equal(fs.readFileSync(outsideTarget, 'utf8'), 'do-not-touch')

  // Verify genuine stale UUID pin dirs WERE cleanly swept
  assert.equal(fs.existsSync(genuineStaleDir), false, 'genuine stale UUID pin dir must be swept')
  assert.equal(fs.existsSync(emptyStaleDir), false, 'empty genuine stale UUID pin dir must be swept')

  // Verify real runtime pin creation uses strict RFC4122 UUID dir and pin-<digits> child
  const preservedNonPurePinDirs = new Set([
    path.basename(mixedUuidDir),
    path.basename(subdirUuidDir),
    path.basename(symUuidDir),
  ])
  const aPath = path.join(fx.directory, 'hl-a.txt')
  const bPath = path.join(fx.directory, 'hl-b.txt')
  fs.writeFileSync(aPath, 'HL-DATA', { mode: 0o600 })
  fs.linkSync(aPath, bPath)
  let observedPinDir = null
  let observedChildren = null
  store.tx(() => {
    store.writeBytes('hl-a.txt', Buffer.from('HL-NEXT'))
    const pinDirs = fs.readdirSync(fx.directory).filter(n => BLOBS_TX_PIN_DIR_RE.test(n) && !preservedNonPurePinDirs.has(n))
    assert.equal(pinDirs.length, 1)
    observedPinDir = pinDirs[0]
    observedChildren = fs.readdirSync(path.join(fx.directory, observedPinDir))
  })
  assert.match(observedPinDir, BLOBS_TX_PIN_DIR_RE)
  assert.ok(observedChildren.length >= 1 && observedChildren.every(n => /^pin-\d+$/.test(n)))
})

// ---------------------------------------------------------------------------
// 3. [DSH R13 #7 (P2) & Pi R10 #10 (P2)]
//    (a) Hard-link pin rollback MUST verify exact bytes (not just length!) via
//        O_NOFOLLOW fd so an outside in-place same-length overwrite (AAAA -> BBBB)
//        triggers rollback failure (AggregateError + ODD rollback_failed epoch).
//    (b) Post-commit pin cleanup EIO MUST NOT fail an already-committed tx or
//        poison `.blobs-tx.epoch`!
// ---------------------------------------------------------------------------
test('DSH R13 #7 & Pi R10 #10: hard-link pin rollback verifies exact bytes on in-place AAAA->BBBB mutation AND post-commit pin cleanup EIO does not fail committed tx', t => {
  // Part A [DSH R13 #7]: Outside writer updates shared hard-link inode in-place (AAAA -> BBBB, same length!)
  {
    const fx = makeFixture(t, 'dsh-r13-7-exact-bytes-')
    const outsideDir = path.join(fx.base, 'outside')
    fs.mkdirSync(outsideDir, { recursive: true, mode: 0o700 })
    const outsidePath = path.join(outsideDir, 'ext.txt')
    const insidePath = path.join(fx.directory, 'linked.txt')
    fs.writeFileSync(outsidePath, 'AAAA', { mode: 0o600 })
    fs.linkSync(outsidePath, insidePath)

    const store = new DshBlobStore({ directory: fx.directory })
    let caught = null
    try {
      store.tx(() => {
        store.writeBytes('linked.txt', Buffer.from('XXXX'))
        // Mutate the shared inode IN-PLACE with exact same byte length (4 bytes: AAAA -> BBBB)
        const fd = fs.openSync(outsidePath, 'r+')
        try {
          fs.writeSync(fd, Buffer.from('BBBB'), 0, 4, 0)
        } finally {
          fs.closeSync(fd)
        }
        throw new Error('abort-after-inplace-mutation')
      })
    } catch (err) {
      caught = err
    }

    assert.ok(caught instanceof AggregateError, 'in-place pin byte divergence MUST trigger rollback failure (AggregateError)')
    assert.ok(
      caught.errors.some(e => e?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION'),
      'rollback failure MUST include WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
    )
    const epoch = readBlobsTxEpoch(fx.directory)
    assert.equal(epoch.seq % 2, 1, 'epoch MUST remain ODD after in-place pin byte divergence')
    assert.equal(epoch.state, 'rollback_failed', 'epoch state MUST be rollback_failed')
    assert.notEqual(
      fs.readFileSync(insidePath, 'utf8'),
      'BBBB',
      'rollback MUST NOT silently restore tampered BBBB bytes into linked.txt under a clean epoch',
    )
    assert.throws(
      () => store.readBytes('linked.txt'),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    )
  }

  // Part B [Pi R10 #10]: Post-commit pin cleanup EIO MUST NOT fail committed tx or poison epoch!
  {
    const fx = makeFixture(t, 'dsh-r13-pir10-10-cleanup-eio-')
    const aPath = path.join(fx.directory, 'a.txt')
    const bPath = path.join(fx.directory, 'b.txt')
    fs.writeFileSync(aPath, 'ORIG-A', { mode: 0o600 })
    fs.linkSync(aPath, bPath)

    const store = new DshBlobStore({ directory: fx.directory })
    const origUnlink = fs.unlinkSync
    let injectedCleanupEio = false
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', target => {
      if (String(target).includes('.blobs-tx-pins-')) {
        injectedCleanupEio = true
        throw Object.assign(new Error('EIO: post-commit pin unlink failed'), { code: 'EIO' })
      }
      return origUnlink(target)
    })
    let txResult = null
    try {
      txResult = store.tx(() => {
        store.writeBytes('a.txt', Buffer.from('COMMITTED-V2'))
        return 'committed-ok'
      })
    } finally {
      unlinkSpy.mock.restore()
    }

    assert.equal(injectedCleanupEio, true, 'must have injected EIO on post-commit pin unlink')
    assert.equal(txResult, 'committed-ok', 'committed tx MUST succeed despite post-commit pin cleanup EIO')
    assert.equal(store.readText('a.txt'), 'COMMITTED-V2')
    const epoch = readBlobsTxEpoch(fx.directory)
    assert.equal(epoch.seq % 2, 0, 'epoch MUST be CLEAN EVEN after committed tx with pin cleanup EIO')
    assert.equal(epoch.state, null)
    const strandedPins = fs.readdirSync(fx.directory).filter(n => BLOBS_TX_PIN_DIR_RE.test(n))
    assert.equal(strandedPins.length, 1, 'stranded UUID pin dir remains until next clean-epoch write')

    // Next clean-epoch write MUST succeed AND automatically sweep the stale UUID pin dir
    store.writeBytes('after.txt', Buffer.from('OK-AFTER'))
    assert.equal(store.readText('after.txt'), 'OK-AFTER')
    assert.deepEqual(
      fs.readdirSync(fx.directory).filter(n => BLOBS_TX_PIN_DIR_RE.test(n)),
      [],
      'subsequent clean-epoch write must automatically sweep stranded UUID pin dir',
    )
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R13 #9 (P2)]
//    Call-level `admitRelease(release, { readOnly: true })` on a writable
//    files (or sqlite) adapter MUST fail with WORKFLOW_STORAGE_READ_ONLY and
//    NEVER freeze the release!
// ---------------------------------------------------------------------------
test('DSH R13 #9: call-level admitRelease(release, { readOnly: true }) on writable adapter never freezes release, and handle-level readOnly cannot be downgraded', async t => {
  const release = makeRelease('2.0.0')

  for (const storageFormat of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-r13-9-${storageFormat}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat,
    })
    try {
      assert.equal(adapter.hasFrozenRelease(), false)
      // Remove any initialization lock created during open so we verify admitRelease itself creates none
      fs.rmSync(path.join(fx.directory, '.workflow-open.lock'), { force: true })

      // Call-level { readOnly: true } without checkOnly MUST reject and NEVER freeze!
      assert.throws(
        () => adapter.admitRelease(release, { readOnly: true }),
        { code: 'WORKFLOW_STORAGE_READ_ONLY' },
        `${storageFormat}: call-level { readOnly: true } must not be clobbered by writable handle`,
      )
      assert.equal(adapter.hasFrozenRelease(), false, `${storageFormat}: release must NOT be frozen`)
      if (storageFormat === 'files') {
        assert.equal(fs.existsSync(path.join(fx.directory, '.workflow-storage-v1')), false)
        assert.equal(fs.existsSync(path.join(fx.directory, '.workflow-open.lock')), false)
      } else {
        assert.equal(adapter._storage.db.q('PRAGMA user_version').get().user_version, 1)
      }

      // Call-level { readOnly: true, checkOnly: true } succeeds without freezing
      adapter.admitRelease(release, { readOnly: true, checkOnly: true })
      assert.equal(adapter.hasFrozenRelease(), false)
    } finally {
      await adapter.close()
    }

    // Read-only adapter MUST still reject call-level { readOnly: false }!
    const roAdapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat,
      readOnly: true,
    })
    try {
      assert.throws(
        () => roAdapter.admitRelease(release, { readOnly: false }),
        { code: 'WORKFLOW_STORAGE_READ_ONLY' },
        `${storageFormat}: handle-level readOnly:true must never be weakened by call-level readOnly:false`,
      )
      assert.equal(roAdapter.hasFrozenRelease(), false)
    } finally {
      await roAdapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 5. [DSH R13 #10 (P2)]
//    SQLite path lookup (`workflowLocation`) MUST resolve a macOS Unicode NFD
//    alias (`Cafe\u0301`) to `note.txt` after establishing `(dev, ino)` equality
//    in BOTH explicit-handle AND registry branches (and ledger evidencePath / keyFromRef).
// ---------------------------------------------------------------------------
test('DSH R13 #10: workflowLocation resolves macOS NFD alias (Cafe\\u0301) with matching (dev, ino) in explicit-handle and registry branches without WORKFLOW_STORAGE_INVALID_KEY', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-r13-10-nfd-')))
  t.after(() => __ufWinSafeRm(base))
  const storageRoot = path.join(base, 'storage')
  const projectRoot = path.join(base, 'project')
  const nfcDir = path.join(storageRoot, 'Caf\u00e9') // NFC
  const nfdDir = path.join(storageRoot, 'Cafe\u0301') // NFD
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(nfcDir, { recursive: true, mode: 0o700 })

  const adapter = createDshStorageAdapter({
    projectRoot,
    storageRoot,
    directory: nfcDir,
    storageFormat: 'sqlite',
    platform: 'darwin',
  })
  try {
    adapter.blobs.writeBytes('note.txt', Buffer.from('nfc-nfd-match'))
    const nfcNote = path.join(nfcDir, 'note.txt')
    const nfdNote = path.join(nfdDir, 'note.txt')

    // Simulate macOS APFS/HFS+ where NFD `Cafe\u0301` resolves to the EXACT SAME (dev, ino) as NFC `Caf\u00e9`
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const mapNfdToNfc = p => {
      const s = String(p)
      if (s === nfdDir) return nfcDir
      if (s.startsWith(nfdDir + path.sep)) return nfcDir + s.slice(nfdDir.length)
      return p
    }
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapNfdToNfc(p), opts))
    const statSpy = t.mock.method(fs, 'statSync', (p, opts) => origStat(mapNfdToNfc(p), opts))
    try {
      // 1. Explicit-handle branch: NFC and NFD both resolve to `note.txt`!
      const expNfc = workflowLocation(nfcNote, { db: adapter._storage.db, platform: 'darwin' })
      const expNfd = workflowLocation(nfdNote, { db: adapter._storage.db, platform: 'darwin' })
      assert.equal(expNfc?.name, 'note.txt')
      assert.equal(expNfd?.name, 'note.txt', 'explicit-handle branch must resolve NFD alias to note.txt')
      assert.equal(expNfd?.db, adapter._storage.db)

      // 2. Registry branch: NFC and NFD both resolve to `note.txt`!
      const regNfc = workflowLocation(nfcNote, { platform: 'darwin' })
      const regNfd = workflowLocation(nfdNote, { platform: 'darwin' })
      assert.equal(regNfc?.name, 'note.txt')
      assert.equal(regNfd?.name, 'note.txt', 'registry branch must resolve NFD alias to note.txt')
      assert.equal(regNfd?.db, adapter._storage.db)

      // 3. DshBlobStore.keyFromRef with NFD alias resolves cleanly to `note.txt`!
      assert.equal(adapter.blobs.keyFromRef(nfdNote), 'note.txt')
    } finally {
      lstatSpy.mock.restore()
      statSpy.mock.restore()
    }

    // Control: symlinked ancestor directory pointing to storageRoot MUST still throw WORKFLOW_STORAGE_UNSAFE_FILE!
    const symAlias = path.join(base, 'sym-storage')
    fs.symlinkSync(storageRoot, symAlias)
    assert.throws(
      () => workflowLocation(path.join(symAlias, 'Caf\u00e9', 'note.txt'), { db: adapter._storage.db }),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 6A. [Pi R10 #1 (P1) proactive cross-pollination]
//     Read-only files-mode DshBlobStore / adapter opened on an unstamped dir
//     MUST NEVER consult global SQLite registry (hasStored/namesStored/statStored/
//     readStored/workflowLocation), so a later writable SQLite writer can never
//     leak uncommitted (or committed) SQLite writes into the files handle!
// ---------------------------------------------------------------------------
test('Pi R10 #1: read-only files-mode DshBlobStore and adapter never fall back to global SQLite registry or leak uncommitted SQLite writes', async t => {
  const fx = makeFixture(t, 'dsh-r13-pir10-1-ro-files-iso-')
  fs.writeFileSync(path.join(fx.directory, 'disk.txt'), 'from-disk', { mode: 0o600 })

  // 1. Open read-only adapter AND direct read-only DshBlobStore on unstamped dir (files mode!)
  const roAdapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'auto',
    readOnly: true,
  })
  assert.equal(roAdapter._storage, null, 'unstamped dir readOnly open must bind files mode')
  const roDirect = new DshBlobStore({ directory: fx.directory, readOnly: true })

  // 2. Now open a writable SQLite adapter on the same directory (registers in global instances)
  const rwSql = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    // Inside an UNCOMMITTED SQLite tx, read-only files handles MUST NOT see uncommitted writes!
    assert.throws(() => {
      rwSql.blobs.tx(() => {
        rwSql.blobs.writeBytes('uncommitted.txt', Buffer.from('SECRET-UNCOMMITTED'))
        assert.equal(rwSql.blobs.readText('uncommitted.txt'), 'SECRET-UNCOMMITTED')

        for (const handle of [roAdapter.blobs, roDirect]) {
          assert.equal(handle.exists('uncommitted.txt'), false)
          assert.equal(handle.stat('uncommitted.txt'), null)
          assert.equal(handle.list('').includes('uncommitted.txt'), false)
          assert.throws(() => handle.readBytes('uncommitted.txt'), { code: 'ENOENT' })
          assert.throws(() => handle.readRange('uncommitted.txt', 0, 6), { code: 'ENOENT' })
          assert.equal(handle.readText('disk.txt'), 'from-disk')
        }
        assert.throws(
          () => roAdapter.evidence.readText('ledger', { kind: 'artifact', ref: 'uncommitted.txt' }),
          { code: 'ENOENT' },
        )
        throw new Error('abort-sql-tx')
      })
    }, /abort-sql-tx/)

    // Even after a committed SQLite write, files-mode readOnly handles stay strictly in files mode
    rwSql.blobs.writeBytes('sql-only.txt', Buffer.from('COMMITTED-SQL'))
    assert.equal(roAdapter.blobs.exists('sql-only.txt'), false)
    assert.equal(roDirect.exists('sql-only.txt'), false)
    assert.throws(() => roAdapter.blobs.readBytes('sql-only.txt'), { code: 'ENOENT' })
    assert.throws(() => roDirect.readBytes('sql-only.txt'), { code: 'ENOENT' })
    assert.throws(
      () => roAdapter.evidence.readText('ledger', { kind: 'artifact', ref: 'sql-only.txt' }),
      { code: 'ENOENT' },
    )
  } finally {
    await rwSql.close()
    await roAdapter.close()
  }
})

// ---------------------------------------------------------------------------
// 6B. [Pi R10 #2 (P1) proactive cross-pollination]
//     In files-mode TrackedGraphStore.inspect() AND recoveryPlan(), check
//     assertBlobsTxEpochClean() FIRST BEFORE any witness mutation (scope.json
//     or PREPARED -> COMMITTED), failing closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
//     while keeping same-thread reentrant read exemption intact for compareAndSwapPrepared!
// ---------------------------------------------------------------------------
test('Pi R10 #2: files-mode TrackedGraphStore.inspect() and recoveryPlan() fail closed on stranded odd epoch BEFORE mutating scope.json or promoting PREPARED witness', t => {
  // Part A: Stranded odd epoch prevents scope.json backfill on inspect() and recoveryPlan()
  for (const epochRecord of [
    { seq: 3, txId: 'stranded-odd-plain' },
    { seq: 5, state: 'rollback_failed', txId: 'stranded-odd-rbf' },
  ]) {
    const fx = makeFixture(t, `dsh-r13-pir10-2a-${epochRecord.seq}-`)
    const store = new TrackedGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    store.compareAndSwap(0, () => ({ revision: 1, label: 'v1' }))
    const cachedInspBeforeOdd = store.inspect()

    const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'dynamic-context.json')
    const witnessDir = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding)
    const scopePath = path.join(witnessDir, 'scope.json')
    fs.rmSync(scopePath, { force: true })
    assert.equal(fs.existsSync(scopePath), false)

    fs.writeFileSync(
      path.join(fx.directory, BLOBS_TX_EPOCH_FILE),
      JSON.stringify(epochRecord) + '\n',
      { mode: 0o600 },
    )

    assert.throws(() => store.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.equal(fs.existsSync(scopePath), false, 'inspect() on odd epoch must NOT write scope.json')

    assert.throws(() => store.recoveryPlan(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => store.recoveryPlan(cachedInspBeforeOdd), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.equal(fs.existsSync(scopePath), false, 'recoveryPlan() on odd epoch must NOT write scope.json')

    // Reopening a fresh writable TrackedGraphStore on stranded odd epoch ALSO must NOT write scope.json
    const reopened = new TrackedGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    assert.equal(fs.existsSync(scopePath), false, 'reopening on odd epoch must NOT backfill scope.json')
    assert.throws(() => reopened.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => reopened.recoveryPlan(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  }

  // Part B: PREPARED witness matching live rev-2 graph + stranded odd epoch -> ZERO PREPARED->COMMITTED promotion!
  {
    const fx = makeFixture(t, 'dsh-r13-pir10-2b-prepared-')
    const store = new TrackedGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    const doc1 = store.compareAndSwap(0, () => ({ revision: 1, label: 'v1' }))
    const doc2 = { revision: 2, label: 'v2-prepared' }
    const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'dynamic-context.json')
    const witnessDir = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding)
    const witnessFile = path.join(witnessDir, 'witness.json')
    const scopePath = path.join(witnessDir, 'scope.json')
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
    fs.rmSync(scopePath, { force: true })
    const rawWitnessBefore = fs.readFileSync(witnessFile, 'utf8')

    fs.writeFileSync(
      path.join(fx.directory, BLOBS_TX_EPOCH_FILE),
      JSON.stringify({ seq: 7, state: 'rollback_failed', txId: 'pir10-2b' }) + '\n',
      { mode: 0o600 },
    )

    assert.throws(() => store.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => store.recoveryPlan(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.equal(fs.readFileSync(witnessFile, 'utf8'), rawWitnessBefore, 'PREPARED witness must NOT be promoted on odd epoch')
    assert.equal(fs.existsSync(scopePath), false)
  }

  // Part C: Same-thread reentrant read exemption in compareAndSwapPrepared stays intact!
  {
    const fx = makeFixture(t, 'dsh-r13-pir10-2c-reentrant-')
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
      let sawInsidePrepare = null
      const doc1 = ledger.compareAndSwapPrepared(
        0,
        () => ({ revision: 1, label: 'v1' }),
        () => {
          sawInsidePrepare = ledger.inspect().presence.state
          assert.equal(adapter.blobs.exists('nonexistent.txt'), false)
        },
      )
      assert.equal(sawInsidePrepare, 'NEVER_CREATED')
      assert.deepEqual(ledger.read(), doc1)
    } finally {
      adapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 6C. [Pi R10 #3 (P1) proactive cross-pollination]
//     On POSIX, evidence.verify(), evidence.readText(), and files-mode blobs
//     MUST select the EXACT SAME file for paths containing literal `\`
//     (e.g., `finance\weekly/total.txt` vs `finance/weekly/total.txt`).
// ---------------------------------------------------------------------------
test('Pi R10 #3: POSIX evidence.verify(), evidence.readText(), and files-mode blobs agree on literal backslash path finance\\weekly/total.txt', async t => {
  if (process.platform === 'win32') return

  // Part A: Files mode (ledger + workspace scopes)
  {
    const fx = makeFixture(t, 'dsh-r13-pir10-3-files-')
    for (const root of [fx.directory, fx.projectRoot]) {
      fs.mkdirSync(path.join(root, 'finance\\weekly'), { recursive: true, mode: 0o700 })
      fs.mkdirSync(path.join(root, 'finance', 'weekly'), { recursive: true, mode: 0o700 })
      fs.writeFileSync(path.join(root, 'finance\\weekly', 'total.txt'), 'BACKSLASH-TOTAL', { mode: 0o600 })
      fs.writeFileSync(path.join(root, 'finance', 'weekly', 'total.txt'), 'SLASH-TOTAL', { mode: 0o600 })
    }
    const shaBs = sha256('BACKSLASH-TOTAL')
    const shaSl = sha256('SLASH-TOTAL')

    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    try {
      for (const scope of ['ledger', 'workspace']) {
        const refBs = { kind: 'artifact', ref: 'finance\\weekly/total.txt', sha256: shaBs }
        const refSl = { kind: 'artifact', ref: 'finance/weekly/total.txt', sha256: shaSl }

        const verifiedBs = adapter.evidence.verify(scope, refBs)
        const textBs = adapter.evidence.readText(scope, refBs)
        assert.equal(verifiedBs.sha256, shaBs, `${scope}: verify must hash finance\\weekly/total.txt`)
        assert.equal(textBs, 'BACKSLASH-TOTAL', `${scope}: readText must read finance\\weekly/total.txt`)
        assert.equal(sha256(textBs), verifiedBs.sha256, `${scope}: verify and readText MUST select identical file`)

        const verifiedSl = adapter.evidence.verify(scope, refSl)
        const textSl = adapter.evidence.readText(scope, refSl)
        assert.equal(verifiedSl.sha256, shaSl)
        assert.equal(textSl, 'SLASH-TOTAL')
        assert.equal(adapter.evidence.same(scope, refBs, refSl), false)
      }

      // Files-mode DshBlobStore MUST also preserve POSIX literal `\` without collapsing to `/`!
      assert.equal(adapter.blobs.readText('finance\\weekly/total.txt'), 'BACKSLASH-TOTAL')
      assert.equal(adapter.blobs.readText('finance/weekly/total.txt'), 'SLASH-TOTAL')
      assert.equal(
        adapter.blobs.refFor('finance\\weekly/total.txt'),
        path.join(fx.directory, 'finance\\weekly', 'total.txt'),
      )
      assert.equal(
        adapter.blobs.keyFromRef(path.join(fx.directory, 'finance\\weekly', 'total.txt')),
        'finance\\weekly/total.txt',
      )
      adapter.blobs.writeBytes('finance\\weekly/new.txt', Buffer.from('NEW-BS'))
      assert.equal(fs.readFileSync(path.join(fx.directory, 'finance\\weekly', 'new.txt'), 'utf8'), 'NEW-BS')
      assert.equal(fs.existsSync(path.join(fx.directory, 'finance', 'weekly', 'new.txt')), false)
    } finally {
      await adapter.close()
    }
  }

  // Part B: SQLite mode — evidence.verify() and evidence.readText() agree on the exact same content!
  {
    const fx = makeFixture(t, 'dsh-r13-pir10-3-sqlite-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
    })
    try {
      fs.mkdirSync(path.join(fx.directory, 'finance\\weekly'), { recursive: true, mode: 0o700 })
      fs.writeFileSync(path.join(fx.directory, 'finance\\weekly', 'total.txt'), 'DISK-BS', { mode: 0o600 })
      const refBs = { kind: 'artifact', ref: 'finance\\weekly/total.txt', sha256: sha256('DISK-BS') }
      const v1 = adapter.evidence.verify('ledger', refBs)
      const t1 = adapter.evidence.readText('ledger', refBs)
      assert.equal(t1, 'DISK-BS')
      assert.equal(sha256(t1), v1.sha256)
    } finally {
      await adapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 6D. [Pi R10 #4 (P2) proactive cross-pollination]
//     openPrivateDatabase(..., { readOnly: true }) MUST open read-only with
//     PRAGMA query_only=ON, never create an absent DB, and reject write DDL.
// ---------------------------------------------------------------------------
test('Pi R10 #4: openPrivateDatabase(..., { readOnly: true }) refuses to create absent DB, sets query_only=ON, and rejects writes', t => {
  const fx = makeFixture(t, 'dsh-r13-pir10-4-private-ro-')
  const absentFile = path.join(fx.directory, 'absent.sqlite')

  assert.throws(
    () => openPrivateDatabase(absentFile, { readOnly: true }),
    { code: 'ENOENT' },
  )
  assert.equal(fs.existsSync(absentFile), false, 'readOnly openPrivateDatabase MUST NOT create absent DB')

  // Create a real private DB and write a row
  const dbFile = path.join(fx.directory, 'real.sqlite')
  const rw = openPrivateDatabase(dbFile)
  try {
    rw.exec('CREATE TABLE items(id INTEGER PRIMARY KEY, val TEXT); INSERT INTO items VALUES (1, \'ok\');')
  } finally {
    rw.close()
  }

  // Open read-only via openPrivateDatabase(..., { readOnly: true })
  const ro = openPrivateDatabase(dbFile, { readOnly: true })
  try {
    assert.equal(ro.prepare('PRAGMA query_only').get().query_only, 1)
    assert.equal(ro.prepare('SELECT val FROM items WHERE id=1').get().val, 'ok')
    assert.throws(() => ro.exec('CREATE TABLE bad(x INT)'))
    assert.throws(() => ro.exec("INSERT INTO items VALUES (2, 'nope')"))
  } finally {
    ro.close()
  }

  // Hard-linked file (nlink > 1) MUST still be rejected on readOnly open
  const hardLink = path.join(fx.directory, 'hardlink.sqlite')
  fs.linkSync(dbFile, hardLink)
  assert.throws(
    () => openPrivateDatabase(dbFile, { readOnly: true }),
    { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
  )
})

// ---------------------------------------------------------------------------
// 6E. [Pi R10 #5 (P2) proactive cross-pollination]
//     Windows case-sensitive sibling directories (Jobs vs jobs) MUST be
//     rejected by openWorkflowStorage checkDir, FileGraphStore, and keyFromRef.
// ---------------------------------------------------------------------------
test('Pi R10 #5: workflow-io checkDir, FileGraphStore, and DshBlobStore.keyFromRef reject Windows case-sensitive sibling admission (Jobs vs jobs)', t => {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-r13-pir10-5-cs-')))
  t.after(() => __ufWinSafeRm(base))
  const upperRoot = path.join(base, 'Jobs')
  const lowerRoot = path.join(base, 'jobs')
  const lowerRun = path.join(lowerRoot, 'run')
  fs.mkdirSync(upperRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(lowerRoot, { recursive: true, mode: 0o700 })
  const stUpper = fs.statSync(upperRoot, { bigint: true })
  const stLower = fs.statSync(lowerRoot, { bigint: true })
  if (stUpper.dev === stLower.dev && stUpper.ino === stLower.ino) {
    t.skip('host temp filesystem is case-insensitive; cannot create physically distinct Jobs vs jobs siblings')
    return
  }
  fs.mkdirSync(lowerRun, { recursive: true, mode: 0o700 })

  // 1. openWorkflowStorage (checkDir) MUST reject lowerRoot/run under upperRoot on win32!
  assert.throws(
    () => openWorkflowStorage({
      projectRoot: upperRoot,
      storageRoot: upperRoot,
      directory: lowerRun,
      storageFormat: 'files',
      platform: 'win32',
    }),
    { code: 'STORE_OUTSIDE_PROJECT' },
  )
  assert.equal(fs.existsSync(path.join(upperRoot, 'run')), false, 'must NOT create Jobs/run on rejected sibling')

  // 2. FileGraphStore MUST reject lowerRoot/run under upperRoot on win32!
  assert.throws(
    () => new FileGraphStore({
      projectRoot: upperRoot,
      directory: lowerRun,
      platform: 'win32',
    }),
    { code: 'STORE_OUTSIDE_PROJECT' },
  )

  // 3. DshBlobStore.keyFromRef MUST reject jobs/note.txt on a Jobs store on win32!
  const upperBlobs = new DshBlobStore({ directory: upperRoot, platform: 'win32' })
  assert.equal(upperBlobs.keyFromRef(path.join(lowerRoot, 'note.txt')), null)
  assert.equal(upperBlobs.keyFromRef(path.join(upperRoot, 'note.txt')), 'note.txt')
})

// ---------------------------------------------------------------------------
// 6F. [Pi R10 #15 (P2) proactive cross-pollination]
//     SqliteFlowJournalStore.close() and WorkflowDatabase.close() checkpoint
//     WAL and switch `PRAGMA journal_mode = DELETE`, so subsequent readOnly:true
//     (`mode=ro`) reads in a writable dir create ZERO `-wal`/`-shm` sidecars!
// ---------------------------------------------------------------------------
test('Pi R10 #15: clean close switches standalone journal and WorkflowDatabase to DELETE mode so subsequent readOnly reads create ZERO -wal/-shm sidecars', async t => {
  const dbHeaderJournalVersion = filePath => {
    const fd = fs.openSync(filePath, 'r')
    try {
      const hdr = Buffer.alloc(20)
      fs.readSync(fd, hdr, 0, 20, 0)
      return [hdr[18], hdr[19]]
    } finally {
      fs.closeSync(fd)
    }
  }

  // Part A: Standalone SqliteFlowJournalStore (files mode)
  {
    const fx = makeFixture(t, 'dsh-r13-pir10-15-journal-')
    const journalFile = path.join(fx.directory, 'flow-journal.sqlite')
    const rw = new SqliteFlowJournalStore({ directory: fx.directory })
    rw.appendEvent('ev-1', 'scope-a', 'note', { msg: 'wal-flush-check' })
    rw.close()

    assert.deepEqual(dbHeaderJournalVersion(journalFile), [1, 1], 'closed journal DB header must be rollback mode [1,1]')
    assert.equal(fs.existsSync(journalFile + '-wal'), false, 'no -wal after clean close')
    assert.equal(fs.existsSync(journalFile + '-shm'), false, 'no -shm after clean close')

    const ro = new SqliteFlowJournalStore({ directory: fx.directory, readOnly: true })
    try {
      const queried = ro.queryEntries('event', ['scope-a'])
      assert.equal(queried.rows.length, 1)
      assert.equal(queried.rows[0].value.msg, 'wal-flush-check')
      assert.equal(fs.existsSync(journalFile + '-wal'), false, 'readOnly read MUST create ZERO -wal sidecar')
      assert.equal(fs.existsSync(journalFile + '-shm'), false, 'readOnly read MUST create ZERO -shm sidecar')
      assert.equal(fs.existsSync(journalFile + '-journal'), false, 'readOnly read MUST create ZERO -journal sidecar')
    } finally {
      ro.close()
    }
    assert.equal(fs.existsSync(journalFile + '-wal'), false)
    assert.equal(fs.existsSync(journalFile + '-shm'), false)
  }

  // Part B: SQLite WorkflowDatabase / createDshStorageAdapter
  {
    const fx = makeFixture(t, 'dsh-r13-pir10-15-sqlite-')
    const dbFile = path.join(fx.directory, 'workflow.sqlite')
    const rw = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
    })
    rw.blobs.writeBytes('hello.txt', Buffer.from('wal-delete-check'))
    const j = rw.openJournal()
    j.appendEvent('ev-sql-1', 'scope-b', 'note', { ok: true })
    j.close()
    await rw.close()

    assert.deepEqual(dbHeaderJournalVersion(dbFile), [1, 1], 'closed workflow.sqlite header must be rollback mode [1,1]')
    assert.equal(fs.existsSync(dbFile + '-wal'), false, 'no workflow.sqlite-wal after clean close')
    assert.equal(fs.existsSync(dbFile + '-shm'), false, 'no workflow.sqlite-shm after clean close')

    const ro = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      readOnly: true,
    })
    try {
      assert.equal(ro.blobs.readText('hello.txt'), 'wal-delete-check')
      const roJ = ro.openJournal()
      assert.equal(roJ.queryEntries('event', ['scope-b']).rows.length, 1)
      roJ.close()
      assert.equal(fs.existsSync(dbFile + '-wal'), false, 'readOnly SQLite adapter MUST create ZERO -wal sidecar')
      assert.equal(fs.existsSync(dbFile + '-shm'), false, 'readOnly SQLite adapter MUST create ZERO -shm sidecar')
      assert.equal(fs.existsSync(dbFile + '-journal'), false, 'readOnly SQLite adapter MUST create ZERO -journal sidecar')
    } finally {
      await ro.close()
    }
  }

  // Part C: Concurrent open reader does not cause writer close() to throw or stall!
  {
    const fx = makeFixture(t, 'dsh-r13-pir10-15-concurrent-')
    const journalFile = path.join(fx.directory, 'flow-journal.sqlite')
    const rw = new SqliteFlowJournalStore({ directory: fx.directory })
    rw.appendEvent('ev-c1', 'scope-c', 'note', { ok: 1 })
    const concurrentReader = new DatabaseSync(journalFile, { readOnly: true })
    try {
      concurrentReader.prepare('BEGIN').run()
      concurrentReader.prepare('SELECT COUNT(*) FROM flow_event').get()
      const t0 = Date.now()
      rw.close()
      const elapsed = Date.now() - t0
      assert.ok(elapsed < 1000, `close() must not stall on busy_timeout when another reader is open (took ${elapsed}ms)`)
    } finally {
      try { concurrentReader.prepare('ROLLBACK').run() } catch {}
      concurrentReader.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 7. [Pi R11 #7 (P1) proactive cross-pollination]
//    When seqlock retries in `#inspect()` exhaust due to a concurrently moving
//    `.blobs-tx.epoch`, THROW `WORKFLOW_STORAGE_BUSY` instead of returning a
//    torn `COMMIT_WITNESS_MISSING` (or `NEVER_CREATED` / `READY`) observation!
// ---------------------------------------------------------------------------
test('Pi R11 #7: #inspect() throws WORKFLOW_STORAGE_BUSY when seqlock retries exhaust on changing epoch instead of returning torn COMMIT_WITNESS_MISSING', t => {
  const fx = makeFixture(t, 'dsh-r13-pir11-7-seqlock-busy-')
  const storeRO = new TrackedGraphStore({
    projectRoot: fx.storageRoot,
    directory: fx.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    readOnly: true,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  // Seed a live graph WITHOUT witness while simulating a concurrent writer advancing
  // `.blobs-tx.epoch` on every live read (mid-read epoch movement on every attempt!)
  fs.writeFileSync(
    path.join(fx.directory, 'dynamic-context.json'),
    JSON.stringify({ revision: 1, label: 'torn-rev-1' }) + '\n',
    { mode: 0o600 },
  )
  let epochSeq = 0
  const epochPath = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)
  const origRead = storeRO.raw.read.bind(storeRO.raw)
  storeRO.raw.read = () => {
    epochSeq += 2
    fs.writeFileSync(epochPath, JSON.stringify({ seq: epochSeq, txId: `tx-${epochSeq}` }) + '\n', { mode: 0o600 })
    return origRead()
  }
  assert.throws(
    () => storeRO.inspect(),
    { code: 'WORKFLOW_STORAGE_BUSY' },
    'exhausted epoch retries MUST throw WORKFLOW_STORAGE_BUSY, never return torn COMMIT_WITNESS_MISSING',
  )
  assert.ok(epochSeq >= 10, 'must retry across MAX_INSPECT_ATTEMPTS before failing with WORKFLOW_STORAGE_BUSY')
})

// ---------------------------------------------------------------------------
// 8. [Pi R11 #8 (P2) proactive cross-pollination]
//    FileGraphStore({ readOnly: true }) and read-only adapter tolerate absent
//    projectRoot & directory (verifying deepest existing ancestor is a real
//    non-symlink dir) and inspect NEVER_CREATED with ZERO disk writes!
// ---------------------------------------------------------------------------
test('Pi R11 #8: read-only FileGraphStore, TrackedGraphStore, and storage adapter tolerate absent projectRoot/directory and inspect NEVER_CREATED with zero writes', async t => {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-r13-pir11-8-absent-')))
  t.after(() => __ufWinSafeRm(base))

  const absentStorageRoot = path.join(base, 'uncreated-storage', 'nested')
  const absentDir = path.join(absentStorageRoot, 'wf-1')
  const absentProjectRoot = path.join(base, 'uncreated-project')

  // 1. Direct FileGraphStore({ readOnly: true }) on absent projectRoot + directory
  const fgs = new FileGraphStore({
    projectRoot: absentStorageRoot,
    directory: absentDir,
    fileName: 'dynamic-context.json',
    readOnly: true,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  assert.equal(fgs.read(), null)
  assert.equal(fs.existsSync(path.join(base, 'uncreated-storage')), false, 'must create zero dirs')

  // 2. TrackedGraphStore({ readOnly: true }) inspects NEVER_CREATED cleanly
  const tracked = new TrackedGraphStore({
    projectRoot: absentStorageRoot,
    directory: absentDir,
    fileName: 'dynamic-context.json',
    codec: null,
    readOnly: true,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  assert.equal(tracked.inspect().presence.state, 'NEVER_CREATED')
  assert.equal(tracked.read(), null)
  assert.equal(fs.existsSync(path.join(base, 'uncreated-storage')), false)

  // 3. Full read-only storage adapter opens & inspects NEVER_CREATED with zero writes
  const roAdapter = createDshStorageAdapter({
    projectRoot: absentProjectRoot,
    storageRoot: absentStorageRoot,
    directory: absentDir,
    storageFormat: 'auto',
    readOnly: true,
  })
  try {
    const ledger = roAdapter.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED')
    assert.equal(ledger.read(), null)
    assert.equal(fs.existsSync(path.join(base, 'uncreated-storage')), false)
  } finally {
    await roAdapter.close()
  }

  // 4. Safety control: symlink ancestor under absent projectRoot MUST STILL reject!
  const realTarget = path.join(base, 'real-dir')
  const symAncestor = path.join(base, 'sym-dir')
  fs.mkdirSync(realTarget, { mode: 0o700 })
  fs.symlinkSync(realTarget, symAncestor)
  assert.throws(
    () => new FileGraphStore({
      projectRoot: path.join(symAncestor, 'missing-root'),
      directory: path.join(symAncestor, 'missing-root', 'wf'),
      readOnly: true,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    }),
    { code: 'INVALID_PROJECT_ROOT' },
  )
})

// ---------------------------------------------------------------------------
// 9. [Pi R11 #9 (P2) & Pi R11 #10 (P2) proactive cross-pollination]
//    - Darwin Unicode-normalizing segments normalize to NFC in storePathKey /
//      storageBinding AND `.workflow-format-v1` accepts (dev, ino)-verified
//      Darwin NFC/NFD alternate bindings while rejecting foreign bindings!
//    - DshBlobStore.keyFromRef() routes through relativeWithin() (Darwin NFD
//      same-inode -> 'note.txt'; Windows CS sibling Jobs vs jobs -> null).
// ---------------------------------------------------------------------------
test('Pi R11 #9 & #10: Darwin NFC normalization in storePathKey/storageBinding, (dev,ino)-verified .workflow-format-v1 bindings, and keyFromRef()', { skip: process.platform === 'win32' ? 'Requires POSIX path layout for Darwin path.posix normalization simulation (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-r13-pir11-10-darwin-')))
  t.after(() => __ufWinSafeRm(base))
  const storageRoot = path.join(base, 'storage')
  const projectRoot = path.join(base, 'project')
  const nfcDir = path.join(storageRoot, 'Caf\u00e9')
  const nfdDir = path.join(storageRoot, 'Cafe\u0301')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(nfcDir, { recursive: true, mode: 0o700 })

  // Simulate macOS APFS/HFS+ where NFD `Cafe\u0301` resolves to the exact same (dev, ino) as NFC `Caf\u00e9`
  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const mapNfdToNfc = p => {
    const s = String(p)
    if (s === nfdDir) return nfcDir
    if (s.startsWith(nfdDir + path.sep)) return nfcDir + s.slice(nfdDir.length)
    return p
  }
  const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapNfdToNfc(p), opts))
  const statSpy = t.mock.method(fs, 'statSync', (p, opts) => origStat(mapNfdToNfc(p), opts))
  try {
    // 1. storePathKey & storageBinding normalize Darwin Unicode-normalizing segments to NFC
    assert.equal(storePathKey(nfdDir, 'darwin'), nfcDir)
    assert.equal(storePathKey(nfcDir, 'darwin'), nfcDir)
    assert.equal(storageBinding(storageRoot, nfdDir, 'darwin'), storageBinding(storageRoot, nfcDir, 'darwin'))

    // 2. keyFromRef routes through relativeWithin -> Darwin NFD resolves cleanly to 'note.txt'
    const blobs = new DshBlobStore({ directory: nfcDir, platform: 'darwin' })
    assert.equal(blobs.keyFromRef(path.join(nfdDir, 'note.txt')), 'note.txt')

    // 3. `.workflow-format-v1` stamped with legacy NFD binding is accepted via (dev, ino)-verified alternate binding!
    const legacyNfdBinding = sha256(JSON.stringify([storageRoot, nfdDir]))
    fs.writeFileSync(
      path.join(nfcDir, WORKFLOW_FORMAT_FILE),
      JSON.stringify({ version: 1, format: 'files', binding: legacyNfdBinding }) + '\n',
      { mode: 0o600 },
    )
    const opened = openWorkflowStorage({
      projectRoot,
      storageRoot,
      directory: nfcDir,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly: true,
    })
    assert.equal(opened, null, 'verified Darwin NFD binding in .workflow-format-v1 must open cleanly in files mode')

    // 4. Foreign binding in `.workflow-format-v1` MUST be rejected with WORKFLOW_STORAGE_IDENTITY_MISMATCH!
    fs.writeFileSync(
      path.join(nfcDir, WORKFLOW_FORMAT_FILE),
      JSON.stringify({ version: 1, format: 'files', binding: sha256('foreign-dir') }) + '\n',
      { mode: 0o600 },
    )
    assert.throws(
      () => openWorkflowStorage({
        projectRoot,
        storageRoot,
        directory: nfcDir,
        storageFormat: 'files',
        platform: 'darwin',
        readOnly: true,
      }),
      { code: 'WORKFLOW_STORAGE_IDENTITY_MISMATCH' },
    )
  } finally {
    lstatSpy.mock.restore()
    statSpy.mock.restore()
  }

  // 5. Control: non-Unicode-normalizing dir where NFC and NFD are distinct inodes MUST NOT collapse!
  const distinctBase = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-r13-pir11-10-distinct-')))
  t.after(() => __ufWinSafeRm(distinctBase))
  const distNfc = path.join(distinctBase, 'Caf\u00e9')
  const distNfd = path.join(distinctBase, 'Cafe\u0301')
  fs.mkdirSync(distNfc, { mode: 0o700 })
  let apfsNormalized = false
  try {
    fs.mkdirSync(distNfd, { mode: 0o700 })
  } catch (err) {
    if (err?.code !== 'EEXIST') throw err
    apfsNormalized = true
  }
  if (apfsNormalized) {
    const distNfdBacking = path.join(distinctBase, 'Cafe-nfd-backing')
    fs.mkdirSync(distNfdBacking, { mode: 0o700 })
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(String(p) === distNfd ? distNfdBacking : p, opts))
    t.mock.method(fs, 'statSync', (p, opts) => origStat(String(p) === distNfd ? distNfdBacking : p, opts))
  }
  try {
    if (fs.lstatSync(distNfc, { bigint: true }).ino !== fs.lstatSync(distNfd, { bigint: true }).ino) {
      assert.notEqual(storePathKey(distNfc, 'darwin'), storePathKey(distNfd, 'darwin'))
    }
  } finally {
    if (apfsNormalized) t.mock.restoreAll()
  }
})

// ---------------------------------------------------------------------------
// 10. [Pi R11 #11 (P2) proactive cross-pollination]
//     Treat `\` as a path separator ONLY when `platform === 'win32'` inside
//     isReservedPhysicalStorageKey / isReservedLedgerKey, so valid POSIX single
//     basenames like `backups\weekly.txt` and `dynamic-context.json\notes.txt`
//     are NOT falsely rejected on POSIX!
// ---------------------------------------------------------------------------
test('Pi R11 #11: isReservedPhysicalStorageKey and DshBlobStore allow POSIX single basenames backups\\weekly.txt and dynamic-context.json\\notes.txt while rejecting them on win32', async t => {
  if (process.platform === 'win32') return

  assert.equal(isReservedPhysicalStorageKey('backups\\weekly.txt', 'linux'), false)
  assert.equal(isReservedPhysicalStorageKey('backups\\weekly.txt', 'darwin'), false)
  assert.equal(isReservedPhysicalStorageKey('backups\\weekly.txt', 'win32'), true)
  assert.equal(isReservedPhysicalStorageKey('backups/weekly.txt', 'linux'), true)

  assert.equal(isReservedPhysicalStorageKey('dynamic-context.json\\notes.txt', 'linux'), false)
  assert.equal(isReservedLedgerKey('/tmp/nonexistent-dir', 'dynamic-context.json\\notes.txt', 'linux'), false)
  assert.equal(isReservedLedgerKey('/tmp/nonexistent-dir', 'dynamic-context.json\\notes.txt', 'win32'), true)
  assert.equal(isReservedLedgerKey('/tmp/nonexistent-dir', 'dynamic-context.json/notes.txt', 'linux'), true)
  // Ledger fileName still rejects backslashes as unsafe ledger filename (R7 contract)
  assert.equal(isReservedLedgerFileName('sub\\ledger.json', 'linux'), true)

  // End-to-end files-mode adapter write/read/evidence on POSIX single basenames containing `\`
  const fx = makeFixture(t, 'dsh-r13-pir11-11-posix-bs-')
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'files',
  })
  try {
    for (const key of ['backups\\weekly.txt', 'dynamic-context.json\\notes.txt']) {
      const payload = `posix-literal-${key}`
      const written = adapter.blobs.writeBytes(key, Buffer.from(payload))
      assert.equal(adapter.blobs.exists(key), true)
      assert.equal(adapter.blobs.readText(key), payload)
      assert.equal(adapter.blobs.list('').includes(key), true)
      const verified = adapter.evidence.verify('ledger', { kind: 'artifact', ref: key, sha256: written.sha256 })
      assert.equal(verified.sha256, written.sha256)
      assert.equal(adapter.evidence.readText('ledger', { kind: 'artifact', ref: key }), payload)
    }
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 11. [Pi R12 #6 (P2) proactive cross-pollination]
//     Confirmed live writer (`other_owner` in same-process lock registry OR
//     `.blobs-tx.lock` held by a live process) exceeding wait budget in
//     `inspect()` MUST throw `WORKFLOW_STORAGE_BUSY` (NOT
//     `WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION`). ONLY throw
//     `WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION` when `state === 'rollback_failed'`
//     OR no live writer holds the lock!
// ---------------------------------------------------------------------------
test('Pi R12 #6: confirmed live writer (other_owner or live .blobs-tx.lock) throws WORKFLOW_STORAGE_BUSY while dead/missing writer or rollback_failed throws WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', t => {
  const fx = makeFixture(t, 'dsh-r13-pir12-6-live-writer-')
  fs.writeFileSync(path.join(fx.directory, 'note.txt'), 'live-writer-data', { mode: 0o600 })
  const storeRO = new TrackedGraphStore({
    projectRoot: fx.storageRoot,
    directory: fx.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    readOnly: true,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  const roBlobs = new DshBlobStore({ directory: fx.directory, readOnly: true, filesMode: true })
  const epochPath = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)
  const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')

  // Part A: Same-process `other_owner` registered in lock registry + odd non-rollback_failed epoch -> WORKFLOW_STORAGE_BUSY
  {
    fs.writeFileSync(epochPath, JSON.stringify({ seq: 1, txId: 'live-same-proc' }) + '\n', { mode: 0o600 })
    const otherOwner = Symbol('other_owner')
    const ownerKeys = blobsTxOwnerKeys(fx.directory)
    const entry = registerSameThreadBlobsTxOwner(ownerKeys, otherOwner, 'blob')
    try {
      assert.throws(() => storeRO.inspect(), { code: 'WORKFLOW_STORAGE_BUSY' })
      assert.throws(() => storeRO.recoveryPlan(), { code: 'WORKFLOW_STORAGE_BUSY' })

      // Even with other_owner registered, explicit `rollback_failed` MUST fail with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
      fs.writeFileSync(
        epochPath,
        JSON.stringify({ seq: 1, state: 'rollback_failed', txId: 'live-same-proc' }) + '\n',
        { mode: 0o600 },
      )
      assert.throws(() => storeRO.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    } finally {
      unregisterSameThreadBlobsTxOwner(ownerKeys, entry)
    }
  }

  // Part B: Live external writer holding `.blobs-tx.lock` + odd non-rollback_failed epoch -> WORKFLOW_STORAGE_BUSY
  {
    fs.writeFileSync(epochPath, JSON.stringify({ seq: 3, txId: 'live-lock-holder' }) + '\n', { mode: 0o600 })
    const lease = acquireBlobsTxLease(fx.directory)
    try {
      assert.equal(hasLiveBlobsTxWriter(fx.directory), true)
      assert.throws(() => storeRO.inspect(), { code: 'WORKFLOW_STORAGE_BUSY' })
      assert.throws(() => storeRO.recoveryPlan(), { code: 'WORKFLOW_STORAGE_BUSY' })
      assert.throws(() => roBlobs.readText('note.txt'), { code: 'WORKFLOW_STORAGE_BUSY' })

      // With `rollback_failed`, even a live lease MUST still fail with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
      fs.writeFileSync(
        epochPath,
        JSON.stringify({ seq: 3, state: 'rollback_failed', txId: 'live-lock-holder' }) + '\n',
        { mode: 0o600 },
      )
      assert.throws(() => storeRO.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
      assert.throws(() => roBlobs.readText('note.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    } finally {
      lease.release()
    }
  }

  // Part C: Stranded odd epoch with NO live writer (no owner file, dead PID, or aborted sentinel) -> WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
  {
    fs.writeFileSync(epochPath, JSON.stringify({ seq: 5, txId: 'stranded-crashed' }) + '\n', { mode: 0o600 })
    assert.equal(hasLiveBlobsTxWriter(fx.directory), false)
    assert.throws(() => storeRO.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => storeRO.recoveryPlan(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })

    // Dead PID (verify ESRCH) in `.blobs-tx.lock.owner` -> NOT a live writer!
    let deadPid = 99999999
    let foundDead = false
    for (let attempts = 0; attempts < 1000; attempts++) {
      try {
        process.kill(deadPid, 0)
        deadPid += 4
      } catch (err) {
        if (err?.code === 'ESRCH') { foundDead = true; break }
        if (err?.code === 'EPERM') { deadPid += 4; continue }
        throw err
      }
    }
    assert.equal(foundDead, true, 'must locate an unused dead PID returning ESRCH')
    fs.writeFileSync(
      ownerPath,
      JSON.stringify({ host: os.hostname(), pid: deadPid, token: '00000000-0000-4000-8000-000000000001' }),
      { mode: 0o600 },
    )
    assert.equal(hasLiveBlobsTxWriter(fx.directory), false)
    assert.throws(() => storeRO.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => storeRO.recoveryPlan(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })

    // Aborted sentinel with current live PID -> NOT a live writer!
    fs.writeFileSync(
      ownerPath,
      JSON.stringify({ host: os.hostname(), pid: process.pid, aborted: true, token: '00000000-0000-4000-8000-000000000002' }),
      { mode: 0o600 },
    )
    assert.equal(hasLiveBlobsTxWriter(fx.directory), false)
    assert.throws(() => storeRO.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    fs.unlinkSync(ownerPath)
  }
})

// ---------------------------------------------------------------------------
// 12. [Pi R12 #7 (P2) proactive cross-pollination]
//     Never-created Windows files store (`C:\Store\Missing`) MUST NOT fail
//     read-only inspection with `ELOOP`: absent paths under GetFileAttributesW
//     propagate `ENOENT` cleanly so read-only epoch reader returns absent/seq 0,
//     while an existing junction/reparse ancestor STILL fails closed with ELOOP!
// ---------------------------------------------------------------------------
test('Pi R12 #7: absent Windows directory maps ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND to ENOENT (never ELOOP) so readBlobsTxEpoch returns absent, while junction ancestor still throws ELOOP', () => {
  const attrsClean = new Map([
    ['c:\\', { bits: 0x16, win32: null }],
    ['c:\\store', { bits: 0x10, win32: null }],
    ['c:\\store\\missing', { bits: 0xffffffff, win32: 2 }], // ERROR_FILE_NOT_FOUND
    ['c:\\store\\missing\\deep', { bits: 0xffffffff, win32: 3 }], // ERROR_PATH_NOT_FOUND
    ['c:\\store\\notdir\\child', { bits: 0xffffffff, win32: 267 }], // ERROR_DIRECTORY
    ['c:\\store\\denied', { bits: 0xffffffff, win32: 5 }], // ERROR_ACCESS_DENIED
    ['c:\\store\\unknown', 0xffffffff], // bare INVALID_FILE_ATTRIBUTES without win32 -> fail-closed ELOOP
  ])
  const getAttributesClean = target => attrsClean.get(String(target).toLowerCase()) ?? { bits: 0xffffffff, win32: 3 }

  // 1. Direct assertNoReparse and assertDirectoryChain propagate ENOENT on missing Windows paths (NEVER ELOOP)
  assert.throws(
    () => assertNoReparse('C:\\Store\\Missing', { platform: 'win32', getAttributes: getAttributesClean }),
    { code: 'ENOENT' },
  )
  assert.throws(
    () => assertDirectoryChain('C:\\Store\\Missing', { platform: 'win32', getAttributes: getAttributesClean }),
    { code: 'ENOENT' },
  )
  assert.throws(
    () => assertDirectoryChain('C:\\Store\\Missing\\Deep', { platform: 'win32', getAttributes: getAttributesClean }),
    { code: 'ENOENT' },
  )
  assert.throws(
    () => assertNoReparse('C:\\Store\\NotDir\\Child', { platform: 'win32', getAttributes: getAttributesClean }),
    { code: 'ENOTDIR' },
  )
  assert.throws(
    () => assertNoReparse('C:\\Store\\Denied', { platform: 'win32', getAttributes: getAttributesClean }),
    { code: 'EACCES' },
  )
  assert.throws(
    () => assertNoReparse('C:\\Store\\Unknown', { platform: 'win32', getAttributes: getAttributesClean }),
    { code: 'ELOOP' },
  )

  // 2. openNoFollow propagates ENOENT and readBlobsTxEpoch returns clean absent { exists: false, seq: 0 }!
  assert.throws(
    () => openNoFollow('C:\\Store\\Missing\\.blobs-tx.epoch', fs.constants.O_RDONLY, 0o600, {
      platform: 'win32',
      getAttributes: getAttributesClean,
    }),
    { code: 'ENOENT' },
  )
  const epoch = readBlobsTxEpoch('C:\\Store\\Missing', {
    platform: 'win32',
    getAttributes: getAttributesClean,
  })
  assert.equal(epoch.exists, false)
  assert.equal(epoch.seq, 0)

  // 3. Security control: if existing ancestor C:\Store IS a junction/reparse point (0x410),
  //    top-down assertDirectoryChain MUST still fail closed with ELOOP before hitting Missing!
  const attrsJunction = new Map([
    ['c:\\', { bits: 0x16, win32: null }],
    ['c:\\store', { bits: 0x410, win32: null }], // FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT
    ['c:\\store\\missing', { bits: 0xffffffff, win32: 2 }],
  ])
  const getAttributesJunction = target => attrsJunction.get(String(target).toLowerCase()) ?? { bits: 0xffffffff, win32: 3 }
  assert.throws(
    () => assertDirectoryChain('C:\\Store\\Missing', { platform: 'win32', getAttributes: getAttributesJunction }),
    { code: 'ELOOP' },
  )
  assert.throws(
    () => readBlobsTxEpoch('C:\\Store\\Missing', { platform: 'win32', getAttributes: getAttributesJunction }),
    { code: 'ELOOP' },
  )
})

// ---------------------------------------------------------------------------
// 13. [Pi R12 #8 (P2) proactive cross-pollination]
//     Case aliases of one Darwin directory (`adapter` vs `Adapter`, same
//     (dev, ino)) MUST produce the SAME `storePathKey` / `storage.identity()`,
//     and `(dev, ino)`-verified case+Unicode alternate bindings open cleanly,
//     while distinct case-sensitive Darwin siblings (`Jobs` vs `jobs`) stay distinct!
// ---------------------------------------------------------------------------
test('Pi R12 #8: Darwin case+Unicode aliases with same (dev, ino) produce identical storePathKey and storage.identity(), while CS siblings stay distinct', { skip: process.platform === 'win32' ? 'Requires POSIX path layout for Darwin case+Unicode normalization simulation (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-r13-pir12-8-darwin-ci-')))
  t.after(() => __ufWinSafeRm(base))
  const projectRoot = path.join(base, 'project')
  const storageRoot = path.join(base, 'storage')
  const diskAdapter = path.join(storageRoot, 'Adapter')
  const lowerAdapter = path.join(storageRoot, 'adapter')
  const upperAdapter = path.join(storageRoot, 'ADAPTER')
  const diskCafe = path.join(storageRoot, 'Caf\u00e9')
  const nfdUpperCafe = path.join(storageRoot, 'CAFE\u0301')
  const nfcLowerCafe = path.join(storageRoot, 'caf\u00e9')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(diskAdapter, { recursive: true, mode: 0o700 })
  fs.mkdirSync(diskCafe, { recursive: true, mode: 0o700 })

  // Simulate macOS case-insensitive + Unicode-normalizing APFS where `adapter`/`Adapter`/`ADAPTER`
  // map to the exact same (dev, ino) and `Caf\u00e9`/`CAFE\u0301`/`caf\u00e9` map to the exact same (dev, ino).
  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const origOpen = fs.openSync
  const origReadFile = fs.readFileSync
  const origReaddir = fs.readdirSync
  const origRealpath = fs.realpathSync
  const mapDarwinCi = p => {
    if (typeof p !== 'string') return p
    const prefix = storageRoot + path.sep
    if (!p.startsWith(prefix)) return p
    const rest = p.slice(prefix.length)
    const slashIdx = rest.indexOf(path.sep)
    const first = slashIdx === -1 ? rest : rest.slice(0, slashIdx)
    const tail = slashIdx === -1 ? '' : rest.slice(slashIdx)
    const folded = first.normalize('NFC').toLowerCase()
    if (folded === 'adapter') return diskAdapter + tail
    if (folded === 'caf\u00e9') return diskCafe + tail
    return p
  }
  const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapDarwinCi(p), opts))
  const statSpy = t.mock.method(fs, 'statSync', (p, opts) => origStat(mapDarwinCi(p), opts))
  const openSpy = t.mock.method(fs, 'openSync', (p, ...rest) => origOpen(mapDarwinCi(p), ...rest))
  const readFileSpy = t.mock.method(fs, 'readFileSync', (p, ...rest) => origReadFile(mapDarwinCi(p), ...rest))
  const readdirSpy = t.mock.method(fs, 'readdirSync', (p, ...rest) => origReaddir(mapDarwinCi(p), ...rest))
  const realpathSpy = t.mock.method(fs, 'realpathSync', (p, ...rest) => origRealpath(mapDarwinCi(p), ...rest))
  try {
    // 1. storePathKey folds CI Darwin segments to identical lowercase canonical key!
    assert.equal(storePathKey(lowerAdapter, 'darwin'), storePathKey(diskAdapter, 'darwin'))
    assert.equal(storePathKey(upperAdapter, 'darwin'), storePathKey(diskAdapter, 'darwin'))
    assert.ok(storePathKey(diskAdapter, 'darwin').endsWith('/adapter'))

    // 2. Combined Unicode + case folding: `CAFE\u0301`, `Caf\u00e9`, and `caf\u00e9` all collapse to the exact same key!
    assert.equal(storePathKey(nfdUpperCafe, 'darwin'), storePathKey(diskCafe, 'darwin'))
    assert.equal(storePathKey(nfcLowerCafe, 'darwin'), storePathKey(diskCafe, 'darwin'))
    assert.ok(storePathKey(diskCafe, 'darwin').endsWith('/caf\u00e9'))

    // 3. Never-created descendant under a proven-CI Darwin dir also folds identically!
    assert.equal(
      storePathKey(path.join(diskAdapter, 'SubRun'), 'darwin'),
      storePathKey(path.join(lowerAdapter, 'subrun'), 'darwin'),
    )

    // 4. storage.identity() and storageBinding() match identically across `adapter` vs `Adapter`!
    assert.equal(
      storageBinding(storageRoot, lowerAdapter, 'darwin'),
      storageBinding(storageRoot, diskAdapter, 'darwin'),
    )
    const adLower = createDshStorageAdapter({
      projectRoot,
      storageRoot,
      directory: lowerAdapter,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly: true,
    })
    const adUpper = createDshStorageAdapter({
      projectRoot,
      storageRoot,
      directory: diskAdapter,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly: true,
    })
    try {
      assert.equal(adLower.identity(), adUpper.identity())
    } finally {
      await adLower.close()
      await adUpper.close()
    }

    // 5. Verified Darwin case+Unicode spellings include both `Adapter` and `adapter`,
    //    allowing a pre-existing `.workflow-format-v1` stamped with `Adapter` to open from `adapter`!
    const spellings = expandDarwinVerifiedPathSpellings(lowerAdapter)
    assert.ok(spellings.includes(diskAdapter), 'verified Darwin spellings must include on-disk mixed case Adapter')
    assert.ok(spellings.includes(lowerAdapter), 'verified Darwin spellings must include lowercase adapter')

    const legacyMixedBinding = sha256(JSON.stringify([storageRoot, diskAdapter]))
    fs.writeFileSync(
      path.join(diskAdapter, WORKFLOW_FORMAT_FILE),
      JSON.stringify({ version: 1, format: 'files', binding: legacyMixedBinding }) + '\n',
      { mode: 0o600 },
    )
    const opened = openWorkflowStorage({
      projectRoot,
      storageRoot,
      directory: lowerAdapter,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly: true,
    })
    assert.equal(opened, null, 'legacy mixed-case Darwin binding in .workflow-format-v1 must open cleanly via verified alias')
  } finally {
    lstatSpy.mock.restore()
    statSpy.mock.restore()
    openSpy.mock.restore()
    readFileSpy.mock.restore()
    readdirSpy.mock.restore()
    realpathSpy.mock.restore()
  }

  // 6. Control: distinct case-sensitive Darwin siblings (`Jobs` vs `jobs` with different inodes)
  //    MUST still produce DISTINCT storePathKey and DISTINCT storage.identity()!
  const csBase = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-r13-pir12-8-darwin-cs-')))
  t.after(() => __ufWinSafeRm(csBase))
  const csProj = path.join(csBase, 'project')
  const csJobsUpper = path.join(csBase, 'Jobs')
  const csJobsLower = path.join(csBase, 'jobs')
  fs.mkdirSync(csProj, { recursive: true, mode: 0o700 })
  fs.mkdirSync(csJobsUpper, { recursive: true, mode: 0o700 })
  fs.mkdirSync(csJobsLower, { recursive: true, mode: 0o700 })
  if (fs.lstatSync(csJobsUpper, { bigint: true }).ino !== fs.lstatSync(csJobsLower, { bigint: true }).ino) {
    assert.notEqual(storePathKey(csJobsUpper, 'darwin'), storePathKey(csJobsLower, 'darwin'))
    const csAdUpper = createDshStorageAdapter({
      projectRoot: csProj,
      storageRoot: csBase,
      directory: csJobsUpper,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly: true,
    })
    const csAdLower = createDshStorageAdapter({
      projectRoot: csProj,
      storageRoot: csBase,
      directory: csJobsLower,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly: true,
    })
    try {
      assert.notEqual(csAdUpper.identity(), csAdLower.identity())
    } finally {
      await csAdUpper.close()
      await csAdLower.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 14. [OC R11 #1 (P1) proactive cross-pollination]
//     SQLite `logicalKey` and DshBlobStore preserve literal `\` on POSIX
//     (`platform !== 'win32'`) so `finance\weekly/report.txt` and
//     `finance/weekly/report.txt` store as TWO distinct SQLite rows and
//     survive close + readOnly/writable reopen without collision!
// ---------------------------------------------------------------------------
test('OC R11 #1: SQLite logicalKey preserves literal backslash on POSIX so finance\\weekly/report.txt and finance/weekly/report.txt store as two distinct SQLite rows across reopen', async t => {
  if (process.platform === 'win32') return

  // 1. Direct logicalKey platform semantics
  assert.equal(logicalKey('finance\\weekly/report.txt', 'linux'), 'finance\\weekly/report.txt')
  assert.equal(logicalKey('finance\\weekly/report.txt', 'darwin'), 'finance\\weekly/report.txt')
  assert.equal(logicalKey('finance\\weekly/report.txt', 'win32'), 'finance/weekly/report.txt')

  // 2. End-to-end SQLite adapter: write both keys and verify complete isolation
  const fx = makeFixture(t, 'dsh-r13-ocr11-1-sqlite-bs-')
  const keyBs = 'finance\\weekly/report.txt'
  const keySl = 'finance/weekly/report.txt'
  const shaBs = sha256('BACKSLASH-SQLITE')
  const shaSl = sha256('SLASH-SQLITE')

  const rw = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    const wBs = rw.blobs.writeBytes(keyBs, Buffer.from('BACKSLASH-SQLITE'))
    const wSl = rw.blobs.writeBytes(keySl, Buffer.from('SLASH-SQLITE'))
    assert.equal(wBs.sha256, shaBs)
    assert.equal(wSl.sha256, shaSl)

    // Both exist as two distinct SQLite rows in `files`!
    const rows = rw._storage.db.q('SELECT name FROM files ORDER BY name').all().map(r => r.name)
    assert.ok(rows.includes(keyBs), `SQLite files table must contain literal ${keyBs}`)
    assert.ok(rows.includes(keySl), `SQLite files table must contain ${keySl}`)

    assert.equal(rw.blobs.readText(keyBs), 'BACKSLASH-SQLITE')
    assert.equal(rw.blobs.readText(keySl), 'SLASH-SQLITE')
    assert.deepEqual(rw.blobs.list(''), ['finance', 'finance\\weekly'])
    assert.deepEqual(rw.blobs.list('finance\\weekly'), ['report.txt'])
    assert.deepEqual(rw.blobs.list('finance/weekly'), ['report.txt'])

    // Evidence verify / current / readText / same keep them distinct!
    assert.equal(rw.evidence.verify('ledger', { kind: 'artifact', ref: keyBs, sha256: shaBs }).sha256, shaBs)
    assert.equal(rw.evidence.verify('ledger', { kind: 'artifact', ref: keySl, sha256: shaSl }).sha256, shaSl)
    assert.equal(rw.evidence.current('ledger', { kind: 'artifact', ref: keyBs, sha256: shaBs }).status, 'UNCHANGED')
    assert.equal(rw.evidence.current('ledger', { kind: 'artifact', ref: keySl, sha256: shaSl }).status, 'UNCHANGED')
    assert.equal(rw.evidence.readText('ledger', keyBs), 'BACKSLASH-SQLITE')
    assert.equal(rw.evidence.readText('ledger', keySl), 'SLASH-SQLITE')
    assert.equal(rw.evidence.same('ledger', keyBs, keySl), false)
    assert.equal(rw.evidence.same('ledger', keyBs, keyBs), true)
  } finally {
    await rw.close()
  }

  // 3. Reopen readOnly:true AND readOnly:false -> ZERO WORKFLOW_STORAGE_KEY_COLLISION, both rows intact!
  for (const readOnly of [true, false]) {
    const reopened = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      readOnly,
    })
    try {
      assert.equal(reopened.blobs.readText(keyBs), 'BACKSLASH-SQLITE')
      assert.equal(reopened.blobs.readText(keySl), 'SLASH-SQLITE')
      assert.equal(reopened.evidence.readText('ledger', keyBs), 'BACKSLASH-SQLITE')
      assert.equal(reopened.evidence.readText('ledger', keySl), 'SLASH-SQLITE')
      if (!readOnly) {
        reopened.blobs.delete(keyBs)
        assert.equal(reopened.blobs.exists(keyBs), false)
        assert.equal(reopened.blobs.readText(keySl), 'SLASH-SQLITE')
      }
    } finally {
      await reopened.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 15. [OC R11 #6 (P2) proactive cross-pollination]
//     `evidence.same` MUST ONLY return `false` for deterministic non-equality
//     or deterministic missing/invalid/policy-denied paths, and MUST propagate
//     ALL OS/FS/storage errors (ESTALE, ETIMEDOUT, EACCES, EPERM, EIO, EBUSY,
//     EMFILE, ENOMEM, EAGAIN, ELOOP, etc.)!
// ---------------------------------------------------------------------------
test('OC R11 #6: evidence.same propagates ESTALE, ETIMEDOUT, EACCES, EPERM, EIO, EBUSY, EMFILE, ENOMEM, EAGAIN, and ELOOP instead of returning false', async t => {
  const fx = makeFixture(t, 'dsh-r13-ocr11-6-same-errors-')
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'files',
  })
  try {
    adapter.blobs.writeBytes('note.txt', Buffer.from('same-error-probe'))
    const targetPath = path.join(fx.directory, 'note.txt')

    // Deterministic false controls still return false cleanly
    assert.equal(adapter.evidence.same('ledger', 'note.txt', 'note.txt'), true)
    assert.equal(adapter.evidence.same('ledger', '../escape.txt', 'note.txt'), false)
    assert.equal(adapter.evidence.same('ledger', 'flow-journal.sqlite', 'flow-journal.sqlite'), false)
    assert.equal(adapter.evidence.same('unknown', 'note.txt', 'note.txt'), false)

    // Every OS/FS error MUST propagate (never silently converted to false!)
    const errCodes = ['ESTALE', 'ETIMEDOUT', 'EACCES', 'EPERM', 'EIO', 'EBUSY', 'EMFILE', 'ENOMEM', 'EAGAIN', 'ELOOP']
    const origLstat = fs.lstatSync
    for (const code of errCodes) {
      const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
        if (path.resolve(String(p)) === targetPath) {
          throw Object.assign(new Error(`${code}: injected on ${p}`), { code })
        }
        return origLstat(p, opts)
      })
      try {
        assert.throws(
          () => adapter.evidence.same('ledger', 'note.txt', 'note.txt'),
          { code },
          `evidence.same MUST propagate ${code}, never swallow it as false`,
        )
      } finally {
        lstatSpy.mock.restore()
      }
    }
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 16. [OC R11 #7 (P2) proactive cross-pollination]
//     `evidence.current('ledger', ref)` on a never-created read-only ledger
//     (`absent-subfolder/notes.txt`) returns `{ status: 'MISSING' }` (matching
//     an existing ledger dir with an absent artifact!) instead of throwing ENOENT,
//     while still rejecting escapes, symlink ancestors, and transient EIO/EACCES!
// ---------------------------------------------------------------------------
test('OC R11 #7: evidence.current("ledger", ref) on never-created read-only ledger returns MISSING with zero disk writes while rejecting escapes, symlinks, and EIO/EACCES', async t => {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-r13-ocr11-7-ro-missing-')))
  t.after(() => __ufWinSafeRm(base))

  const projectRoot = path.join(base, 'project')
  const absentStorageRoot = path.join(base, 'uncreated-storage')
  const absentLedgerDir = path.join(absentStorageRoot, 'wf-never-created')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })

  const roAdapter = createDshStorageAdapter({
    projectRoot,
    storageRoot: absentStorageRoot,
    directory: absentLedgerDir,
    storageFormat: 'auto',
    readOnly: true,
  })
  const expectedSha = sha256('never-written-artifact')
  const ref = { kind: 'artifact', ref: 'absent-subfolder/notes.txt', sha256: expectedSha }
  try {
    // 1. evidence.current('ledger', ...) returns exact MISSING shape without throwing ENOENT!
    const current = roAdapter.evidence.current('ledger', ref)
    assert.deepEqual(current, {
      ref: 'absent-subfolder/notes.txt',
      acceptedSha256: expectedSha,
      currentSha256: null,
      status: 'MISSING',
    })
    assert.equal(fs.existsSync(absentStorageRoot), false, 'read-only evidence.current must create ZERO directories')

    // 2. evidence.same resolves consistently; evidence.verify still throws ENOENT
    assert.equal(
      roAdapter.evidence.same('ledger', 'absent-subfolder/notes.txt', './absent-subfolder/notes.txt'),
      true,
    )
    assert.throws(() => roAdapter.evidence.verify('ledger', ref), { code: 'ENOENT' })

    // 3. Escape attempt STILL fails closed!
    assert.throws(
      () => roAdapter.evidence.current('ledger', { kind: 'artifact', ref: '../escape.txt', sha256: expectedSha }),
      /INVALID_EVIDENCE_PATH/,
    )

    // 4. Transient EIO / EACCES probing absent root STILL propagates!
    const origLstat = fs.lstatSync
    for (const code of ['EIO', 'EACCES']) {
      const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
        if (path.resolve(String(p)) === absentLedgerDir) {
          throw Object.assign(new Error(`${code}: injected`), { code })
        }
        return origLstat(p, opts)
      })
      try {
        assert.throws(() => roAdapter.evidence.current('ledger', ref), { code })
      } finally {
        lstatSpy.mock.restore()
      }
    }

    // 5. Symlink ancestor under absent root STILL rejects with PROJECT_SYMLINK_REJECTED!
    if (process.platform !== 'win32') {
      const realTarget = path.join(base, 'real-target')
      fs.mkdirSync(realTarget, { mode: 0o700 })
      fs.symlinkSync(realTarget, absentStorageRoot)
      assert.throws(
        () => roAdapter.evidence.current('ledger', ref),
        { code: 'PROJECT_SYMLINK_REJECTED' },
      )
      fs.unlinkSync(absentStorageRoot)
    }
  } finally {
    await roAdapter.close()
  }
})

// ---------------------------------------------------------------------------
// 17. [OC R11 #8 (P2) proactive cross-pollination]
//     `BLOBS_TX_PIN_DIR_RE` enforces strict RFC 4122 UUIDv4 (version=4,
//     variant=[89ab]) so non-UUIDv4 directories (e.g.,
//     `.blobs-tx-pins-12345678-1234-f123-7123-123456789abc/pin-1`) are NEVER unlinked!
// ---------------------------------------------------------------------------
test('OC R11 #8: stale pin sweeper enforces strict RFC 4122 UUIDv4 regex and preserves non-UUIDv4 pin-like directories', t => {
  // 1. Direct regex checks
  assert.equal(BLOBS_TX_PIN_DIR_RE.test('.blobs-tx-pins-12345678-1234-4123-8123-123456789abc'), true)
  assert.equal(BLOBS_TX_PIN_DIR_RE.test('.blobs-tx-pins-12345678-1234-4123-9123-123456789abc'), true)
  assert.equal(BLOBS_TX_PIN_DIR_RE.test('.blobs-tx-pins-12345678-1234-4123-a123-123456789abc'), true)
  assert.equal(BLOBS_TX_PIN_DIR_RE.test('.blobs-tx-pins-12345678-1234-4123-b123-123456789abc'), true)
  assert.equal(BLOBS_TX_PIN_DIR_RE.test('.blobs-tx-pins-12345678-1234-f123-7123-123456789abc'), false)
  assert.equal(BLOBS_TX_PIN_DIR_RE.test('.blobs-tx-pins-12345678-1234-1123-8123-123456789abc'), false)
  assert.equal(BLOBS_TX_PIN_DIR_RE.test('.blobs-tx-pins-12345678-1234-4123-0123-123456789abc'), false)
  assert.equal(BLOBS_TX_PIN_DIR_RE.test('.blobs-tx-pins-12345678-1234-4123-c123-123456789abc'), false)

  // 2. End-to-end sweeper test: non-UUIDv4 dirs survive; genuine UUIDv4 stale dir is swept!
  const fx = makeFixture(t, 'dsh-r13-ocr11-8-uuidv4-sweep-')
  const nonV4Dirs = [
    '.blobs-tx-pins-12345678-1234-f123-7123-123456789abc', // invalid version f + variant 7
    '.blobs-tx-pins-12345678-1234-1123-8123-123456789abc', // UUIDv1 (not v4)
    '.blobs-tx-pins-12345678-1234-4123-0123-123456789abc', // invalid variant 0
  ]
  for (const name of nonV4Dirs) {
    const dir = path.join(fx.directory, name)
    fs.mkdirSync(dir, { mode: 0o700 })
    fs.writeFileSync(path.join(dir, 'pin-1'), `keep-${name}`, { mode: 0o600 })
  }
  const genuineV4Dir = path.join(fx.directory, '.blobs-tx-pins-aaaaaaaa-bbbb-4ccc-9ddd-eeeeeeeeeeee')
  fs.mkdirSync(genuineV4Dir, { mode: 0o700 })
  fs.writeFileSync(path.join(genuineV4Dir, 'pin-1'), 'stale-genuine-v4-pin', { mode: 0o600 })

  const store = new DshBlobStore({ directory: fx.directory, filesMode: true })
  store.writeBytes('fresh.txt', Buffer.from('ok'))

  for (const name of nonV4Dirs) {
    assert.equal(
      fs.readFileSync(path.join(fx.directory, name, 'pin-1'), 'utf8'),
      `keep-${name}`,
      `non-UUIDv4 directory ${name}/pin-1 MUST NOT be swept`,
    )
    assert.equal(isReservedPhysicalStorageKey(`${name}/pin-1`), false)
  }
  assert.equal(fs.existsSync(genuineV4Dir), false, 'genuine stale RFC 4122 UUIDv4 pin dir must be swept')
})
