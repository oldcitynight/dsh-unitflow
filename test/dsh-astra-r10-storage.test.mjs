// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { digest } from 'unitflow-core/graph'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { DshBlobStore } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import {
  graphView,
  openWorkflowStorage,
  storePathKey,
  workflowLocation,
} from '../workflow-io.mjs'
import {
  TrackedGraphStore,
  graphWitnessBinding,
  legacyGraphWitnessBinding,
} from '../graph-presence.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  FileGraphStore,
  WORKFLOW_FORMAT_FILE,
  beginBlobsTxEpoch,
  isReservedLedgerKey,
  isReservedPhysicalStorageKey,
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


function makeFixture(t, prefix = 'dsh-r10-storage-') {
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
// 1. [DSH R10 P1 #1]
//    Failed update (rev 1 -> rev 2): staging ENOSPC happens BEFORE prepare(),
//    AND post-prepare pre-publish abort restores witness back to prior COMMITTED
//    rev 1 under witness.lock (double defense-in-depth).
// ---------------------------------------------------------------------------
test('DSH R10 #1: rev 1->2 staging ENOSPC runs before prepare() and post-prepare pre-publish abort restores prior COMMITTED rev 1 witness', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, async t => {
  // Part A: ENOSPC while staging .transaction-graph-*.tmp on rev 1 -> rev 2
  {
    const fx = makeFixture(t, 'dsh-r10-1a-stage-enospc-')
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
      const doc1 = ledger.compareAndSwap(0, () => ({ revision: 1, title: 'committed-v1' }))
      assert.equal(doc1.revision, 1)
      const beforeInsp = ledger.inspect()
      assert.equal(beforeInsp.presence.state, 'READY')

      let prepareCalls = 0
      const origWriteFile = fs.writeFileSync
      const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, opts) => {
        if (typeof target === 'number' && typeof data === 'string' && data.includes('enospc-v2')) {
          throw Object.assign(new Error('ENOSPC: no space left staging rev 2'), { code: 'ENOSPC' })
        }
        return origWriteFile(target, data, opts)
      })
      try {
        assert.throws(
          () => ledger.compareAndSwapPrepared(
            1,
            prev => ({ revision: prev.revision + 1, title: 'enospc-v2' }),
            () => { prepareCalls++ },
          ),
          { code: 'ENOSPC' },
        )
      } finally {
        writeSpy.mock.restore()
      }

      assert.equal(prepareCalls, 0, 'staging ENOSPC must fail BEFORE prepare() writes a PREPARED witness')
      const afterInsp = ledger.inspect()
      assert.equal(afterInsp.presence.state, 'READY', 'rev 1 must stay READY, never COMMIT_REQUIRES_RECONCILIATION')
      assert.equal(afterInsp.presence.witnessChecksum, beforeInsp.presence.witnessChecksum)
      assert.deepEqual(ledger.read(), doc1)

      // Retry succeeds cleanly to rev 2!
      const doc2 = ledger.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'retry-v2' }))
      assert.equal(doc2.revision, 2)
      assert.equal(ledger.inspect().presence.state, 'READY')
    } finally {
      await adapter.close()
    }
  }

  // Part B: Defense-in-depth — deterministic pre-publish error AFTER prepare() on rev 1 -> rev 2
  // (e.g. atomicRename fails with EIO before targetPublished=true) restores witness to COMMITTED rev 1!
  {
    const fx = makeFixture(t, 'dsh-r10-1b-postprep-abort-')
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
      const doc1 = ledger.compareAndSwap(0, () => ({ revision: 1, title: 'committed-v1-b' }))
      const beforeInsp = ledger.inspect()
      assert.equal(beforeInsp.presence.state, 'READY')

      const targetPath = path.join(fx.directory, 'dynamic-context.json')
      let prepareRan = false
      let renameFailed = false
      const origRename = fs.renameSync
      const renameSpy = t.mock.method(fs, 'renameSync', (src, dst) => {
        if (!renameFailed && path.resolve(String(dst)) === targetPath) {
          renameFailed = true
          throw Object.assign(new Error('EIO: pre-publish rename failed'), { code: 'EIO' })
        }
        return origRename(src, dst)
      })
      try {
        assert.throws(
          () => ledger.compareAndSwapPrepared(
            1,
            prev => ({ revision: prev.revision + 1, title: 'aborted-v2-b' }),
            () => { prepareRan = true },
          ),
          { code: 'EIO' },
        )
      } finally {
        renameSpy.mock.restore()
      }

      assert.equal(prepareRan, true, 'prepare() must have written rev-2 PREPARED witness before rename failure')
      assert.equal(renameFailed, true)
      const afterInsp = ledger.inspect()
      assert.equal(afterInsp.presence.state, 'READY', 'onPrePublishAbort must restore COMMITTED rev 1 witness')
      assert.equal(afterInsp.presence.witnessChecksum, beforeInsp.presence.witnessChecksum)
      assert.deepEqual(ledger.read(), doc1)

      // Retry advances cleanly to rev 2!
      const doc2 = ledger.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'recovered-v2-b' }))
      assert.equal(doc2.revision, 2)
      assert.equal(ledger.inspect().presence.state, 'READY')
    } finally {
      await adapter.close()
    }
  }

  // Part C: Safety control — POST-publish syncDirectory EIO on rev 1 -> rev 2 MUST preserve PREPARED witness
  // so inspect() reconciles rev 2 cleanly to READY!
  {
    const fx = makeFixture(t, 'dsh-r10-1c-postpub-reconcile-')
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
      ledger.compareAndSwap(0, () => ({ revision: 1, title: 'v1' }))
      const targetPath = path.join(fx.directory, 'dynamic-context.json')
      let injected = false
      const origFsync = fs.fsyncSync
      const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
        if (!injected) {
          const st = fs.fstatSync(fd)
          if (st.isDirectory()) {
            const raw = fs.readFileSync(targetPath, 'utf8')
            if (raw.includes('published-v2')) {
              injected = true
              throw Object.assign(new Error('EIO: post-publish dir sync'), { code: 'EIO' })
            }
          }
        }
        return origFsync(fd)
      })
      try {
        assert.throws(
          () => ledger.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'published-v2' })),
          { code: 'EIO' },
        )
      } finally {
        fsyncSpy.mock.restore()
      }
      assert.equal(injected, true)
      assert.equal(ledger.inspect().presence.state, 'READY')
      assert.deepEqual(ledger.read(), { revision: 2, title: 'published-v2' })
    } finally {
      await adapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R10 P1 #2]
//    Surviving pre-R9 named witness (sample.json without scope.json) after
//    workflow dir wiped MUST NEVER return NEVER_CREATED under auto+openLedger.
// ---------------------------------------------------------------------------
test('DSH R10 #2: surviving pre-R9 named witness without scope.json after dir wipe throws WORKFLOW_STORAGE_FORMAT_CONFLICT instead of NEVER_CREATED', async t => {
  const fx = makeFixture(t, 'dsh-r10-2-pre-r9-witness-')

  // 1. Commit a files-mode named ledger sample.json
  const filesAdapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'files',
  })
  const sampleLedger = filesAdapter.openLedger({
    fileName: 'sample.json',
    codec: null,
    validate: genericValidate,
    validateUpdate: genericUpdateValidate,
  })
  sampleLedger.compareAndSwap(0, () => ({ revision: 1, secret: 'committed-sample' }))
  await filesAdapter.close()

  // 2. Simulate pre-R9 install: remove scope.json while keeping sealed witness.json,
  //    then wipe the entire workflow directory.
  const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'sample.json')
  const witnessDir = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding)
  const scopePath = path.join(witnessDir, 'scope.json')
  const witnessFile = path.join(witnessDir, 'witness.json')
  assert.equal(fs.existsSync(witnessFile), true)
  if (fs.existsSync(scopePath)) fs.unlinkSync(scopePath)
  fs.rmSync(fx.directory, { recursive: true, force: true })
  fs.mkdirSync(fx.directory, { recursive: true, mode: 0o700 })

  // 3. Auto-open selects SQLite (dir is empty and witness has no scope.json).
  //    Opening sample.json MUST throw WORKFLOW_STORAGE_FORMAT_CONFLICT, NEVER NEVER_CREATED!
  const autoAdapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'auto',
  })
  try {
    assert.ok(autoAdapter._storage, 'auto open selected SQLite on empty dir without scope.json')
    assert.throws(
      () => autoAdapter.openLedger({
        fileName: 'sample.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      }),
      { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
      'surviving external files-mode witness for sample.json MUST block SQLite openLedger',
    )
    // Direct graphView() must also fail closed!
    const rawSample = new FileGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'sample.json',
      sqliteBacked: true,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    assert.throws(
      () => graphView(
        rawSample,
        { fileName: 'sample.json', ledgerFileName: 'sample.json', validator: genericValidate, updateValidator: genericUpdateValidate },
        autoAdapter._storage.db,
      ),
      { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
    )
    // Unrelated ledger name without surviving witness still works cleanly
    const unrelated = autoAdapter.openLedger({
      fileName: 'other.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    assert.equal(unrelated.inspect().presence.state, 'NEVER_CREATED')
    // Sealed witness.json on disk remains completely intact!
    assert.equal(fs.existsSync(witnessFile), true)
  } finally {
    await autoAdapter.close()
  }

  // Sibling directory opening sample.json in SQLite mode is NOT affected
  const siblingDir = path.join(fx.storageRoot, 'workflow-sibling')
  fs.mkdirSync(siblingDir, { recursive: true, mode: 0o700 })
  const siblingAdapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: siblingDir,
    storageFormat: 'auto',
  })
  try {
    const siblingSample = siblingAdapter.openLedger({
      fileName: 'sample.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    assert.equal(siblingSample.inspect().presence.state, 'NEVER_CREATED')
  } finally {
    await siblingAdapter.close()
  }
})

// ---------------------------------------------------------------------------
// 3. [DSH R10 P1 #3]
//    Legacy witness conflict detection is 100% scan-order-independent:
//    (4, A), (6, B), (8, B) all targeting graph rev 2 MUST report
//    GRAPH_WITNESS_CONFLICT in ALL 6 permutations!
// ---------------------------------------------------------------------------
test('DSH R10 #3: legacy witness conflict detection for (4,A),(6,B),(8,B) is scan-order-independent across all permutations', t => {
  const rawRoot = 'C:\\Data'
  const rawDir = 'C:\\Data\\Work'
  const lowerRoot = 'c:\\data'
  const lowerDir = 'c:\\data\\work'
  const fileName = 'dynamic-context.json'
  const ntfsKey = p => storePathKey(p, 'win32')
  const sealW = body => ({ ...body, checksum: digest(body) })
  const slotOf = b => ntfsKey(path.win32.join(rawRoot, '.dsh', 'workflow-witnesses-v1', b, 'witness.json'))
  const graphSlot = ntfsKey(path.win32.join(rawDir, fileName))

  // Three distinct legacy Windows spellings
  const b1 = legacyGraphWitnessBinding('C:\\Data', 'C:\\Data\\Work', fileName)
  const b2 = legacyGraphWitnessBinding('C:\\DATA', 'C:\\DATA\\WORK', fileName)
  const b3 = legacyGraphWitnessBinding('c:\\DATA', 'c:\\DATA\\Work', fileName)
  assert.equal(new Set([b1, b2, b3]).size, 3)

  const doc2A = { revision: 2, branch: 'A' }
  const doc2B = { revision: 2, branch: 'B' }
  const specs = [
    { rev: 4, doc: doc2A, label: '(4,A)' },
    { rev: 6, doc: doc2B, label: '(6,B)' },
    { rev: 8, doc: doc2B, label: '(8,B)' },
  ]
  const permutations = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
  ]

  const origRealNative = fs.realpathSync.native
  const nativeSpy = t.mock.method(fs.realpathSync, 'native', p => {
    const k = storePathKey(String(p), 'win32')
    if (k === 'c:\\data') return 'C:\\Data'
    if (k === 'c:\\data\\work') return 'C:\\Data\\Work'
    return origRealNative(p)
  })
  try {
    const makeStore = (slots, explicitLegacyBindings) => new TrackedGraphStore(
      {
        projectRoot: lowerRoot,
        directory: lowerDir,
        fileName,
        platform: 'win32',
        legacyBindings: explicitLegacyBindings,
        codec: null,
        validator: genericValidate,
        updateValidator: genericUpdateValidate,
      },
      fields => {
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
          compareAndSwap() { throw new Error('unused') },
        }
      },
    )

    const bindings = [b1, b2, b3]
    for (const perm of permutations) {
      const slots = new Map()
      slots.set(graphSlot, doc2B)
      const orderedSpecs = perm.map(i => specs[i])
      for (let idx = 0; idx < 3; idx++) {
        const b = bindings[idx]
        const s = orderedSpecs[idx]
        slots.set(slotOf(b), sealW({
          revision: s.rev,
          binding: b,
          phase: 'COMMITTED',
          digestVersion: 2,
          committed: s.doc,
          candidateChecksum: digest(s.doc),
        }))
      }
      const orderDesc = orderedSpecs.map(s => s.label).join(', ')
      const store = makeStore(slots, bindings)
      const insp = store.inspect()
      assert.equal(
        insp.presence.state,
        'GRAPH_WITNESS_CONFLICT',
        `scan order [${orderDesc}] MUST report GRAPH_WITNESS_CONFLICT`,
      )
      assert.equal(store.recoveryPlan(insp).canRestore, false)
      assert.throws(
        () => store.read(),
        err => err.code === 'GRAPH_RECOVERY_REQUIRED' && err.presence?.state === 'GRAPH_WITNESS_CONFLICT',
      )
    }

    // Control: three agreeing witnesses (4,B), (6,B), (8,B) return READY in forward & reverse order
    for (const revOrder of [[4, 6, 8], [8, 6, 4]]) {
      const slots = new Map()
      slots.set(graphSlot, doc2B)
      for (let idx = 0; idx < 3; idx++) {
        const b = bindings[idx]
        slots.set(slotOf(b), sealW({
          revision: revOrder[idx],
          binding: b,
          phase: 'COMMITTED',
          digestVersion: 2,
          committed: doc2B,
          candidateChecksum: digest(doc2B),
        }))
      }
      const store = makeStore(slots, bindings)
      const insp = store.inspect()
      assert.equal(insp.presence.state, 'READY', `agreeing order [${revOrder}] must be READY`)
      assert.equal(insp.witness.revision, 8, 'must deterministically pick highest witness revision 8')
      assert.deepEqual(store.read(), doc2B)
    }
  } finally {
    nativeSpy.mock.restore()
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R10 P2 #7]
//    Blob rollback preserves hard-link identity (shared inode & nlink === 2)
//    for delete-both, replace-both, and delete-one (linking to surviving sibling).
// ---------------------------------------------------------------------------
test('DSH R10 #7: files-mode blob rollback preserves hard-link inode identity & nlink===2 across delete-both, replace-both, and single-link mutation', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  // Part A: Delete BOTH Receipt & receipt in tx (and nested tx) & abort -> shared inode with nlink===2 & mode 0o640!
  {
    const fx = makeFixture(t, 'dsh-r10-7a-hl-delboth-')
    const upper = path.join(fx.directory, 'Receipt')
    const lower = path.join(fx.directory, 'receipt')
    fs.writeFileSync(upper, 'hardlink-shared-payload')
    fs.chmodSync(upper, 0o640)
    fs.linkSync(upper, lower)
    const origUpper = fs.lstatSync(upper, { bigint: true })
    const origLower = fs.lstatSync(lower, { bigint: true })
    assert.equal(origUpper.ino, origLower.ino)
    assert.equal(origUpper.nlink, 2n)
    const expectedMode = Number(origUpper.mode & 0o7777n)

    const store = new DshBlobStore({ directory: fx.directory })
    assert.throws(
      () => store.tx(() => {
        store.delete('Receipt')
        store.tx(() => {
          store.delete('receipt')
        })
        assert.equal(store.exists('Receipt'), false)
        assert.equal(store.exists('receipt'), false)
        throw new Error('abort-del-both-hl')
      }),
      /abort-del-both-hl/,
    )

    const stUpper = fs.lstatSync(upper, { bigint: true })
    const stLower = fs.lstatSync(lower, { bigint: true })
    assert.equal(stUpper.dev, stLower.dev, 'Receipt & receipt must be on same dev')
    assert.equal(stUpper.ino, stLower.ino, 'Receipt & receipt MUST share one inode after rollback')
    assert.equal(stUpper.nlink, 2n, 'restored hard-link group MUST have nlink === 2')
    assert.equal(stLower.nlink, 2n)
    assert.equal(Number(stUpper.mode & 0o7777n), expectedMode)
    assert.equal(fs.readFileSync(upper, 'utf8'), 'hardlink-shared-payload')
    assert.equal(fs.readFileSync(lower, 'utf8'), 'hardlink-shared-payload')
  }

  // Part B: Overwrite BOTH Receipt & receipt & abort -> restored sharing ONE inode with nlink===2!
  {
    const fx = makeFixture(t, 'dsh-r10-7b-hl-repboth-')
    const upper = path.join(fx.directory, 'Receipt')
    const lower = path.join(fx.directory, 'receipt')
    fs.writeFileSync(upper, 'orig-hl-body', { mode: 0o600 })
    fs.linkSync(upper, lower)

    const store = new DshBlobStore({ directory: fx.directory })
    assert.throws(
      () => store.tx(() => {
        store.writeBytes('Receipt', Buffer.from('mut-upper'))
        store.writeBytes('receipt', Buffer.from('mut-lower'))
        throw new Error('abort-rep-both-hl')
      }),
      /abort-rep-both-hl/,
    )

    const stUpper = fs.lstatSync(upper, { bigint: true })
    const stLower = fs.lstatSync(lower, { bigint: true })
    assert.equal(stUpper.ino, stLower.ino, 'replaced hard links must restore to a single shared inode')
    assert.equal(stUpper.nlink, 2n)
    assert.equal(fs.readFileSync(upper, 'utf8'), 'orig-hl-body')
  }

  // Part C: Delete ONLY Receipt while sibling receipt survives untouched -> rollback links back to ORIGINAL inode!
  {
    const fx = makeFixture(t, 'dsh-r10-7c-hl-surviving-')
    const upper = path.join(fx.directory, 'Receipt')
    const lower = path.join(fx.directory, 'receipt')
    fs.writeFileSync(upper, 'surviving-inode-body', { mode: 0o600 })
    fs.linkSync(upper, lower)
    const origIno = fs.lstatSync(upper, { bigint: true }).ino

    const store = new DshBlobStore({ directory: fx.directory })
    assert.throws(
      () => store.tx(() => {
        store.delete('Receipt')
        assert.equal(fs.existsSync(upper), false)
        assert.equal(fs.lstatSync(lower, { bigint: true }).ino, origIno)
        throw new Error('abort-del-one-hl')
      }),
      /abort-del-one-hl/,
    )

    const stUpper = fs.lstatSync(upper, { bigint: true })
    const stLower = fs.lstatSync(lower, { bigint: true })
    assert.equal(stUpper.ino, origIno, 'Receipt must be re-linked directly to the surviving original inode')
    assert.equal(stLower.ino, origIno)
    assert.equal(stUpper.nlink, 2n)
    assert.equal(fs.readFileSync(upper, 'utf8'), 'surviving-inode-body')
  }
})

// ---------------------------------------------------------------------------
// 5. [DSH R10 P2 #8]
//    Failed first ledger commit (EIO on syncDirectory right after
//    .workflow-ledgers.json rename) rolls back .workflow-ledgers.json so
//    sample.json is NOT left reserved.
// ---------------------------------------------------------------------------
test('DSH R10 #8: post-manifest-rename syncDirectory EIO rolls back .workflow-ledgers.json leaving sample.json unreserved', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, async t => {
  // Part A: No prior .workflow-ledgers.json -> manifest is unlinked on rollback
  {
    const fx = makeFixture(t, 'dsh-r10-8a-manifest-eio-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    try {
      const ledger = adapter.openLedger({
        fileName: 'sample.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      const manifestPath = path.join(fx.directory, '.workflow-ledgers.json')
      const samplePath = path.join(fx.directory, 'sample.json')
      let manifestSyncFailed = false
      const origFsync = fs.fsyncSync
      const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
        if (!manifestSyncFailed && fs.existsSync(manifestPath) && !fs.existsSync(samplePath)) {
          const st = fs.fstatSync(fd)
          if (st.isDirectory()) {
            manifestSyncFailed = true
            throw Object.assign(new Error('EIO: syncDirectory after manifest rename'), { code: 'EIO' })
          }
        }
        return origFsync(fd)
      })
      try {
        assert.throws(
          () => ledger.compareAndSwap(0, () => ({ revision: 1, name: 'sample' })),
          { code: 'EIO' },
        )
      } finally {
        fsyncSpy.mock.restore()
      }

      assert.equal(manifestSyncFailed, true)
      assert.equal(fs.existsSync(manifestPath), false, '.workflow-ledgers.json must be rolled back (removed)')
      assert.equal(isReservedLedgerKey(fx.directory, 'sample.json'), false, 'sample.json must NOT remain reserved')
      assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED', 'initial PREPARED witness must also be cleaned up')
      // Public blob write to sample.json succeeds cleanly!
      adapter.blobs.writeBytes('sample.json', Buffer.from('public-sample-ok'))
      assert.equal(adapter.blobs.readText('sample.json'), 'public-sample-ok')
    } finally {
      await adapter.close()
    }
  }

  // Part B: Existing .workflow-ledgers.json with ['first.json'] -> rollback preserves first.json and removes ONLY sample.json
  {
    const fx = makeFixture(t, 'dsh-r10-8b-manifest-eio-existing-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    try {
      const first = adapter.openLedger({
        fileName: 'first.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      first.compareAndSwap(0, () => ({ revision: 1 }))

      const second = adapter.openLedger({
        fileName: 'sample.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      const manifestPath = path.join(fx.directory, '.workflow-ledgers.json')
      const samplePath = path.join(fx.directory, 'sample.json')
      let injected = false
      const origFsync = fs.fsyncSync
      const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
        if (!injected && !fs.existsSync(samplePath)) {
          const st = fs.fstatSync(fd)
          if (st.isDirectory() && fs.readFileSync(manifestPath, 'utf8').includes('sample.json')) {
            injected = true
            throw Object.assign(new Error('EIO: syncDirectory after updating manifest'), { code: 'EIO' })
          }
        }
        return origFsync(fd)
      })
      try {
        assert.throws(() => second.compareAndSwap(0, () => ({ revision: 1 })), { code: 'EIO' })
      } finally {
        fsyncSpy.mock.restore()
      }

      assert.equal(injected, true)
      assert.deepEqual(JSON.parse(fs.readFileSync(manifestPath, 'utf8')).ledgers, ['first.json'])
      assert.equal(isReservedLedgerKey(fx.directory, 'first.json'), true)
      assert.equal(isReservedLedgerKey(fx.directory, 'sample.json'), false)
    } finally {
      await adapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 6. [DSH R10 P2 #9]
//    Calling adapter.close() inside journal.tx() rejects without permanently
//    caching the rejected promise or dropping open journals; subsequent
//    adapter.close() succeeds and closes all journals & storage.
// ---------------------------------------------------------------------------
test('DSH R10 #9: adapter.close() inside journal.tx() rejects and remains cleanly retryable in both files and sqlite modes', async t => {
  for (const storageFormat of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-r10-9-close-retry-${storageFormat}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat,
    })
    const journal = adapter.openJournal()
    journal.setIndexVersion('before', 'v1')

    let inTxClosePromise = null
    journal.tx(() => {
      journal.setIndexVersion('during', 'v2')
      inTxClosePromise = adapter.close()
    })

    // Even a synchronous retry BEFORE awaiting microtasks MUST retry cleanly!
    const origDbClose = DatabaseSync.prototype.close
    let dbCloseCount = 0
    const closeSpy = t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
      dbCloseCount++
      return origDbClose.apply(this, args)
    })
    let retryPromise
    try {
      await assert.rejects(
        inTxClosePromise,
        { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' },
        `${storageFormat}: close() inside journal.tx() must reject`,
      )
      // Journal and committed data remain open & healthy before retry close
      assert.equal(journal.getIndexVersion('during'), 'v2')
      retryPromise = adapter.close()
      await retryPromise
      assert.ok(dbCloseCount >= 1, `${storageFormat}: retry adapter.close() must actually close DatabaseSync`)
      // Idempotent subsequent close() resolves cleanly
      await adapter.close()
    } finally {
      closeSpy.mock.restore()
    }
  }
})

// ---------------------------------------------------------------------------
// 7. [DSH R10 P2 #14]
//    Windows path casing produces identical Host Protocol v1 storage.identity()
//    and Core workflowId while keeping POSIX paths case-sensitive.
// ---------------------------------------------------------------------------
test('DSH R10 #14: Windows path casing (C:\\Data\\work vs c:\\data\\work) produces identical storage.identity() and Core workflowId', () => {
  const mkWin = (projectRoot, directory) => createDshStorageAdapter(
    { projectRoot, storageRoot: projectRoot, directory, storageFormat: 'files' },
    { platform: 'win32', storage: null },
  )
  const a1 = mkWin('C:\\Data', 'C:\\Data\\work')
  const a2 = mkWin('c:\\data', 'c:\\data\\work')
  const a3 = mkWin('C:/DATA/', '\\\\?\\C:\\Data\\Work')
  const id1 = a1.identity()
  const id2 = a2.identity()
  const id3 = a3.identity()
  assert.equal(id1, id2, 'C:\\Data\\work and c:\\data\\work must share exact storage.identity()')
  assert.equal(id1, id3, 'forward-slash & \\\\?\\ extended Windows paths must share exact storage.identity()')

  const coreWorkflowId = id => `workflow_${digest(id).slice(0, 40)}`
  assert.equal(coreWorkflowId(id1), coreWorkflowId(id2))
  assert.equal(coreWorkflowId(id1), coreWorkflowId(id3))
  assert.equal(JSON.parse(id1).directory, 'c:\\data\\work')

  // POSIX paths remain strictly case-sensitive
  const p1 = createDshStorageAdapter(
    { projectRoot: '/Data', storageRoot: '/Data', directory: '/Data/work', storageFormat: 'files' },
    { platform: 'linux', storage: null },
  )
  const p2 = createDshStorageAdapter(
    { projectRoot: '/data', storageRoot: '/data', directory: '/data/work', storageFormat: 'files' },
    { platform: 'linux', storage: null },
  )
  assert.notEqual(p1.identity(), p2.identity(), 'POSIX storage.identity() must preserve exact path case')
})

// ---------------------------------------------------------------------------
// 8. [Pi R7 P1 #1]
//    Empty files open stamps .workflow-format-v1 (reserved & hidden from
//    blobs.list(), never touching .workflow-storage-v1), keeping subsequent
//    auto opens in files mode, rejecting explicit sqlite, and blocking
//    FileGraphStore.#commit when workflow.sqlite exists.
// ---------------------------------------------------------------------------
test('Pi R7 #1: empty files open stamps reserved .workflow-format-v1, keeps auto in files mode, rejects sqlite, and guards FileGraphStore.#commit', async t => {
  const fx = makeFixture(t, 'dsh-r10-pir7-1-format-')
  const filesAdapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'files',
  })
  try {
    assert.equal(filesAdapter._storage, null)
    const formatPath = path.join(fx.directory, WORKFLOW_FORMAT_FILE)
    assert.equal(fs.existsSync(formatPath), true, '.workflow-format-v1 must be stamped on empty files open')
    assert.equal(fs.existsSync(path.join(fx.directory, '.workflow-storage-v1')), false, 'must NEVER touch .workflow-storage-v1')
    assert.equal(filesAdapter.hasFrozenRelease(), false)
    assert.equal(isReservedPhysicalStorageKey(WORKFLOW_FORMAT_FILE), true)
    assert.equal(filesAdapter.blobs.list('').includes(WORKFLOW_FORMAT_FILE), false, '.workflow-format-v1 must be hidden from blobs.list()')
    assert.throws(() => filesAdapter.blobs.writeBytes(WORKFLOW_FORMAT_FILE, Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

    // Subsequent auto open selects files (NOT sqlite!)
    const autoStorage = openWorkflowStorage({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'auto',
    })
    assert.equal(autoStorage, null, 'auto open after empty files open must stay in files mode')
    assert.equal(fs.existsSync(path.join(fx.directory, 'workflow.sqlite')), false)

    // Explicit sqlite open fails closed with WORKFLOW_STORAGE_FORMAT_CONFLICT!
    assert.throws(
      () => openWorkflowStorage({
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'sqlite',
      }),
      { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
    )
  } finally {
    await filesAdapter.close()
  }

  // FileGraphStore.#commit refuses to commit files-mode ledger if workflow.sqlite exists
  const fxSplit = makeFixture(t, 'dsh-r10-pir7-1-split-')
  const rawStore = new FileGraphStore({
    projectRoot: fxSplit.storageRoot,
    directory: fxSplit.directory,
    fileName: 'dynamic-context.json',
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  fs.writeFileSync(path.join(fxSplit.directory, 'workflow.sqlite'), 'stub-sqlite', { mode: 0o600 })
  assert.throws(
    () => rawStore.compareAndSwap(0, () => ({ revision: 1 })),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )
  assert.equal(fs.existsSync(path.join(fxSplit.directory, 'dynamic-context.json')), false)
})

// ---------------------------------------------------------------------------
// 9. [Pi R7 P1 #2]
//    Case-sensitive Windows session dirs (Jobs ino 3 vs jobs ino 11) keep
//    distinct storePathKey and distinct openWorkflowStorage / workflowLocation
//    instances keyed & validated by BOTH canonical key AND directory (dev, ino).
// ---------------------------------------------------------------------------
test('Pi R7 #2: case-sensitive Windows dirs (Jobs vs jobs) preserve exact segment case in storePathKey and isolate instances by (dev, ino)', async t => {
  // Part A: Mocked Windows CS directory C:\Sessions containing Jobs (ino 3n) and jobs (ino 11n)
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
    if (s === 'C:\\Sessions\\Jobs') return mkDirStat(3n)
    if (s === 'C:\\Sessions\\jobs') return mkDirStat(11n)
    if (s.toLowerCase().startsWith('c:\\')) return undefined
    return origLstat(p, opts)
  })
  const readdirSpy = t.mock.method(fs, 'readdirSync', (p, opts) => {
    const s = String(p)
    if (s === 'C:\\') return ['Sessions']
    if (s === 'C:\\Sessions') return ['Jobs', 'jobs']
    return origReaddir(p, opts)
  })
  try {
    const kUpper = storePathKey('C:\\Sessions\\Jobs', 'win32')
    const kLower = storePathKey('C:\\Sessions\\jobs', 'win32')
    assert.notEqual(kUpper, kLower, 'CS Windows parent must preserve distinct Jobs vs jobs keys')
    assert.equal(kUpper, 'c:\\sessions\\Jobs')
    assert.equal(kLower, 'c:\\sessions\\jobs')
  } finally {
    readdirSpy.mock.restore()
    lstatSpy.mock.restore()
  }

  // Part B: Real disk sibling dirs Jobs/ & jobs/ opened with platform:'win32' get two separate SQLite DBs!
  // Only run when host temp volume is actually case-sensitive (can physically host distinct Jobs and jobs inodes).
  const fx = makeFixture(t, 'dsh-r10-pir7-2-real-')
  const dirJobsUpper = path.join(fx.storageRoot, 'Jobs')
  const dirJobsLower = path.join(fx.storageRoot, 'jobs')
  fs.mkdirSync(dirJobsUpper, { recursive: true, mode: 0o700 })
  fs.mkdirSync(dirJobsLower, { recursive: true, mode: 0o700 })
  const stJobsUpper = fs.statSync(dirJobsUpper, { bigint: true })
  const stJobsLower = fs.statSync(dirJobsLower, { bigint: true })
  if (stJobsUpper.dev !== stJobsLower.dev || stJobsUpper.ino !== stJobsLower.ino) {
    assert.notEqual(
      storePathKey(dirJobsUpper, 'win32'),
      storePathKey(dirJobsLower, 'win32'),
      'coexisting Jobs & jobs siblings must produce distinct storePathKeys under win32',
    )
    const sUpper = openWorkflowStorage({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: dirJobsUpper,
      storageFormat: 'sqlite',
      platform: 'win32',
    })
    const sLower = openWorkflowStorage({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: dirJobsLower,
      storageFormat: 'sqlite',
      platform: 'win32',
    })
    try {
      assert.notEqual(sUpper, sLower, 'Jobs and jobs must NEVER share the same WorkflowDatabase instance')
      assert.notEqual(sUpper.db, sLower.db)
      sUpper.db.put('who.txt', Buffer.from('upper-Jobs'), { publicBlob: true })
      sLower.db.put('who.txt', Buffer.from('lower-jobs'), { publicBlob: true })
      const locUpper = workflowLocation(path.join(dirJobsUpper, 'who.txt'))
      const locLower = workflowLocation(path.join(dirJobsLower, 'who.txt'))
      assert.equal(locUpper.db, sUpper.db)
      assert.equal(locLower.db, sLower.db)
      assert.equal(sUpper.db.readFileRange('who.txt').toString('utf8'), 'upper-Jobs')
      assert.equal(sLower.db.readFileRange('who.txt').toString('utf8'), 'lower-jobs')
    } finally {
      sUpper.close()
      sLower.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 10. [Pi R7 P1 #3]
//     beginBlobsTxEpoch syncDirectory ENOSPC restores .blobs-tx.epoch to prior
//     state (absent if first, or prevEven if existing) before rethrowing.
// ---------------------------------------------------------------------------
test('Pi R7 #3: beginBlobsTxEpoch syncDirectory ENOSPC restores .blobs-tx.epoch to absent or prevEven', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  // Part A: First epoch (file absent before) -> unlinked cleanly on post-rename syncDirectory ENOSPC
  {
    const fx = makeFixture(t, 'dsh-r10-pir7-3a-epoch-first-')
    const epochPath = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)
    let injected = false
    const origFsync = fs.fsyncSync
    const spy = t.mock.method(fs, 'fsyncSync', fd => {
      if (!injected && fs.existsSync(epochPath) && fs.fstatSync(fd).isDirectory()) {
        injected = true
        throw Object.assign(new Error('ENOSPC: dir sync after epoch rename'), { code: 'ENOSPC' })
      }
      return origFsync(fd)
    })
    try {
      assert.throws(() => beginBlobsTxEpoch(fx.directory), { code: 'ENOSPC' })
    } finally {
      spy.mock.restore()
    }
    assert.equal(injected, true)
    assert.equal(fs.existsSync(epochPath), false, 'first-epoch syncDirectory ENOSPC must unlink .blobs-tx.epoch')
    const store = new DshBlobStore({ directory: fx.directory })
    store.writeBytes('healthy.txt', Buffer.from('works'))
    assert.equal(store.readText('healthy.txt'), 'works')
  }

  // Part B: Existing even epoch (seq=2) -> restored back to seq=2 on post-rename syncDirectory ENOSPC
  {
    const fx = makeFixture(t, 'dsh-r10-pir7-3b-epoch-even-')
    const store = new DshBlobStore({ directory: fx.directory })
    store.writeBytes('seed.txt', Buffer.from('v1'))
    const before = readBlobsTxEpoch(fx.directory)
    assert.equal(before.exists, true)
    assert.equal(before.seq % 2, 0)

    let injected = false
    const origFsync = fs.fsyncSync
    const spy = t.mock.method(fs, 'fsyncSync', fd => {
      if (!injected && fs.fstatSync(fd).isDirectory()) {
        const cur = readBlobsTxEpoch(fx.directory)
        if (cur.seq === before.seq + 1) {
          injected = true
          throw Object.assign(new Error('ENOSPC: dir sync after odd epoch rename'), { code: 'ENOSPC' })
        }
      }
      return origFsync(fd)
    })
    try {
      assert.throws(() => beginBlobsTxEpoch(fx.directory), { code: 'ENOSPC' })
    } finally {
      spy.mock.restore()
    }
    assert.equal(injected, true)
    const after = readBlobsTxEpoch(fx.directory)
    assert.equal(after.seq, before.seq, 'must restore prior even epoch seq')
    assert.equal(after.txId, before.txId)
    assert.equal(store.readText('seed.txt'), 'v1')
  }
})

// ---------------------------------------------------------------------------
// 11. [Pi R7 P1 #4]
//     Outer tx fails closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION after
//     a nested child tx rollback fails — even if outer catches AggregateError!
// ---------------------------------------------------------------------------
test('Pi R7 #4: outer tx fails closed after nested child rollback failure even when catching AggregateError', t => {
  const fx = makeFixture(t, 'dsh-r10-pir7-4-nested-poison-')
  const store = new DshBlobStore({ directory: fx.directory })
  const draftPath = path.join(fx.directory, 'inner-draft.txt')

  const origUnlink = fs.unlinkSync
  const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
    if (path.resolve(String(p)) === draftPath) {
      throw Object.assign(new Error('EIO: cannot unlink inner draft'), { code: 'EIO' })
    }
    return origUnlink(p)
  })
  let subOpThrew = null
  let middleThrew = null
  try {
    assert.throws(
      () => store.tx(() => {
        store.writeBytes('outer.txt', Buffer.from('outer-v1'))
        try {
          store.tx(() => {
            try {
              store.tx(() => {
                store.writeBytes('inner-draft.txt', Buffer.from('dirty-inner'))
                throw new Error('inner-abort')
              })
            } catch (innerErr) {
              assert.ok(innerErr instanceof AggregateError)
              // Subsequent op inside poisoned tx MUST fail closed!
              try {
                store.readText('outer.txt')
              } catch (e) {
                subOpThrew = e
              }
            }
            return 'middle-must-not-succeed'
          })
        } catch (midErr) {
          middleThrew = midErr
        }
        // Even if outer swallows middle's error and tries to return success,
        // outer commit MUST throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
        return 'outer-must-not-succeed'
      }),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    )
  } finally {
    unlinkSpy.mock.restore()
  }

  assert.equal(subOpThrew?.code, 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
  assert.equal(middleThrew?.code, 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
  const ep = readBlobsTxEpoch(fx.directory)
  assert.equal(ep.seq % 2, 1, 'poisoned outer tx must leave epoch ODD')
  assert.equal(ep.state, 'rollback_failed')
})

// ---------------------------------------------------------------------------
// 12. [Pi R7 P1 #5 & #6]
//     Propagate readdirSync EACCES in case-probe (never falsely assume CS),
//     AND merge Unicode NFC/NFD aliases on case-sensitive Unicode-normalizing dirs!
// ---------------------------------------------------------------------------
test('Pi R7 #5 & #6: readdirSync EACCES propagates in case-probe and case-sensitive Unicode-normalizing dir merges NFC/NFD aliases while keeping case distinct', t => {
  // Part A: EACCES in readdirSync during case-probe MUST propagate (fail closed)
  {
    const fx = makeFixture(t, 'dsh-r10-pir7-5-eacces-')
    const store = new DshBlobStore({ directory: fx.directory })
    store.writeBytes('Doc.txt', Buffer.from('orig'))

    const origReaddir = fs.readdirSync
    let injected = false
    const spy = t.mock.method(fs, 'readdirSync', (p, opts) => {
      if (!injected && path.resolve(String(p)) === fx.directory) {
        injected = true
        throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' })
      }
      return origReaddir(p, opts)
    })
    try {
      assert.throws(
        () => store.tx(() => {
          store.writeBytes('Doc.txt', Buffer.from('mut'))
        }),
        { code: 'EACCES' },
      )
      assert.equal(injected, true)
    } finally {
      spy.mock.restore()
    }
    assert.equal(store.readText('Doc.txt'), 'orig')
  }

  // Part B: Case-sensitive Unicode-normalizing directory:
  // NFC 'Caf\u00e9' and NFD 'Cafe\u0301' alias to the SAME file, while lowercase 'caf\u00e9' is DISTINCT!
  {
    const fx = makeFixture(t, 'dsh-r10-pir7-6-unorm-')
    const nfcName = 'Caf\u00e9'
    const nfdName = 'Cafe\u0301'
    const lowerName = 'caf\u00e9'
    assert.notEqual(nfcName, nfdName)
    assert.equal(nfcName.normalize('NFC'), nfdName.normalize('NFC'))

    const dir = fx.directory
    fs.writeFileSync(path.join(dir, nfcName), 'orig-cafe-upper', { mode: 0o600 })
    fs.writeFileSync(path.join(dir, lowerName), 'orig-cafe-lower', { mode: 0o600 })
    const stUpper = fs.lstatSync(path.join(dir, nfcName), { bigint: true })
    const stLower = fs.lstatSync(path.join(dir, lowerName), { bigint: true })
    if (stUpper.dev === stLower.dev && stUpper.ino === stLower.ino) {
      // Host filesystem is case-insensitive (e.g. Windows NTFS), so Café and café collapse into one entry.
      return
    }

    // Model a case-sensitive Unicode-normalizing filesystem: map any path segment in `dir`
    // to an existing entry with identical exact-case NFC form!
    const resolveUnorm = p => {
      const str = path.resolve(String(p))
      if (path.dirname(str) !== dir) return p
      const base = path.basename(str)
      if (base.startsWith('.')) return p
      try {
        const entries = fs.readdirSync(dir)
        const match = entries.find(e => e.normalize('NFC') === base.normalize('NFC'))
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
      t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(resolveUnorm(p), opts)),
      t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(resolveUnorm(p), flags, mode)),
      t.mock.method(fs, 'renameSync', (a, b) => origRename(resolveUnorm(a), resolveUnorm(b))),
      t.mock.method(fs, 'unlinkSync', p => origUnlink(resolveUnorm(p))),
      t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(resolveUnorm(p), opts)),
    ]
    try {
      const store = new DshBlobStore({ directory: dir })
      assert.throws(
        () => store.tx(() => {
          store.delete(nfcName)
          store.writeBytes(nfdName, Buffer.from('mut-nfd-replacement'))
          store.writeBytes(lowerName, Buffer.from('mut-lower'))
          throw new Error('abort-unorm-tx')
        }),
        /abort-unorm-tx/,
      )
    } finally {
      for (let i = spies.length - 1; i >= 0; i--) spies[i].mock.restore()
    }

    // Both NFC 'Café' AND lowercase 'café' must restore their exact original bytes,
    // with NO stray NFD duplicate left behind!
    const finalEntries = fs.readdirSync(dir).filter(n => !n.startsWith('.'))
    assert.deepEqual(finalEntries.sort(), [nfcName, lowerName].sort())
    assert.equal(fs.readFileSync(path.join(dir, nfcName), 'utf8'), 'orig-cafe-upper')
    assert.equal(fs.readFileSync(path.join(dir, lowerName), 'utf8'), 'orig-cafe-lower')
  }
})

// ---------------------------------------------------------------------------
// 13. [Pi R7 P1 #7]
//     Backfill scope.json on healthy writable reopen & inspect(), so wiping the
//     directory later stays in files mode and recovers cleanly under auto open.
// ---------------------------------------------------------------------------
test('Pi R7 #7: healthy writable reopen & inspect() backfills missing scope.json for both canonical and legacy witnesses', async t => {
  const fx = makeFixture(t, 'dsh-r10-pir7-7-backfill-')
  const ad1 = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'files',
  })
  const l1 = ad1.openLedger({
    fileName: 'backfill.json',
    codec: null,
    validate: genericValidate,
    validateUpdate: genericUpdateValidate,
  })
  const doc1 = l1.compareAndSwap(0, () => ({ revision: 1, tag: 'backfill-ok' }))
  await ad1.close()

  const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'backfill.json')
  const scopePath = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding, 'scope.json')
  assert.equal(fs.existsSync(scopePath), true)
  fs.unlinkSync(scopePath)
  assert.equal(fs.existsSync(scopePath), false)

  // Reopen writable in auto mode (backfill.json is present on disk) and inspect()
  const ad2 = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'auto',
  })
  try {
    assert.equal(ad2._storage, null)
    const l2 = ad2.openLedger({
      fileName: 'backfill.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    // Delete scope.json AFTER openLedger() too, to prove inspect() itself backfills!
    if (fs.existsSync(scopePath)) fs.unlinkSync(scopePath)
    assert.equal(l2.inspect().presence.state, 'READY')
    assert.equal(fs.existsSync(scopePath), true, 'inspect() on healthy writable store must backfill missing scope.json')
    const scope = JSON.parse(fs.readFileSync(scopePath, 'utf8'))
    assert.equal(scope.directoryBinding, witnessDirectoryBinding(fx.directory))
  } finally {
    await ad2.close()
  }

  // Now wipe workflow directory and reopen under auto -> stays files mode & restores doc1!
  fs.rmSync(fx.directory, { recursive: true, force: true })
  fs.mkdirSync(fx.directory, { recursive: true, mode: 0o700 })
  const ad3 = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'auto',
  })
  try {
    assert.equal(ad3._storage, null, 'backfilled scope.json must keep wiped dir in files mode')
    const l3 = ad3.openLedger({
      fileName: 'backfill.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const insp = l3.inspect()
    assert.equal(insp.presence.state, 'BOTH_GRAPHS_LOST')
    l3.restore(l3.recoveryPlan(insp).expectedWitnessChecksum)
    assert.deepEqual(l3.read(), doc1)
  } finally {
    await ad3.close()
  }
})

// ---------------------------------------------------------------------------
// 14. [Pi R7 P2 #9]
//     Check isReservedLedgerKey strictly inside #withFilesReadIsolation and
//     never cache transient PREPARED witness observations in reservedLedgerFilesByDir.
// ---------------------------------------------------------------------------
test('Pi R7 #9: transient PREPARED witness is fenced by #withFilesReadIsolation and never cached in memory', async t => {
  const fx = makeFixture(t, 'dsh-r10-pir7-9-prepared-cache-')
  const cfg = {
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'files',
  }
  const adA = createDshStorageAdapter(cfg)
  const adB = createDshStorageAdapter(cfg)
  try {
    const ledgerA = adA.openLedger({
      fileName: 'transient.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const targetPath = path.join(fx.directory, 'transient.json')
    let observedFromOtherAdapter = null
    const origLink = fs.linkSync
    let injected = false
    const linkSpy = t.mock.method(fs, 'linkSync', (src, dst) => {
      if (!injected && path.resolve(String(dst)) === targetPath) {
        injected = true
        // Right here, rev-1 PREPARED witness exists on disk, while adapter A holds .blobs-tx.lock!
        // Adapter B MUST hit EBUSY (fenced by #withFilesReadIsolation) rather than observing
        // the transient PREPARED witness as WORKFLOW_STORAGE_RESERVED_PATH outside the lock!
        try {
          adB.blobs.exists('transient.json')
        } catch (err) {
          observedFromOtherAdapter = err
        }
        throw Object.assign(new Error('EIO: abort before publish'), { code: 'EIO' })
      }
      return origLink(src, dst)
    })
    try {
      assert.throws(() => ledgerA.compareAndSwap(0, () => ({ revision: 1 })), { code: 'EIO' })
    } finally {
      linkSpy.mock.restore()
    }

    assert.equal(injected, true)
    assert.equal(
      observedFromOtherAdapter?.code,
      'EBUSY',
      'concurrent adapter B must be fenced by #withFilesReadIsolation (EBUSY), never observe transient PREPARED witness outside lock',
    )
    // After pre-publish abort cleaned up PREPARED witness, ZERO stale reservation remains!
    assert.equal(isReservedLedgerKey(fx.directory, 'transient.json'), false)
    assert.equal(adB.blobs.exists('transient.json'), false)
    adB.blobs.writeBytes('transient.json', Buffer.from('public-after-abort'))
    assert.equal(adB.blobs.readText('transient.json'), 'public-after-abort')
  } finally {
    await adA.close()
    await adB.close()
  }
})

// ---------------------------------------------------------------------------
// 15. [Pi R7 P2 #10]
//     Phase 2 rollback ignores ONLY ENOENT — EBUSY/ENOTEMPTY/EIO are recorded
//     in rollbackErrors -> throws AggregateError & leaves .blobs-tx.epoch ODD!
// ---------------------------------------------------------------------------
test('Pi R7 #10: Phase 2 rollback records EBUSY and ENOTEMPTY in rollbackErrors, throws AggregateError, and leaves epoch ODD rollback_failed', t => {
  for (const errCode of ['EBUSY', 'ENOTEMPTY']) {
    const fx = makeFixture(t, `dsh-r10-pir7-10-${errCode}-`)
    const store = new DshBlobStore({ directory: fx.directory })
    const newDir = path.join(fx.directory, 'fresh-sub')

    const origRmdir = fs.rmdirSync
    let injected = false
    const spy = t.mock.method(fs, 'rmdirSync', p => {
      if (!injected && path.resolve(String(p)) === newDir) {
        injected = true
        throw Object.assign(new Error(`${errCode}: cannot remove created dir`), { code: errCode })
      }
      return origRmdir(p)
    })
    let caught = null
    try {
      try {
        store.tx(() => {
          store.writeBytes('fresh-sub/item.txt', Buffer.from('hello'))
          throw new Error(`abort-phase2-${errCode}`)
        })
      } catch (err) {
        caught = err
      }
    } finally {
      spy.mock.restore()
    }

    assert.equal(injected, true)
    assert.ok(caught instanceof AggregateError, `Phase 2 ${errCode} must throw AggregateError`)
    assert.ok(caught.errors.some(e => e?.code === errCode))
    const ep = readBlobsTxEpoch(fx.directory)
    assert.equal(ep.seq % 2, 1, `Phase 2 ${errCode} must leave .blobs-tx.epoch ODD`)
    assert.equal(ep.state, 'rollback_failed')
  }
})

// ---------------------------------------------------------------------------
// 16. [Pi R7 P2 #12]
//     Closed shared-SQLite SqliteFlowJournalStore rejects ALL ops (reads,
//     writes, tx, early-return queries) with WORKFLOW_STORAGE_CLOSED while
//     keeping the shared WorkflowDatabase open for sibling handles.
// ---------------------------------------------------------------------------
test('Pi R7 #12: closed shared-SQLite journal rejects all ops with WORKFLOW_STORAGE_CLOSED while keeping shared DB healthy', async t => {
  const fx = makeFixture(t, 'dsh-r10-pir7-12-closed-journal-')
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    const j1 = adapter.openJournal()
    const j2 = adapter.openJournal()
    j1.setIndexVersion('scopeA', 'v1')
    assert.equal(j2.getIndexVersion('scopeA'), 'v1')

    j1.close()
    // Idempotent second close() succeeds
    j1.close()

    const closedOps = [
      () => j1.tx(() => 'nope'),
      () => j1.getInvocation('inv1'),
      () => j1.bindInvocation({ id: 'inv1', hook: 'betweenUnits', scope: 's', profile: 'p', status: 'running' }, {}),
      () => j1.saveInvocation({ id: 'inv1', status: 'done' }),
      () => j1.findLatestActiveInvocation('betweenUnits', 's'),
      () => j1.findDetachedBoundaries(),
      () => j1.findInvocationByField('betweenUnits', 's', 'a', NaN),
      () => j1.findLatestInvocationWithField('betweenUnits', 's', 'a'),
      () => j1.findLatestActiveStageInvocation('s', 'st'),
      () => j1.findReadyWaitingInputInvocation(),
      () => j1.listRunningInvocations(),
      () => j1.getBindingProfile('p'),
      () => j1.getStep('inv1', '0'),
      () => j1.listStepKeys('inv1'),
      () => j1.listStepsOrdered('inv1'),
      () => j1.startStep('inv1', '0', 'h'),
      () => j1.finishStep('inv1', '0', 'h', {}),
      () => j1.copyStep('inv2', { k: '0', hash: 'h', phase: 'done', value: null }),
      () => j1.countSteps('inv1'),
      () => j1.appendEvent('ev1', 's', 'kind', {}),
      () => j1.hasWaitEvent('s', 'inv1', 'w'),
      () => j1.putMaterial('m1', 's', 'kind', 'prev', 'body'),
      () => j1.queryEntries('event', []),
      () => j1.readMaterial('m1', []),
      () => j1.getOwner('s'),
      () => j1.setOwner('s', 'o', 1),
      () => j1.hasSource('src1'),
      () => j1.markSource('src1', 's'),
      () => j1.getIndexVersion('scopeA'),
      () => j1.setIndexVersion('scopeA', 'v2'),
      () => j1.getScriptRecovery('origin', 'ev1'),
      () => j1.recordScriptRecovery('origin', 'bh', Buffer.from('x'), { sha256: 'a', provenance: 'p', extends: undefined }),
    ]
    for (const op of closedOps) {
      assert.throws(op, { code: 'WORKFLOW_STORAGE_CLOSED' })
    }

    // Sibling handle j2 on the shared SQLite DB remains 100% functional!
    assert.equal(j2.getIndexVersion('scopeA'), 'v1')
    j2.setIndexVersion('scopeA', 'v2')
    assert.equal(j2.getIndexVersion('scopeA'), 'v2')

    // Standalone SqliteFlowJournalStore also rejects after close()
    const standaloneDir = path.join(fx.storageRoot, 'standalone-j')
    fs.mkdirSync(standaloneDir, { recursive: true, mode: 0o700 })
    const sj = new SqliteFlowJournalStore({ directory: standaloneDir })
    sj.setIndexVersion('k', '1')
    sj.close()
    assert.throws(() => sj.getIndexVersion('k'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => sj.readMaterial('m', []), { code: 'WORKFLOW_STORAGE_CLOSED' })
  } finally {
    await adapter.close()
  }
})
