// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createDshHost } from '../adapter/dsh-host.mjs'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { DshBlobStore } from '../adapter/blob-store.mjs'
import { createDshWorkspaceAdapter, resolveWorkspaceTarget } from '../adapter/tools-adapter.mjs'
import {
  artifactCurrentIdentity,
  artifactProof,
  readArtifactIdentity,
  realProjectPath as artifactsRealProjectPath,
} from '../artifacts.mjs'
import { TrackedGraphStore, graphWitnessBinding } from '../graph-presence.mjs'
import { realProjectPath as platformRealProjectPath } from '../platform/evidence.mjs'
import { pathContains, relativeWithin, withinWorkspace } from '../platform/fs.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  FileGraphStore,
  WORKFLOW_FORMAT_FILE,
  acquireBlobsTxLease,
  blobsTxOwnerKeys,
  isReservedLedgerKey,
  isReservedPhysicalStorageKey,
  readBlobsTxEpoch,
  registerReservedLedgerFile,
  storePathKey,
} from '../platform/store.mjs'
import { WorkflowDatabase } from '../workflow-database.mjs'
import { digest } from 'unitflow-core/graph'
import {
  admitWorkflowRelease,
  graphView,
  openWorkflowStorage,
  readStored,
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


function makeFixture(t, prefix = 'dsh-r12-storage-') {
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
// 1. [DSH R12 #5 (P2)]
//    Read-only files operations MUST NEVER create persistent lockfiles
//    (.blobs-tx.lock, .workflow-open.lock, .transaction-graph.lock) or mutate
//    the workflow directory.
// ---------------------------------------------------------------------------
test('DSH R12 #5: read-only files adapter and checkOnly admitRelease create ZERO lockfiles (.blobs-tx.lock / .workflow-open.lock)', async t => {
  const release = makeRelease('2.0.0')

  // Part A: Exact R12 #5 counterexample — files-mode dir containing ONLY note.txt
  for (const storageFormat of ['files', 'auto']) {
    const fx = makeFixture(t, `dsh-r12-5a-ro-${storageFormat}-`)
    const noteBody = 'hello read-only world'
    const noteSha = sha256(noteBody)
    fs.writeFileSync(path.join(fx.directory, 'note.txt'), noteBody, { mode: 0o600 })
    assert.deepEqual(fs.readdirSync(fx.directory), ['note.txt'])

    const ro = createDshStorageAdapter(
      {
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat,
      },
      { readOnly: true },
    )
    try {
      // Exercise ALL read-only blob methods
      assert.equal(ro.blobs.exists('note.txt'), true)
      assert.equal(ro.blobs.exists('missing.txt'), false)
      assert.equal(ro.blobs.exists(''), true)
      assert.equal(ro.blobs.readText('note.txt'), noteBody)
      assert.equal(Buffer.from(ro.blobs.readBytes('note.txt')).toString('utf8'), noteBody)
      assert.equal(Buffer.from(ro.blobs.readRange('note.txt', 0, 5)).toString('utf8'), 'hello')
      assert.equal(ro.blobs.stat('note.txt')?.size, Buffer.byteLength(noteBody))
      assert.equal(ro.blobs.stat('')?.isDirectory, true)
      assert.equal(ro.blobs.stat('missing.txt'), null)
      assert.deepEqual(ro.blobs.list(''), ['note.txt'])
      assert.equal(ro.blobs.usageBytes(''), Buffer.byteLength(noteBody))
      assert.equal(ro.blobs.refFor('note.txt'), path.join(fx.directory, 'note.txt'))
      assert.equal(ro.blobs.keyFromRef(path.join(fx.directory, 'note.txt')), 'note.txt')
      assert.equal(ro.blobs.generation(), null)
      assert.equal(ro.blobs.withReadIsolation(() => ro.blobs.readText('note.txt')), noteBody)

      // Exercise ALL read-only evidence methods
      assert.equal(ro.evidence.readText('ledger', 'note.txt'), noteBody)
      const current = ro.evidence.current('ledger', { kind: 'artifact', ref: 'note.txt', sha256: noteSha })
      assert.equal(current.status, 'UNCHANGED')
      assert.equal(current.currentSha256, noteSha)
      const proof = ro.evidence.verify('ledger', { kind: 'artifact', ref: 'note.txt', sha256: noteSha })
      assert.equal(proof.sha256, noteSha)
      assert.equal(ro.evidence.same('ledger', 'note.txt', path.join(fx.directory, 'note.txt')), true)

      // Exercise release checks + ledger inspect
      assert.equal(ro.hasFrozenRelease(), false)
      ro.admitRelease(release, { checkOnly: true })
      const ledger = ro.openLedger({
        fileName: 'dynamic-context.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      try {
        assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED')
        assert.equal(ledger.read(), null)
      } finally {
        ledger.close()
      }

      // Mutating methods reject cleanly without creating lockfiles
      assert.throws(() => ro.admitRelease(release), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
      assert.throws(() => ro.blobs.writeBytes('new.txt', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
      assert.throws(() => ro.blobs.delete('note.txt'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
      assert.throws(() => ro.blobs.tx(() => {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })

      // Directory MUST still contain ONLY note.txt — ZERO lockfiles or metadata files!
      assert.deepEqual(
        fs.readdirSync(fx.directory),
        ['note.txt'],
        `${storageFormat} read-only operations must leave ZERO lockfiles (.blobs-tx.lock / .workflow-open.lock)`,
      )
      assert.equal(fs.existsSync(path.join(fx.storageRoot, '.dsh')), false)
    } finally {
      await ro.close()
    }
    assert.deepEqual(fs.readdirSync(fx.directory), ['note.txt'])
  }

  // Part B: Direct admitWorkflowRelease(..., { checkOnly: true }) & { readOnly: true } never create .workflow-open.lock
  {
    const fx = makeFixture(t, 'dsh-r12-5b-admit-checkonly-')
    fs.writeFileSync(path.join(fx.directory, 'note.txt'), 'clean', { mode: 0o600 })
    admitWorkflowRelease(
      { projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, directory: fx.directory },
      null,
      release,
      { checkOnly: true },
    )
    assert.deepEqual(fs.readdirSync(fx.directory), ['note.txt'], 'checkOnly must never create .workflow-open.lock')

    assert.throws(
      () => admitWorkflowRelease(
        { projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, directory: fx.directory },
        null,
        release,
        { readOnly: true },
      ),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    assert.deepEqual(fs.readdirSync(fx.directory), ['note.txt'], 'readOnly admitWorkflowRelease must never create .workflow-open.lock')

    // Downgrade check under checkOnly: true still enforces compatibility without creating .workflow-open.lock
    admitWorkflowRelease(
      { projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, directory: fx.directory },
      null,
      makeRelease('2.0.0'),
    )
    fs.rmSync(path.join(fx.directory, '.workflow-open.lock'), { force: true })
    assert.throws(
      () => admitWorkflowRelease(
        { projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, directory: fx.directory },
        null,
        makeRelease('1.0.0'),
        { checkOnly: true },
      ),
      { code: 'WORKFLOW_PLUGIN_DOWNGRADE' },
    )
    assert.equal(
      fs.existsSync(path.join(fx.directory, '.workflow-open.lock')),
      false,
      'checkOnly downgrade detection must not create .workflow-open.lock',
    )
  }

  // Part C: Direct DshBlobStore({ readOnly: true }) seqlock safety — busy owner, rollback_failed epoch, and rejected writes
  {
    const fx = makeFixture(t, 'dsh-r12-5c-seqlock-')
    fs.writeFileSync(path.join(fx.directory, 'note.txt'), 'seqlock-data', { mode: 0o600 })
    const roStore = new DshBlobStore({ directory: fx.directory, readOnly: true })
    assert.equal(roStore.exists('note.txt'), true)
    assert.equal(roStore.readText('note.txt'), 'seqlock-data')
    assert.throws(() => roStore.writeBytes('x.txt', Buffer.from('no')), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => roStore.delete('note.txt'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => roStore.tx(() => {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.deepEqual(fs.readdirSync(fx.directory), ['note.txt'])

    // Stranded rollback_failed odd epoch fails closed without creating .blobs-tx.lock
    const epochPath = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)
    fs.writeFileSync(
      epochPath,
      JSON.stringify({ seq: 3, state: 'rollback_failed', txId: 'r12-odd' }) + '\n',
      { mode: 0o600 },
    )
    assert.throws(() => roStore.readText('note.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.equal(fs.existsSync(path.join(fx.directory, '.blobs-tx.lock')), false)
    fs.unlinkSync(epochPath)

    // Active writer lease (.blobs-tx.lock.owner) fails closed with WORKFLOW_STORAGE_BUSY (never throws null!)
    const lease = acquireBlobsTxLease(fx.directory)
    try {
      assert.throws(() => roStore.readText('note.txt'), { code: 'WORKFLOW_STORAGE_BUSY' })
    } finally {
      lease.release()
    }
    assert.equal(roStore.readText('note.txt'), 'seqlock-data')
  }

  // Part D: OS-enforced read-only directory (0o500) works cleanly with read-only adapter
  if (process.platform !== 'win32' && typeof process.getuid === 'function' && process.getuid() !== 0) {
    const fx = makeFixture(t, 'dsh-r12-5d-chmod500-')
    fs.writeFileSync(path.join(fx.directory, 'note.txt'), 'immutable-dir-note', { mode: 0o400 })
    fs.chmodSync(fx.directory, 0o500)
    try {
      const ro = createDshStorageAdapter(
        {
          projectRoot: fx.projectRoot,
          storageRoot: fx.storageRoot,
          directory: fx.directory,
          storageFormat: 'files',
        },
        { readOnly: true },
      )
      try {
        assert.equal(ro.blobs.exists('note.txt'), true)
        assert.equal(ro.blobs.readText('note.txt'), 'immutable-dir-note')
        ro.admitRelease(release, { checkOnly: true })
        assert.equal(ro.evidence.readText('ledger', 'note.txt'), 'immutable-dir-note')
        assert.deepEqual(fs.readdirSync(fx.directory), ['note.txt'])
      } finally {
        await ro.close()
      }
    } finally {
      fs.chmodSync(fx.directory, 0o700)
    }
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R12 #6 (P2)]
//    Standalone read-only SQLite evidence MUST resolve stored artifacts from
//    the adapter's own read-only SQLite handle when the writer is closed
//    (without polluting the global writer registry).
// ---------------------------------------------------------------------------
test('DSH R12 #6: standalone read-only SQLite evidence reads, verifies, and matches stored artifacts with writer closed', async t => {
  const fx = makeFixture(t, 'dsh-r12-6-ro-sqlite-ev-')
  const noteBody = 'test note'
  const noteSha = sha256(noteBody)
  const wrongSha = sha256('wrong content')
  const nestedBody = 'nested virtual payload'
  const nestedSha = sha256(nestedBody)
  const deletedBody = 'deleted artifact'
  const deletedSha = sha256(deletedBody)

  // 1. Write artifacts in SQLite mode and close writer completely
  const writer = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    writer.blobs.writeBytes('audit-note.txt', Buffer.from(noteBody))
    writer.blobs.writeBytes('nested/deep/report.txt', Buffer.from(nestedBody))
    writer.blobs.writeBytes('deleted-note.txt', Buffer.from(deletedBody))
    writer.blobs.delete('deleted-note.txt')
  } finally {
    await writer.close()
  }

  // Confirm physical files do not exist on disk and global writer registry is empty for this dir
  assert.equal(fs.existsSync(path.join(fx.directory, 'audit-note.txt')), false)
  assert.equal(fs.existsSync(path.join(fx.directory, 'nested')), false)
  assert.equal(workflowLocation(path.join(fx.directory, 'audit-note.txt')), undefined)

  // Plant a stale physical file matching the deleted/tombstoned key to verify tombstone enforcement too
  fs.writeFileSync(path.join(fx.directory, 'deleted-note.txt'), deletedBody, { mode: 0o600 })

  // 2. Open standalone read-only SQLite adapter (test both auto and explicit sqlite formats)
  for (const storageFormat of ['auto', 'sqlite']) {
    const ro = createDshStorageAdapter(
      {
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat,
      },
      { readOnly: true },
    )
    try {
      assert.ok(ro._storage, `${storageFormat}: must open SQLite handle`)
      assert.equal(ro._storage.readOnly, true)
      assert.equal(ro._storage.db.readOnly, true)

      // Standalone read-only handle MUST NOT pollute the global writer registry
      assert.equal(
        workflowLocation(path.join(fx.directory, 'audit-note.txt')),
        undefined,
        'standalone read-only handle must not register in global writer registry',
      )

      // Exact R12 #6 counterexample: blobs.readText AND evidence.* MUST agree on the same adapter!
      assert.equal(ro.blobs.readText('audit-note.txt'), noteBody)
      assert.equal(ro.evidence.readText('ledger', 'audit-note.txt'), noteBody)
      assert.equal(
        ro.evidence.readText('ledger', { kind: 'artifact', ref: 'audit-note.txt', sha256: noteSha }),
        noteBody,
      )

      const cur = ro.evidence.current('ledger', { kind: 'artifact', ref: 'audit-note.txt', sha256: noteSha })
      assert.equal(cur.status, 'UNCHANGED', 'evidence.current() must report UNCHANGED, not MISSING')
      assert.equal(cur.currentSha256, noteSha)
      assert.equal(cur.acceptedSha256, noteSha)
      assert.equal(cur.ref, path.join(fx.directory, 'audit-note.txt'))

      const curChanged = ro.evidence.current('ledger', { kind: 'artifact', ref: 'audit-note.txt', sha256: wrongSha })
      assert.equal(curChanged.status, 'CHANGED')
      assert.equal(curChanged.currentSha256, noteSha)

      const proof = ro.evidence.verify('ledger', { kind: 'artifact', ref: 'audit-note.txt', sha256: noteSha })
      assert.equal(proof.sha256, noteSha)
      assert.equal(proof.path, path.join(fx.directory, 'audit-note.txt'))
      assert.throws(
        () => ro.evidence.verify('ledger', { kind: 'artifact', ref: 'audit-note.txt', sha256: wrongSha }),
        { code: 'ARTIFACT_CHANGED_OR_HASH_MISMATCH' },
      )

      assert.equal(ro.evidence.same('ledger', 'audit-note.txt', path.join(fx.directory, 'audit-note.txt')), true)
      assert.equal(ro.evidence.same('ledger', 'audit-note.txt', 'nested/deep/report.txt'), false)

      // Virtual nested directory artifact in SQLite (no physical parent dirs on disk)
      assert.equal(ro.evidence.readText('ledger', 'nested/deep/report.txt'), nestedBody)
      const nestedCur = ro.evidence.current('ledger', { kind: 'artifact', ref: 'nested/deep/report.txt', sha256: nestedSha })
      assert.equal(nestedCur.status, 'UNCHANGED')
      assert.equal(nestedCur.currentSha256, nestedSha)
      const nestedProof = ro.evidence.verify('ledger', { kind: 'artifact', ref: 'nested/deep/report.txt', sha256: nestedSha })
      assert.equal(nestedProof.sha256, nestedSha)
      assert.equal(ro.evidence.same('ledger', 'nested/deep/report.txt', './nested/deep/report.txt'), true)

      // Tombstoned artifact MUST stay MISSING / ENOENT even with stale physical file on disk
      const delCur = ro.evidence.current('ledger', { kind: 'artifact', ref: 'deleted-note.txt', sha256: deletedSha })
      assert.equal(delCur.status, 'MISSING')
      assert.throws(() => ro.evidence.readText('ledger', 'deleted-note.txt'), { code: 'ENOENT' })
      assert.throws(
        () => ro.evidence.verify('ledger', { kind: 'artifact', ref: 'deleted-note.txt', sha256: deletedSha }),
        { code: 'ENOENT' },
      )

      // Truly absent artifact still reports MISSING / ENOENT
      const absentCur = ro.evidence.current('ledger', { kind: 'artifact', ref: 'absent.txt', sha256: noteSha })
      assert.equal(absentCur.status, 'MISSING')
      assert.equal(absentCur.ref, 'absent.txt')
      assert.throws(() => ro.evidence.readText('ledger', 'absent.txt'), { code: 'ENOENT' })

      // Direct artifacts.mjs & workflow-io.mjs helpers accept { db } and { storage }
      const idByDb = readArtifactIdentity(
        fx.directory,
        { kind: 'artifact', ref: 'audit-note.txt' },
        undefined,
        { db: ro._storage.db },
      )
      assert.equal(idByDb.sha256, noteSha)
      const proofByStorage = artifactProof(
        fx.directory,
        { kind: 'artifact', ref: 'audit-note.txt', sha256: noteSha },
        undefined,
        { storage: ro._storage },
      )
      assert.equal(proofByStorage.sha256, noteSha)
      const curByDb = artifactCurrentIdentity(
        fx.directory,
        { kind: 'artifact', ref: 'audit-note.txt', sha256: noteSha },
        undefined,
        { db: ro._storage.db },
      )
      assert.equal(curByDb.status, 'UNCHANGED')
      assert.equal(
        readStored(path.join(fx.directory, 'audit-note.txt'), 'utf8', { db: ro._storage.db }),
        noteBody,
      )
    } finally {
      await ro.close()
    }
  }

  // 3. Concurrent in-process writer uncommitted transaction MUST NOT leak into standalone read-only evidence!
  {
    const liveWriter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
    })
    const ro = createDshStorageAdapter(
      {
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'sqlite',
      },
      { readOnly: true },
    )
    try {
      assert.throws(
        () => liveWriter.blobs.tx(() => {
          liveWriter.blobs.writeBytes('audit-note.txt', Buffer.from('uncommitted-writer-draft'))
          liveWriter.blobs.writeBytes('uncommitted-only.txt', Buffer.from('secret-uncommitted'))
          // Read-only adapter MUST read from its own SQLite connection, seeing only committed data
          assert.equal(ro.blobs.readText('audit-note.txt'), noteBody)
          assert.equal(ro.evidence.readText('ledger', 'audit-note.txt'), noteBody)
          assert.equal(
            ro.evidence.current('ledger', { kind: 'artifact', ref: 'audit-note.txt', sha256: noteSha }).status,
            'UNCHANGED',
          )
          assert.equal(
            ro.evidence.current('ledger', { kind: 'artifact', ref: 'uncommitted-only.txt', sha256: sha256('secret-uncommitted') }).status,
            'MISSING',
          )
          assert.throws(() => ro.evidence.readText('ledger', 'uncommitted-only.txt'), { code: 'ENOENT' })
          throw new Error('abort-uncommitted')
        }),
        /abort-uncommitted/,
      )
    } finally {
      await ro.close()
      await liveWriter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 3. [DSH R12 #7 (P2)]
//    Opening a read-only SQLite ledger MUST NOT depend on an external .dsh
//    witness directory, and FileGraphStore/TrackedGraphStore with readOnly:true
//    MUST tolerate absent directories cleanly without mkdir or ENOENT.
// ---------------------------------------------------------------------------
test('DSH R12 #7: read-only SQLite openLedger() + inspect() returns READY rev 1 when external .dsh tree is absent', async t => {
  const fx = makeFixture(t, 'dsh-r12-7-ro-sqlite-no-dsh-')
  const doc1Default = { revision: 1, label: 'sqlite-default-v1' }
  const doc1Named = { revision: 1, label: 'sqlite-named-v1' }
  const dshDir = path.join(fx.storageRoot, '.dsh')

  // 1. Commit rev 1 in SQLite for both default and named ledgers, then close writer
  const writer = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    const defLedger = writer.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    assert.deepEqual(defLedger.compareAndSwap(0, () => doc1Default), doc1Default)
    defLedger.close()

    const namedLedger = writer.openLedger({
      fileName: 'custom-ledger.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    assert.deepEqual(namedLedger.compareAndSwap(0, () => doc1Named), doc1Named)
    namedLedger.close()

    // Even writable SQLite openLedger() should not create external files-mode witness dirs
    assert.equal(fs.existsSync(path.join(dshDir, 'workflow-witnesses-v1')), false)
  } finally {
    await writer.close()
  }

  // 2. Remove the ENTIRE external .dsh tree while keeping workflow.sqlite + .workflow-storage-v1 intact
  fs.rmSync(dshDir, { recursive: true, force: true })
  assert.equal(fs.existsSync(dshDir), false)
  assert.equal(fs.existsSync(path.join(fx.directory, 'workflow.sqlite')), true)
  assert.equal(fs.existsSync(path.join(fx.directory, '.workflow-storage-v1')), true)

  // 3. Reopen read-only in BOTH auto and sqlite formats: openLedger() + inspect() + read() MUST succeed with READY!
  for (const storageFormat of ['auto', 'sqlite']) {
    const ro = createDshStorageAdapter(
      {
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat,
      },
      { readOnly: true },
    )
    try {
      const defLedger = ro.openLedger({
        fileName: 'dynamic-context.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      try {
        const insp = defLedger.inspect()
        assert.equal(insp.presence.state, 'READY')
        assert.equal(insp.presence.previouslyCommitted, true)
        assert.equal(insp.presence.revision, 1)
        assert.deepEqual(defLedger.read(), doc1Default)
        const plan = defLedger.recoveryPlan(insp)
        assert.equal(plan.recoveryRequired, false)
        assert.equal(plan.canRestore, true)
        assert.equal(plan.restoreRevision, 1)
        assert.throws(
          () => defLedger.compareAndSwap(1, prev => ({ revision: prev.revision + 1, label: 'nope' })),
          { code: 'READ_ONLY_TRANSACTION_STORE' },
        )
        assert.throws(() => defLedger.restore(plan.expectedWitnessChecksum), { code: 'READ_ONLY_TRANSACTION_STORE' })
      } finally {
        defLedger.close()
      }

      const namedLedger = ro.openLedger({
        fileName: 'custom-ledger.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      try {
        const insp = namedLedger.inspect()
        assert.equal(insp.presence.state, 'READY')
        assert.equal(insp.presence.revision, 1)
        assert.deepEqual(namedLedger.read(), doc1Named)
      } finally {
        namedLedger.close()
      }

      // .dsh MUST remain absent!
      assert.equal(fs.existsSync(dshDir), false, `${storageFormat} read-only SQLite openLedger() must NOT recreate .dsh`)
    } finally {
      await ro.close()
    }
  }

  // 4. Direct TrackedGraphStore + graphView(new FileGraphStore(fields), fields, roDb) also works with absent .dsh!
  {
    const roStorage = openWorkflowStorage({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      readOnly: true,
    })
    assert.ok(roStorage)
    try {
      const directTracked = new TrackedGraphStore(
        {
          projectRoot: fx.storageRoot,
          directory: fx.directory,
          fileName: 'dynamic-context.json',
          readOnly: true,
          codec: null,
          validator: genericValidate,
          updateValidator: genericUpdateValidate,
        },
        fields => graphView(new FileGraphStore(fields), fields, roStorage.db),
      )
      const insp = directTracked.inspect()
      assert.equal(insp.presence.state, 'READY')
      assert.equal(insp.presence.revision, 1)
      assert.deepEqual(directTracked.read(), doc1Default)
      assert.equal(fs.existsSync(dshDir), false, 'direct read-only TrackedGraphStore + FileGraphStore must NOT create .dsh')
    } finally {
      roStorage.close()
    }
  }

  // 5. FileGraphStore({ readOnly: true }) & read-only files adapter tolerate absent dirs while still rejecting symlinks/swaps
  {
    const fx2 = makeFixture(t, 'dsh-r12-7-absent-ro-fgs-')
    const absentDir = path.join(fx2.storageRoot, 'not-yet-created', 'nested')

    const roFgs = new FileGraphStore({
      projectRoot: fx2.storageRoot,
      directory: absentDir,
      fileName: 'dynamic-context.json',
      readOnly: true,
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    assert.equal(fs.existsSync(path.join(fx2.storageRoot, 'not-yet-created')), false)
    assert.equal(roFgs.read(), null)
    assert.throws(() => roFgs.compareAndSwap(0, () => ({ revision: 1 })), { code: 'READ_ONLY_TRANSACTION_STORE' })

    // Read-only files adapter on absent workflow dir opens ledger cleanly without creating dirs
    const roAdapter = createDshStorageAdapter(
      {
        projectRoot: fx2.projectRoot,
        storageRoot: fx2.storageRoot,
        directory: absentDir,
        storageFormat: 'auto',
      },
      { readOnly: true },
    )
    try {
      const ledger = roAdapter.openLedger({
        fileName: 'dynamic-context.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      try {
        assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED')
        assert.equal(ledger.read(), null)
      } finally {
        ledger.close()
      }
    } finally {
      await roAdapter.close()
    }
    assert.equal(fs.existsSync(path.join(fx2.storageRoot, 'not-yet-created')), false)
    assert.equal(fs.existsSync(path.join(fx2.storageRoot, '.dsh')), false)

    // If an ancestor component later becomes a symlink or non-directory, read() still rejects fail-closed!
    const symlinkTarget = path.join(fx2.base, 'outside')
    fs.mkdirSync(symlinkTarget, { recursive: true, mode: 0o700 })
    const symDir = path.join(fx2.storageRoot, 'sym-parent')
    const roFgsSym = new FileGraphStore({
      projectRoot: fx2.storageRoot,
      directory: path.join(symDir, 'leaf'),
      fileName: 'dynamic-context.json',
      readOnly: true,
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    fs.symlinkSync(symlinkTarget, symDir)
    assert.throws(() => roFgsSym.read(), { code: 'STORE_SYMLINK_OR_NOT_DIRECTORY' })

    // Once real directory & file appear, read() pins directoryIdentity and reads document, then catches inode swap
    fs.mkdirSync(absentDir, { recursive: true, mode: 0o700 })
    const doc = { revision: 1, ok: true }
    fs.writeFileSync(path.join(absentDir, 'dynamic-context.json'), JSON.stringify(doc) + '\n', { mode: 0o600 })
    assert.deepEqual(roFgs.read(), doc)

    // Swap directory inode -> STORE_DIRECTORY_IDENTITY_CHANGED
    const moved = path.join(fx2.storageRoot, 'not-yet-created', 'nested-old')
    fs.renameSync(absentDir, moved)
    fs.mkdirSync(absentDir, { mode: 0o700 })
    fs.writeFileSync(path.join(absentDir, 'dynamic-context.json'), JSON.stringify(doc) + '\n', { mode: 0o600 })
    assert.throws(() => roFgs.read(), { code: 'STORE_DIRECTORY_IDENTITY_CHANGED' })
  }
})

// ---------------------------------------------------------------------------
// 4. [Pi R9 #3 (P1) proactive hardening]
//    Stale canonical witness MUST NOT authorize a graph downgrade:
//    recoveryPlan().canRestore === false and restore() refuses downgrade!
// ---------------------------------------------------------------------------
test('Pi R9 #3: stale canonical rev-1 witness against live rev-2 graph reports canRestore:false and refuses restore() downgrade in files and sqlite modes', async t => {
  for (const storageFormat of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-r12-pir9-3-downgrade-${storageFormat}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat,
    })
    try {
      const ledger = adapter.openLedger({
        fileName: 'dynamic-context.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      const doc1 = ledger.compareAndSwap(0, () => ({ revision: 1, title: 'rev1-old' }))
      const insp1 = ledger.inspect()
      assert.equal(insp1.presence.state, 'READY')
      const rev1WitnessChecksum = insp1.presence.witnessChecksum

      // Snapshot the genuine sealed rev-1 canonical witness bytes
      const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'dynamic-context.json')
      const witnessFile = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding, 'witness.json')
      let savedRev1WitnessBytes
      if (storageFormat === 'files') {
        savedRev1WitnessBytes = fs.readFileSync(witnessFile)
      } else {
        const row = adapter._storage.db.info('.unitflow-ledger/witness')
        savedRev1WitnessBytes = adapter._storage.db.range(row)
      }

      // Advance cleanly to rev 2
      const doc2 = ledger.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'rev2-live' }))
      assert.equal(ledger.inspect().presence.state, 'READY')
      assert.deepEqual(ledger.read(), doc2)

      // Reinstate ONLY the genuine sealed rev-1 canonical witness while live graph remains rev 2
      if (storageFormat === 'files') {
        fs.writeFileSync(witnessFile, savedRev1WitnessBytes, { mode: 0o600 })
      } else {
        adapter._storage.db.transaction(() => {
          adapter._storage.db.put('.unitflow-ledger/witness', savedRev1WitnessBytes)
        })
      }

      const conflict = ledger.inspect()
      assert.equal(conflict.presence.state, 'GRAPH_WITNESS_CONFLICT')
      const plan = ledger.recoveryPlan(conflict)
      assert.equal(plan.recoveryRequired, true)
      assert.equal(
        plan.canRestore,
        false,
        `${storageFormat}: stale canonical rev-1 witness MUST NOT authorize downgrading live rev-2 graph`,
      )
      assert.equal(plan.expectedWitnessChecksum, undefined)
      assert.equal(plan.restoreRevision, undefined)

      // Direct restore() with the genuine rev-1 witness checksum MUST fail closed without downgrading rev 2!
      assert.throws(
        () => ledger.restore(rev1WitnessChecksum),
        { code: 'GRAPH_RECOVERY_WITNESS_CHANGED' },
        `${storageFormat}: restore() MUST refuse to downgrade live rev-2 graph to rev 1`,
      )
      // Verify live rev-2 graph is still completely intact!
      if (storageFormat === 'files') {
        assert.deepEqual(JSON.parse(fs.readFileSync(path.join(fx.directory, 'dynamic-context.json'), 'utf8')), doc2)
      } else {
        const stateRow = adapter._storage.db.info('.unitflow-ledger/state')
        assert.deepEqual(JSON.parse(adapter._storage.db.range(stateRow).toString('utf8')), doc2)
      }
      assert.notDeepEqual(doc1, doc2)
      ledger.close()
    } finally {
      await adapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 5. [Pi R9 #4 (P1) proactive hardening]
//    Files-mode restore() checks stranded ODD .blobs-tx.epoch BEFORE any
//    witness/scope.json mutation (no scope.json backfill, no PREPARED promotion).
// ---------------------------------------------------------------------------
test('Pi R9 #4: files-mode restore() checks stranded odd .blobs-tx.epoch BEFORE writing scope.json or promoting PREPARED witness', async t => {
  // Part A: BOTH_GRAPHS_LOST with missing scope.json + stranded odd rollback_failed epoch -> ZERO scope.json written!
  {
    const fx = makeFixture(t, 'dsh-r12-pir9-4a-scope-')
    const store = new TrackedGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    store.compareAndSwap(0, () => ({ revision: 1, label: 'v1' }))
    const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'dynamic-context.json')
    const witnessDir = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding)
    const scopePath = path.join(witnessDir, 'scope.json')
    const witnessChecksum = JSON.parse(fs.readFileSync(path.join(witnessDir, 'witness.json'), 'utf8')).checksum

    // Remove live graph AND scope.json, then plant stranded ODD rollback_failed epoch
    fs.unlinkSync(path.join(fx.directory, 'dynamic-context.json'))
    fs.rmSync(scopePath, { force: true })
    assert.equal(fs.existsSync(scopePath), false)
    fs.writeFileSync(
      path.join(fx.directory, BLOBS_TX_EPOCH_FILE),
      JSON.stringify({ seq: 5, state: 'rollback_failed', txId: 'r9-4a' }) + '\n',
      { mode: 0o600 },
    )

    assert.throws(
      () => store.restore(witnessChecksum),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    )
    assert.equal(fs.existsSync(scopePath), false, 'restore() on stranded odd epoch MUST NOT backfill scope.json')
    assert.equal(fs.existsSync(path.join(fx.directory, 'dynamic-context.json')), false)
  }

  // Part B: PREPARED witness matching live graph + stranded odd epoch -> ZERO witness.json promotion!
  {
    const fx = makeFixture(t, 'dsh-r12-pir9-4b-prepared-')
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
      JSON.stringify({ seq: 7, state: 'rollback_failed', txId: 'r9-4b' }) + '\n',
      { mode: 0o600 },
    )

    assert.throws(
      () => store.restore(prevWitness.checksum),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    )
    assert.equal(
      fs.readFileSync(witnessFile, 'utf8'),
      rawWitnessBefore,
      'restore() on stranded odd epoch MUST NOT promote PREPARED witness to COMMITTED',
    )
    assert.equal(fs.existsSync(scopePath), false)
  }
})

// ---------------------------------------------------------------------------
// 6. [Pi R9 #5 (P1) proactive hardening]
//    Quarantine syncDirectory EIO MUST roll back damaged->live OR poison
//    .blobs-tx.epoch to ODD rollback_failed (NEVER clean even while live missing).
// ---------------------------------------------------------------------------
test('Pi R9 #5: quarantine syncDirectory EIO rolls back displaced live ledger or leaves ODD rollback_failed epoch if rollback fails', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  // Subcase A: syncDirectory(quarantineDir) throws EIO, rollback succeeds -> live ledger restored back (NOT absent!)
  {
    const fx = makeFixture(t, 'dsh-r12-pir9-5a-qsync-rb-')
    const store = new TrackedGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    store.compareAndSwap(0, () => ({ revision: 1, title: 'v1' }))
    const livePath = path.join(fx.directory, 'dynamic-context.json')
    const corruptContent = '{"corrupt":"live-before-restore"}\n'
    fs.writeFileSync(livePath, corruptContent, { mode: 0o600 })
    const plan = store.recoveryPlan()
    assert.equal(plan.canRestore, true)

    const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'dynamic-context.json')
    const quarantineDir = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding, 'quarantine')

    let injected = false
    const origFsync = fs.fsyncSync
    const spy = t.mock.method(fs, 'fsyncSync', fd => {
      if (!injected && fs.existsSync(quarantineDir)) {
        const stFd = fs.fstatSync(fd, { bigint: true })
        const stQ = fs.lstatSync(quarantineDir, { bigint: true })
        if (stFd.dev === stQ.dev && stFd.ino === stQ.ino) {
          injected = true
          throw Object.assign(new Error('EIO: quarantine syncDirectory failed'), { code: 'EIO' })
        }
      }
      return origFsync(fd)
    })
    try {
      assert.throws(() => store.restore(plan.expectedWitnessChecksum), { code: 'EIO' })
    } finally {
      spy.mock.restore()
    }

    assert.equal(injected, true)
    assert.equal(fs.existsSync(livePath), true, 'successful rollback must restore displaced live ledger')
    assert.equal(fs.readFileSync(livePath, 'utf8'), corruptContent)
    assert.equal(readBlobsTxEpoch(fx.directory).seq % 2, 0)
  }

  // Subcase B: syncDirectory(quarantineDir) throws EIO AND rollback fails -> live absent AND epoch MUST stay ODD rollback_failed!
  {
    const fx = makeFixture(t, 'dsh-r12-pir9-5b-qsync-rbfail-')
    const store = new TrackedGraphStore({
      projectRoot: fx.storageRoot,
      directory: fx.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: genericValidate,
      updateValidator: genericUpdateValidate,
    })
    store.compareAndSwap(0, () => ({ revision: 1, title: 'v1' }))
    const livePath = path.join(fx.directory, 'dynamic-context.json')
    fs.writeFileSync(livePath, '{"corrupt":"lost-on-rbfail"}\n', { mode: 0o600 })
    const plan = store.recoveryPlan()
    const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'dynamic-context.json')
    const quarantineDir = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding, 'quarantine')

    let injectedSync = false
    let injectedRollback = false
    const origFsync = fs.fsyncSync
    const origRename = fs.renameSync
    const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
      if (!injectedSync && fs.existsSync(quarantineDir)) {
        const stFd = fs.fstatSync(fd, { bigint: true })
        const stQ = fs.lstatSync(quarantineDir, { bigint: true })
        if (stFd.dev === stQ.dev && stFd.ino === stQ.ino) {
          injectedSync = true
          throw Object.assign(new Error('EIO: quarantine syncDirectory failed'), { code: 'EIO' })
        }
      }
      return origFsync(fd)
    })
    const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
      if (injectedSync && !injectedRollback && String(to) === livePath && String(from).startsWith(quarantineDir)) {
        injectedRollback = true
        throw Object.assign(new Error('EIO: rollback rename failed'), { code: 'EIO' })
      }
      return origRename(from, to)
    })
    try {
      assert.throws(() => store.restore(plan.expectedWitnessChecksum), { code: 'EIO' })
    } finally {
      renameSpy.mock.restore()
      fsyncSpy.mock.restore()
    }

    assert.equal(injectedSync, true)
    assert.equal(injectedRollback, true)
    assert.equal(fs.existsSync(livePath), false, 'live ledger remained absent after failed rollback')
    const ep = readBlobsTxEpoch(fx.directory)
    assert.equal(ep.seq % 2, 1, 'failed rollback leaving live ledger absent MUST keep .blobs-tx.epoch ODD (NEVER clean even!)')
    assert.equal(ep.state, 'rollback_failed')

    // Subsequent blob reader MUST fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
    const roBlobs = new DshBlobStore({ directory: fx.directory, readOnly: true })
    assert.throws(() => roBlobs.list(''), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  }
})

// ---------------------------------------------------------------------------
// 7. [Pi R9 #6 (P1) & #18 (P2) proactive hardening]
//    Public workspace/artifact containment rejects Windows CS siblings
//    (C:\Data\Jobs vs C:\Data\jobs) AND accepts macOS NFC/NFD same-inode
//    equivalents (Café vs Cafe\u0301) while rejecting distinct NFC/NFD inodes!
// ---------------------------------------------------------------------------
test('Pi R9 #6 & #18: containment rejects Windows CS siblings (Jobs vs jobs) and accepts darwin NFC/NFD same-inode aliases (Café vs Cafe\\u0301)', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  // Part A: Windows CS siblings C:\Data\Jobs (ino 3) vs C:\Data\jobs (ino 11)
  {
    const origStat = fs.statSync
    const origLstat = fs.lstatSync
    const origReaddir = fs.readdirSync
    const mkDirStat = ino => ({
      dev: 17n,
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
      assert.equal(pathContains('C:\\Data\\Jobs', 'C:\\Data\\jobs\\secret.txt', 'win32'), false)
      assert.equal(withinWorkspace('C:\\Data\\Jobs', 'C:\\Data\\jobs\\secret.txt', 'win32'), false)
      assert.equal(relativeWithin('C:\\Data\\Jobs', 'C:\\Data\\jobs\\secret.txt', 'win32'), null)
      assert.throws(
        () => platformRealProjectPath('C:\\Data\\Jobs', 'C:\\Data\\jobs\\secret.txt', {
          directory: false,
          allowMissing: true,
          platform: 'win32',
        }),
        { code: 'PATH_OUTSIDE_OWN_PROJECT' },
      )
      assert.equal(
        relativeWithin('C:\\Data\\Jobs', 'c:\\data\\Jobs\\sub\\ok.txt', 'win32'),
        'sub\\ok.txt',
      )
      // resolveWorkspaceTarget with win32 CS sibling allowedRoot must not treat jobs as inside Jobs
      const target = resolveWorkspaceTarget('C:\\Data', 'C:\\Data\\Jobs', 'jobs\\secret.txt', 'win32')
      assert.equal(pathContains('C:\\Data\\Jobs', target, 'win32'), true)
    } finally {
      readdirSpy.mock.restore()
      lstatSpy.mock.restore()
      statSpy.mock.restore()
    }
  }

  // Part B: Real-disk workspace adapter rejects CS sibling Jobs vs jobs when platform:'win32'
  {
    const fx = makeFixture(t, 'dsh-r12-pir9-6-ws-cs-')
    const jobsUpper = path.join(fx.base, 'Jobs')
    const jobsLower = path.join(fx.base, 'jobs')
    const wfDir = path.join(fx.base, 'wf-upper')
    fs.mkdirSync(jobsUpper, { recursive: true, mode: 0o700 })
    fs.mkdirSync(jobsLower, { recursive: true, mode: 0o700 })
    fs.mkdirSync(wfDir, { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(jobsUpper, 'public.txt'), 'upper-ok', { mode: 0o600 })
    fs.writeFileSync(path.join(jobsLower, 'secret.txt'), 'lower-secret', { mode: 0o600 })

    const ws = createDshWorkspaceAdapter({
      config: {
        projectRoot: jobsUpper,
        storageRoot: fx.base,
        directory: wfDir,
        platform: 'win32',
      },
    })
    assert.equal(ws.resolvePublicPath('public.txt', { fileOnly: true }), path.join(jobsUpper, 'public.txt'))
    assert.throws(
      () => ws.resolvePublicPath(path.join(jobsLower, 'secret.txt'), { fileOnly: true }),
      { code: 'WORKSPACE_PATH_OUTSIDE_PROJECT' },
    )
    assert.throws(
      () => artifactsRealProjectPath(jobsUpper, path.join(jobsLower, 'secret.txt'), { directory: false }),
      { code: 'PATH_OUTSIDE_OWN_PROJECT' },
    )
  }

  // Part C: macOS (darwin) Unicode NFC vs NFD (Café vs Cafe\u0301)
  {
    const nfcRoot = '/Users/dev/Caf\u00e9'
    const nfdTarget = '/Users/dev/Cafe\u0301/sub/note.txt'
    const nfdRoot = '/Users/dev/Cafe\u0301'
    const origStat = fs.statSync
    const origLstat = fs.lstatSync
    const mkDirStat = ino => ({
      dev: 23n,
      ino,
      isDirectory: () => true,
      isFile: () => false,
      isSymbolicLink: () => false,
    })

    // Subcase C1: Same (dev, ino) — APFS/HFS+ Unicode-normalizing directory!
    {
      const statImpl = (orig, p, opts) => {
        const s = String(p)
        if (s === nfcRoot || s === nfdRoot) return mkDirStat(42n)
        if (s.startsWith('/Users/dev/')) return undefined
        return orig(p, opts)
      }
      const statSpy = t.mock.method(fs, 'statSync', (p, opts) => statImpl(origStat, p, opts))
      const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => statImpl(origLstat, p, opts))
      try {
        assert.equal(pathContains(nfcRoot, nfdTarget, 'darwin'), true, 'darwin NFC/NFD same-inode must pass pathContains')
        assert.equal(withinWorkspace(nfcRoot, nfdTarget, 'darwin'), true, 'darwin NFC/NFD same-inode must pass withinWorkspace')
        assert.equal(relativeWithin(nfcRoot, nfdTarget, 'darwin'), 'sub/note.txt')
        assert.equal(pathContains(nfdRoot, `${nfcRoot}/sub/note.txt`, 'darwin'), true)
        assert.equal(withinWorkspace(nfdRoot, `${nfcRoot}/sub/note.txt`, 'darwin'), true)
        assert.equal(relativeWithin(nfdRoot, `${nfcRoot}/sub/note.txt`, 'darwin'), 'sub/note.txt')
        assert.equal(pathContains(nfcRoot, nfdRoot, 'darwin'), true)
        assert.equal(relativeWithin(nfcRoot, nfdRoot, 'darwin'), '')
      } finally {
        lstatSpy.mock.restore()
        statSpy.mock.restore()
      }
    }

    // Subcase C2: Distinct (dev, ino) — non-normalizing sibling dirs MUST fail closed!
    {
      const statImpl = (orig, p, opts) => {
        const s = String(p)
        if (s === nfcRoot) return mkDirStat(42n)
        if (s === nfdRoot) return mkDirStat(99n)
        if (s.startsWith('/Users/dev/')) return undefined
        return orig(p, opts)
      }
      const statSpy = t.mock.method(fs, 'statSync', (p, opts) => statImpl(origStat, p, opts))
      const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => statImpl(origLstat, p, opts))
      try {
        assert.equal(pathContains(nfcRoot, nfdTarget, 'darwin'), false)
        assert.equal(withinWorkspace(nfcRoot, nfdTarget, 'darwin'), false)
        assert.equal(relativeWithin(nfcRoot, nfdTarget, 'darwin'), null)
      } finally {
        lstatSpy.mock.restore()
        statSpy.mock.restore()
      }
    }
  }
})

// ---------------------------------------------------------------------------
// 8. [Pi R9 #10 (P2) proactive hardening]
//    Hard-link rollback scan traverses BEYOND 256 directories (275 dirs: A &
//    d274/B) and preserves exact shared inode & nlink === 2n!
// ---------------------------------------------------------------------------
test('Pi R9 #10: hard-link rollback scan finds surviving hard link beyond 256 subdirectories (d274/B) with exact inode & nlink===2', t => {
  const fx = makeFixture(t, 'dsh-r12-pir9-10-hl275-')
  for (let i = 0; i < 275; i++) {
    const dirName = `d${String(i).padStart(3, '0')}`
    fs.mkdirSync(path.join(fx.directory, dirName), { mode: 0o700 })
  }
  const aPath = path.join(fx.directory, 'A')
  const bPath = path.join(fx.directory, 'd274', 'B')
  fs.writeFileSync(aPath, 'wide-hardlink-body', { mode: 0o600 })
  fs.linkSync(aPath, bPath)
  const origIno = fs.lstatSync(aPath, { bigint: true }).ino
  assert.equal(fs.lstatSync(bPath, { bigint: true }).ino, origIno)
  assert.equal(fs.lstatSync(aPath, { bigint: true }).nlink, 2n)

  const store = new DshBlobStore({ directory: fx.directory })
  // Exercise BOTH pinned rollback AND unpinned deep BFS scan (275 dirs via EMLINK fallback)!
  assert.throws(
    () => store.tx(() => {
      store.delete('A')
      assert.equal(fs.existsSync(aPath), false)
      assert.equal(fs.lstatSync(bPath, { bigint: true }).ino, origIno)
      throw new Error('abort-275-dirs-pinned')
    }),
    /abort-275-dirs-pinned/,
  )
  assert.equal(fs.lstatSync(aPath, { bigint: true }).ino, origIno)
  assert.equal(fs.lstatSync(aPath, { bigint: true }).nlink, 2n)

  const origLink = fs.linkSync
  const pinSpy = t.mock.method(fs, 'linkSync', (src, dst) => {
    if (String(dst).includes('.blobs-tx-pins-')) {
      throw Object.assign(new Error('EMLINK: exercise 275-dir BFS scan'), { code: 'EMLINK' })
    }
    return origLink(src, dst)
  })
  try {
    assert.throws(
      () => store.tx(() => {
        store.delete('A')
        assert.equal(fs.lstatSync(bPath, { bigint: true }).nlink, 1n)
        throw new Error('abort-275-dirs')
      }),
      /abort-275-dirs/,
    )
  } finally {
    pinSpy.mock.restore()
  }

  const stA = fs.lstatSync(aPath, { bigint: true })
  const stB = fs.lstatSync(bPath, { bigint: true })
  assert.equal(stA.ino, origIno, 'A must reunite on exact original inode with d274/B')
  assert.equal(stB.ino, origIno)
  assert.equal(stA.nlink, 2n)
  assert.equal(stB.nlink, 2n)
  assert.equal(readBlobsTxEpoch(fx.directory).seq % 2, 0)
})

// ---------------------------------------------------------------------------
// 9. [Pi R9 #12 (P2) proactive hardening]
//    Read-only SQLite & files clients can openJournal() for reads WITHOUT
//    write DDL, while all write methods & tx() reject with WORKFLOW_STORAGE_READ_ONLY!
// ---------------------------------------------------------------------------
test('Pi R9 #12: read-only SQLite and files adapters openJournal() for reads without DDL and reject all writes with WORKFLOW_STORAGE_READ_ONLY', async t => {
  // Part A: Initialized SQLite journal -> read-only openJournal() reads all rows and rejects writes
  {
    const fx = makeFixture(t, 'dsh-r12-pir9-12a-sql-init-')
    const writer = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
    })
    try {
      const jw = writer.openJournal()
      jw.setIndexVersion('main', 'v42')
      jw.bindInvocation(
        { id: 'inv-1', hook: 'betweenUnits', scope: 'main', profile: 'p1', status: 'running' },
        { profileVersion: 1 },
      )
      jw.startStep('inv-1', '10', 'h10')
      jw.finishStep('inv-1', '10', 'h10', { done: true })
      jw.startStep('inv-1', '2', 'h2')
      jw.finishStep('inv-1', '2', 'h2', { order: 'numeric-first' })
      jw.close()
    } finally {
      await writer.close()
    }

    const ro = createDshStorageAdapter(
      {
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'sqlite',
      },
      { readOnly: true },
    )
    try {
      const jr = ro.openJournal()
      try {
        assert.equal(jr.getIndexVersion('main'), 'v42')
        assert.equal(jr.getInvocation('inv-1')?.status, 'running')
        assert.equal(jr.countSteps('inv-1'), 2)
        assert.deepEqual(jr.listStepsOrdered('inv-1').map(s => s.k), ['2', '10'])
        assert.equal(jr.getBindingProfile('p1')?.profileVersion, 1)

        // All write operations & tx() MUST fail closed with WORKFLOW_STORAGE_READ_ONLY
        assert.throws(() => jr.setIndexVersion('main', 'v43'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
        assert.throws(() => jr.tx(() => {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
        assert.throws(() => jr.startStep('inv-1', '99', 'h99'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
        assert.throws(() => jr.appendEvent('ev1', 'main', 'info', {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
        assert.throws(() => jr.setOwner('main', 'o1', 1), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
      } finally {
        jr.close()
      }
      // After close(), reads reject with WORKFLOW_STORAGE_CLOSED
      assert.throws(() => jr.getIndexVersion('main'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    } finally {
      await ro.close()
    }
  }

  // Part B: SQLite DB without flow_* tables yet -> read-only openJournal() succeeds without DDL and returns empty reads
  {
    const fx = makeFixture(t, 'dsh-r12-pir9-12b-sql-uninit-')
    const writer = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
    })
    try {
      writer.blobs.writeBytes('only-blob.txt', Buffer.from('no-journal-yet'))
    } finally {
      await writer.close()
    }
    const ro = createDshStorageAdapter(
      {
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'sqlite',
      },
      { readOnly: true },
    )
    try {
      const jr = ro.openJournal()
      try {
        assert.equal(jr.getIndexVersion('main'), undefined)
        assert.equal(jr.getInvocation('inv-1'), undefined)
        assert.deepEqual(jr.listStepsOrdered('inv-1'), [])
        assert.equal(jr.countSteps('inv-1'), 0)
        assert.deepEqual(jr.queryEntries('event', ['main']), { rows: [], cursor: 0, through: 0 })
        assert.throws(() => jr.setIndexVersion('main', 'nope'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
        assert.throws(() => jr.tx(() => {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
      } finally {
        jr.close()
      }
    } finally {
      await ro.close()
    }
  }

  // Part C: Files mode — absent journal creates ZERO files; initialized flow-journal.sqlite reads cleanly!
  {
    const fx = makeFixture(t, 'dsh-r12-pir9-12c-files-')
    fs.writeFileSync(path.join(fx.directory, 'note.txt'), 'clean', { mode: 0o600 })

    // Absent flow-journal.sqlite -> empty read-only journal, ZERO files created!
    const roEmpty = createDshStorageAdapter(
      {
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'files',
      },
      { readOnly: true },
    )
    try {
      const jr = roEmpty.openJournal()
      assert.equal(jr.getIndexVersion('k'), undefined)
      assert.deepEqual(jr.listStepsOrdered('inv-1'), [])
      assert.throws(() => jr.setIndexVersion('k', 'v'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
      jr.close()
      assert.throws(() => jr.getIndexVersion('k'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    } finally {
      await roEmpty.close()
    }
    assert.deepEqual(fs.readdirSync(fx.directory), ['note.txt'], 'read-only files openJournal() must NOT create flow-journal.sqlite')

    // Now initialize flow-journal.sqlite with a writer, close, and read via read-only files adapter
    const rw = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    try {
      const jw = rw.openJournal()
      jw.setIndexVersion('files-scope', 'v7')
      jw.close()
    } finally {
      await rw.close()
    }

    const roFilled = createDshStorageAdapter(
      {
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'files',
      },
      { readOnly: true },
    )
    try {
      const jr = roFilled.openJournal()
      assert.equal(jr.getIndexVersion('files-scope'), 'v7')
      assert.throws(() => jr.setIndexVersion('files-scope', 'v8'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
      jr.close()
    } finally {
      await roFilled.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 10. [Pi R9 #13 (P2) proactive hardening]
//     Outstanding ledger handle rejects ALL ops after ledger.close() OR
//     storage.close() in BOTH files mode and SQLite mode.
// ---------------------------------------------------------------------------
test('Pi R9 #13: ledger handle rejects ALL operations with WORKFLOW_STORAGE_CLOSED after ledger.close() or storage.close()', async t => {
  for (const storageFormat of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-r12-pir9-13-ledger-close-${storageFormat}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat,
    })
    try {
      const l1 = adapter.openLedger({
        fileName: 'dynamic-context.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      const l2 = adapter.openLedger({
        fileName: 'dynamic-context.json',
        codec: null,
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })
      const doc1 = l1.compareAndSwap(0, () => ({ revision: 1, tag: 'v1' }))
      const checksum = l1.inspect().presence.witnessChecksum

      // Close ONLY l1 (idempotent double-close)
      l1.close()
      l1.close()

      // Every operation on closed l1 MUST throw WORKFLOW_STORAGE_CLOSED
      assert.throws(() => l1.read(), { code: 'WORKFLOW_STORAGE_CLOSED' })
      assert.throws(() => l1.inspect(), { code: 'WORKFLOW_STORAGE_CLOSED' })
      assert.throws(() => l1.recoveryPlan(), { code: 'WORKFLOW_STORAGE_CLOSED' })
      assert.throws(() => l1.compareAndSwap(1, prev => ({ revision: prev.revision + 1 })), { code: 'WORKFLOW_STORAGE_CLOSED' })
      assert.throws(
        () => l1.compareAndSwapPrepared(1, prev => ({ revision: prev.revision + 1 }), () => {}),
        { code: 'WORKFLOW_STORAGE_CLOSED' },
      )
      assert.throws(() => l1.restore(checksum), { code: 'WORKFLOW_STORAGE_CLOSED' })

      // Adapter and l2 remain open until storage.close()
      assert.deepEqual(l2.read(), doc1)
      assert.equal(l2.inspect().presence.state, 'READY')

      await adapter.close()

      // Every operation on outstanding l2 MUST throw WORKFLOW_STORAGE_CLOSED after storage.close()
      assert.throws(() => l2.read(), { code: 'WORKFLOW_STORAGE_CLOSED' })
      assert.throws(() => l2.inspect(), { code: 'WORKFLOW_STORAGE_CLOSED' })
      assert.throws(() => l2.recoveryPlan(), { code: 'WORKFLOW_STORAGE_CLOSED' })
      assert.throws(() => l2.compareAndSwap(1, prev => ({ revision: prev.revision + 1 })), { code: 'WORKFLOW_STORAGE_CLOSED' })
      assert.throws(
        () => l2.compareAndSwapPrepared(1, prev => ({ revision: prev.revision + 1 }), () => {}),
        { code: 'WORKFLOW_STORAGE_CLOSED' },
      )
      assert.throws(() => l2.restore(checksum), { code: 'WORKFLOW_STORAGE_CLOSED' })
      l2.close()
    } finally {
      await adapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 11. [Pi R9 #14 & #15 (P2) proactive hardening]
//     AggregateError retryable-close with 2 simultaneously active journals
//     keeps ports open & retryable; once closed, ports NEVER reopen!
// ---------------------------------------------------------------------------
test('Pi R9 #14 & #15: close() during 2 simultaneous active journal txs throws AggregateError, stays open for retry, and never reopens once closed', async t => {
  // Part A: SQLite mode via createDshHost() with 2 simultaneously active journal transactions
  {
    const fx = makeFixture(t, 'dsh-r12-pir9-15a-sql-agg-')
    const host = createDshHost({
      config: {
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'sqlite',
      },
    })
    const j1 = host.storage.openJournal()
    const j2 = host.storage.openJournal()
    const ledger = host.storage.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    ledger.compareAndSwap(0, () => ({ revision: 1, tag: 'agg-v1' }))
    host.storage.blobs.writeBytes('stay.txt', Buffer.from('open-while-retryable'))

    let inTxClose = null
    j1.tx(() => {
      j1.setIndexVersion('s1', 'v1')
      j2.tx(() => {
        j2.setIndexVersion('s2', 'v2')
        inTxClose = host.storage.close()
        // Ports & both journals MUST remain open after retryable AggregateError close rejection!
        j2.setIndexVersion('s2-after', 'still-open')
      })
      j1.setIndexVersion('s1-after', 'still-open')
    })

    await assert.rejects(
      inTxClose,
      err => err instanceof AggregateError
        && err.errors.length === 2
        && err.errors.every(e => e?.code === 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN'),
      'close() with 2 active journal txs MUST throw AggregateError wrapping both retryable lifecycle errors',
    )

    // Before retry close(): all ports & handles MUST still be open and readable!
    assert.equal(j1.getIndexVersion('s1-after'), 'still-open')
    assert.equal(j2.getIndexVersion('s2-after'), 'still-open')
    assert.equal(host.storage.blobs.readText('stay.txt'), 'open-while-retryable')
    assert.equal(ledger.inspect().presence.state, 'READY')

    // Retry close() after both txs finish MUST cleanly close j1, j2, and underlying SQLite DB!
    await host.storage.close()
    // Idempotent subsequent close() never reopens anything
    await host.storage.close()

    assert.throws(() => j1.getIndexVersion('s1'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => j2.getIndexVersion('s2'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledger.read(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.storage.blobs.readText('stay.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.storage.evidence.readText('ledger', 'stay.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.storage.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(
      () => host.storage.openLedger({ codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate }),
      { code: 'WORKFLOW_STORAGE_CLOSED' },
    )
  }

  // Part B: Files mode with 2 journals failing close with retryable lifecycle errors (AggregateError)
  {
    const fx = makeFixture(t, 'dsh-r12-pir9-15b-files-agg-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    const j1 = adapter.openJournal()
    const j2 = adapter.openJournal()
    j1.setIndexVersion('f1', 'v1')

    // Simulate a second journal also rejecting close with FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN
    let blockJ2 = true
    const origJ2Close = j2.close
    j2.close = () => {
      if (blockJ2) {
        throw Object.assign(new Error('FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN'), { code: 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      }
      return origJ2Close()
    }

    let inTxClose = null
    j1.tx(() => {
      j1.setIndexVersion('f1-tx', 'v2')
      inTxClose = adapter.close()
    })

    await assert.rejects(
      inTxClose,
      err => err instanceof AggregateError
        && err.errors.length === 2
        && err.errors.some(e => e?.code === 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
        && err.errors.some(e => e?.code === 'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN'),
    )
    assert.equal(j1.getIndexVersion('f1-tx'), 'v2')

    blockJ2 = false
    await adapter.close()
    await adapter.close()
    assert.throws(() => j1.getIndexVersion('f1-tx'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => j2.getIndexVersion('f1-tx'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
  }
})

// ---------------------------------------------------------------------------
// 12. [OC R9 #2 (P1) proactive hardening]
//     Failed `.workflow-format-v1` stamp (EACCES / EIO / ENOSPC) on writable
//     `auto` or `files` open MUST propagate — NEVER admit an unstamped
//     writable files handle!
// ---------------------------------------------------------------------------
test('OC R9 #2: failed .workflow-format-v1 stamp (EACCES/EIO/ENOSPC) propagates and never admits an unstamped writable files handle', t => {
  for (const errCode of ['EACCES', 'EPERM', 'EROFS', 'EIO', 'ENOSPC']) {
    for (const storageFormat of ['auto', 'files']) {
      const fx = makeFixture(t, `dsh-r12-ocr9-2-${storageFormat}-${errCode}-`)
      // Presence of .transaction-graph.lock makes `auto` select files mode & stamp .workflow-format-v1
      fs.writeFileSync(path.join(fx.directory, '.transaction-graph.lock'), '')
      const origOpen = fs.openSync
      let injected = false
      const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
        if (String(p).includes(`${WORKFLOW_FORMAT_FILE}.tmp-`)) {
          injected = true
          throw Object.assign(new Error(`${errCode}: cannot stamp ${WORKFLOW_FORMAT_FILE}`), { code: errCode })
        }
        return origOpen(p, flags, mode)
      })
      try {
        assert.throws(
          () => createDshStorageAdapter({
            projectRoot: fx.projectRoot,
            storageRoot: fx.storageRoot,
            directory: fx.directory,
            storageFormat,
          }),
          { code: errCode },
          `${storageFormat} writable open must propagate ${errCode} when stamping ${WORKFLOW_FORMAT_FILE}`,
        )
        assert.equal(injected, true, `stamp failure spy must have fired for ${storageFormat}/${errCode}`)
        assert.equal(
          fs.existsSync(path.join(fx.directory, WORKFLOW_FORMAT_FILE)),
          false,
          `${WORKFLOW_FORMAT_FILE} must not exist after failed stamp`,
        )

        injected = false
        assert.throws(
          () => openWorkflowStorage({
            projectRoot: fx.projectRoot,
            storageRoot: fx.storageRoot,
            directory: fx.directory,
            storageFormat,
            stampFilesFormat: true,
          }),
          { code: errCode },
          `openWorkflowStorage(${storageFormat}) must propagate ${errCode} on stamp failure`,
        )
        assert.equal(injected, true)
      } finally {
        openSpy.mock.restore()
      }
    }
  }
})

// ---------------------------------------------------------------------------
// 13. [OC R9 #3 (P1) & OC R9 #8 (P2) proactive hardening]
//     Hard-link pins prevent OS inode recycling on rollback (OC R9 #3) AND
//     preserve outside-blob-root surviving hard links (nlink === 2, OC R9 #8),
//     while failing closed under EMLINK when an external hard link cannot be
//     restored!
// ---------------------------------------------------------------------------
test('OC R9 #3 & #8: hard-link pins prevent inode reuse, preserve outside-root hard links (nlink===2), and fail closed if unpinned external link cannot be restored', t => {
  // Part A [OC R9 #3]: Hard-linked pair mutated inside tx -> pin keeps exact origIno alive,
  // hides .blobs-tx-pins-* from public blob API, restores exact origIno & nlink===2, cleans up pins!
  {
    const fx = makeFixture(t, 'dsh-r12-ocr9-3a-pin-')
    const aPath = path.join(fx.directory, 'a')
    const bPath = path.join(fx.directory, 'b')
    fs.writeFileSync(aPath, 'ORIG-HL-1', { mode: 0o600 })
    fs.linkSync(aPath, bPath)
    const origIno = fs.lstatSync(aPath, { bigint: true }).ino
    assert.equal(fs.lstatSync(bPath, { bigint: true }).ino, origIno)
    assert.equal(fs.lstatSync(aPath, { bigint: true }).nlink, 2n)

    const store = new DshBlobStore({ directory: fx.directory })
    let sawPinDir = false
    assert.throws(
      () => store.tx(() => {
        store.writeBytes('a', Buffer.from('OUTER-A-1'))
        store.writeBytes('b', Buffer.from('OUTER-B-2'))
        const pinDirs = fs.readdirSync(fx.directory).filter(n => n.startsWith('.blobs-tx-pins-'))
        sawPinDir = pinDirs.length === 1
        assert.equal(sawPinDir, true, 'active tx mutating nlink>1 file must hold private pin dir')
        assert.equal(isReservedPhysicalStorageKey(pinDirs[0]), true)
        assert.equal(store.list('').some(n => n.startsWith('.blobs-tx-pins-')), false, 'pin dir must stay hidden from blobs.list()')
        assert.throws(() => store.readBytes(`${pinDirs[0]}/pin-1`), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => store.writeBytes(`${pinDirs[0]}/evil`, Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        throw new Error('abort-hl-pin')
      }),
      /abort-hl-pin/,
    )

    assert.equal(sawPinDir, true)
    assert.deepEqual(
      fs.readdirSync(fx.directory).filter(n => n.startsWith('.blobs-tx-pins-')),
      [],
      'pin dir must be cleaned up after rollback',
    )
    const stA = fs.lstatSync(aPath, { bigint: true })
    const stB = fs.lstatSync(bPath, { bigint: true })
    assert.equal(stA.ino, origIno, 'a must restore EXACT original inode via pin')
    assert.equal(stB.ino, origIno, 'b must restore EXACT original inode via pin')
    assert.equal(stA.nlink, 2n)
    assert.equal(stB.nlink, 2n)
    assert.equal(fs.readFileSync(aPath, 'utf8'), 'ORIG-HL-1')
    assert.equal(fs.readFileSync(bPath, 'utf8'), 'ORIG-HL-1')
    assert.equal(readBlobsTxEpoch(fx.directory).seq % 2, 0)
  }

  // Part B [OC R9 #3 Defense-in-Depth]: Even when pin creation falls back on EMLINK AND a
  // mutated/recycled-inode file on disk has the exact same (dev, ino, size, mode) with
  // different bytes ('OUTER-B-2' vs 'ORIG-HL-1'), findSurvivingHardLinkInRoot MUST reject it!
  {
    const fx = makeFixture(t, 'dsh-r12-ocr9-3b-reuse-')
    const aPath = path.join(fx.directory, 'a')
    const bPath = path.join(fx.directory, 'b')
    const decoyPath = path.join(fx.directory, 'decoy')
    fs.writeFileSync(aPath, 'ORIG-HL-1', { mode: 0o600 })
    fs.linkSync(aPath, bPath)
    fs.writeFileSync(decoyPath, 'OUTER-B-2', { mode: 0o600 })
    const origStat = fs.lstatSync(aPath, { bigint: true })

    const store = new DshBlobStore({ directory: fx.directory })
    const origLink = fs.linkSync
    const origLstat = fs.lstatSync
    let spoofing = false
    const linkSpy = t.mock.method(fs, 'linkSync', (src, dst) => {
      if (String(dst).includes('.blobs-tx-pins-')) {
        throw Object.assign(new Error('EMLINK: simulate pin unavailable'), { code: 'EMLINK' })
      }
      return origLink(src, dst)
    })
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const res = origLstat(p, opts)
      if (spoofing && res && path.resolve(String(p)) === decoyPath) {
        // Simulate OS recycling origStat.ino into decoyPath containing 'OUTER-B-2'!
        return new Proxy(res, {
          get(target, prop) {
            if (prop === 'ino') return opts?.bigint ? origStat.ino : Number(origStat.ino)
            if (prop === 'dev') return opts?.bigint ? origStat.dev : Number(origStat.dev)
            const v = Reflect.get(target, prop, target)
            return typeof v === 'function' ? v.bind(target) : v
          },
        })
      }
      return res
    })
    try {
      assert.throws(
        () => store.tx(() => {
          store.writeBytes('a', Buffer.from('OUTER-A-1'))
          store.writeBytes('b', Buffer.from('OUTER-B-2'))
          spoofing = true
          throw new Error('abort-inode-reuse')
        }),
        /abort-inode-reuse/,
      )
    } finally {
      lstatSpy.mock.restore()
      linkSpy.mock.restore()
    }

    assert.equal(fs.readFileSync(aPath, 'utf8'), 'ORIG-HL-1', 'a must NOT be linked to recycled-inode decoy bytes')
    assert.equal(fs.readFileSync(bPath, 'utf8'), 'ORIG-HL-1', 'b must NOT be linked to recycled-inode decoy bytes')
    const stA = fs.lstatSync(aPath, { bigint: true })
    const stB = fs.lstatSync(bPath, { bigint: true })
    const stDecoy = fs.lstatSync(decoyPath, { bigint: true })
    assert.equal(stA.ino, stB.ino)
    assert.notEqual(stA.ino, stDecoy.ino)
    assert.equal(stA.nlink, 2n)
  }

  // Part C [OC R9 #8]: Hard link whose surviving sibling lives OUTSIDE blobDir ->
  // pinned rollback restores exact original inode & nlink === 2n across BOTH overwrite and delete!
  {
    const fx = makeFixture(t, 'dsh-r12-ocr9-8a-outside-')
    const outsideDir = path.join(fx.base, 'outside-sibling')
    fs.mkdirSync(outsideDir, { recursive: true, mode: 0o700 })
    const externalPath = path.join(outsideDir, 'sibling')
    const insidePath = path.join(fx.directory, 'linked.txt')
    fs.writeFileSync(externalPath, 'EXTERNAL-HL-1', { mode: 0o600 })
    fs.linkSync(externalPath, insidePath)
    const origIno = fs.lstatSync(insidePath, { bigint: true }).ino
    assert.equal(fs.lstatSync(externalPath, { bigint: true }).nlink, 2n)

    const store = new DshBlobStore({ directory: fx.directory })
    for (const op of ['overwrite', 'delete']) {
      assert.throws(
        () => store.tx(() => {
          if (op === 'overwrite') store.writeBytes('linked.txt', Buffer.from('MUTATED-DATA!'))
          else store.delete('linked.txt')
          throw new Error(`abort-outside-${op}`)
        }),
        new RegExp(`abort-outside-${op}`),
      )
      const stIn = fs.lstatSync(insidePath, { bigint: true })
      const stOut = fs.lstatSync(externalPath, { bigint: true })
      assert.equal(stIn.ino, origIno, `${op}: inside file must reunite with external sibling inode`)
      assert.equal(stOut.ino, origIno)
      assert.equal(stIn.nlink, 2n, `${op}: nlink must remain 2n`)
      assert.equal(stOut.nlink, 2n)
      assert.equal(fs.readFileSync(insidePath, 'utf8'), 'EXTERNAL-HL-1')
      assert.equal(readBlobsTxEpoch(fx.directory).seq % 2, 0)
      assert.deepEqual(fs.readdirSync(fx.directory).filter(n => n.startsWith('.blobs-tx-pins-')), [])
    }
  }

  // Part D [OC R9 #8 Defense-in-Depth]: Outside-root surviving hard link when pin creation
  // fails with EMLINK -> MUST fail closed (AggregateError + ODD rollback_failed epoch) rather
  // than silently detaching the hard link under a clean even epoch!
  {
    const fx = makeFixture(t, 'dsh-r12-ocr9-8b-outside-emlink-')
    const outsideDir = path.join(fx.base, 'outside-emlink')
    fs.mkdirSync(outsideDir, { recursive: true, mode: 0o700 })
    const externalPath = path.join(outsideDir, 'sibling')
    const insidePath = path.join(fx.directory, 'linked.txt')
    fs.writeFileSync(externalPath, 'EXTERNAL-EMLINK', { mode: 0o600 })
    fs.linkSync(externalPath, insidePath)

    const store = new DshBlobStore({ directory: fx.directory })
    const origLink = fs.linkSync
    const linkSpy = t.mock.method(fs, 'linkSync', (src, dst) => {
      if (String(dst).includes('.blobs-tx-pins-')) {
        throw Object.assign(new Error('EMLINK: pin limit reached'), { code: 'EMLINK' })
      }
      return origLink(src, dst)
    })
    let caught = null
    try {
      try {
        store.tx(() => {
          store.delete('linked.txt')
          throw new Error('abort-outside-emlink')
        })
      } catch (err) {
        caught = err
      }
    } finally {
      linkSpy.mock.restore()
    }
    assert.ok(caught instanceof AggregateError, 'unrestorable external hard link must throw AggregateError')
    assert.ok(caught.errors.some(e => e?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION'))
    const ep = readBlobsTxEpoch(fx.directory)
    assert.equal(ep.seq % 2, 1, 'epoch MUST remain ODD rollback_failed rather than publishing clean even detached state')
    assert.equal(ep.state, 'rollback_failed')
  }
})

// ---------------------------------------------------------------------------
// 14. [OC R9 #5 (P2) proactive hardening]
//     Read-only SQLite open MUST NEVER delete or reconcile `.restore-*`
//     recovery files (both standalone and hard-linked to workflow.sqlite)!
// ---------------------------------------------------------------------------
test('OC R9 #5: read-only SQLite open never deletes or unlinks standalone or hard-linked .restore-* recovery files', async t => {
  const fx = makeFixture(t, 'dsh-r12-ocr9-5-ro-restore-')
  const writer = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  writer.blobs.writeBytes('kept.txt', Buffer.from('sqlite-ro-ok'))
  const binding = fs.readFileSync(path.join(fx.directory, '.workflow-storage-v1'), 'utf8').trim()
  await writer.close()

  const standaloneRestore = path.join(fx.directory, '.restore-11111111-1111-4111-8111-111111111111.tmp')
  fs.writeFileSync(standaloneRestore, 'pending-recovery-payload', { mode: 0o600 })

  const origUnlink = fs.unlinkSync
  const unlinkedPaths = []
  const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
    unlinkedPaths.push(String(p))
    return origUnlink(p)
  })
  try {
    // Part A: Standalone .restore-* survives read-only adapter AND direct WorkflowDatabase open
    const roAdapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      readOnly: true,
    })
    assert.equal(roAdapter.blobs.readText('kept.txt'), 'sqlite-ro-ok')
    await roAdapter.close()

    const roDb = new WorkflowDatabase(fx.directory, binding, { readOnly: true, storageRoot: fx.storageRoot })
    assert.equal(roDb.readFileRange('kept.txt', 0, undefined, undefined, { publicOnly: true }).toString('utf8'), 'sqlite-ro-ok')
    roDb.close()

    assert.equal(fs.existsSync(standaloneRestore), true, 'standalone .restore-* must remain untouched')
    assert.equal(fs.readFileSync(standaloneRestore, 'utf8'), 'pending-recovery-payload')
    assert.deepEqual(unlinkedPaths, [], 'read-only SQLite open must execute ZERO unlinkSync calls')

    // Part B: Hard-linked .restore-* pointing to workflow.sqlite is NEVER unlinked by read-only open
    const hardlinkedRestore = path.join(fx.directory, '.restore-22222222-2222-4222-8222-222222222222.tmp')
    const sqliteFile = path.join(fx.directory, 'workflow.sqlite')
    fs.linkSync(sqliteFile, hardlinkedRestore)
    assert.equal(fs.lstatSync(sqliteFile, { bigint: true }).nlink, 2n)

    assert.throws(
      () => openWorkflowStorage({
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'sqlite',
        readOnly: true,
      }),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
    assert.throws(
      () => new WorkflowDatabase(fx.directory, binding, { readOnly: true, storageRoot: fx.storageRoot }),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
    assert.equal(fs.existsSync(hardlinkedRestore), true, 'hard-linked .restore-* must NOT be unlinked by read-only open')
    assert.equal(fs.lstatSync(sqliteFile, { bigint: true }).nlink, 2n)
    assert.deepEqual(unlinkedPaths, [], 'read-only SQLite open must STILL execute ZERO unlinkSync calls')
  } finally {
    unlinkSpy.mock.restore()
  }
})

// ---------------------------------------------------------------------------
// 15. [OC R9 #7 (P2) proactive hardening]
//     Read-only blob lookups (exists, stat, list, readText, readRange,
//     usageBytes, refFor, keyFromRef) perform ZERO file/probe creations or
//     unlinks on both empty and populated files-mode directories!
// ---------------------------------------------------------------------------
test('OC R9 #7: read-only blob lookups perform zero case-probe or lockfile writes/unlinks on empty and populated directories', async t => {
  const WRITE_FLAGS = fs.constants.O_CREAT | fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_TRUNC
  const checkZeroWrites = async (label, dir, projectRoot, storageRoot, fn) => {
    const beforeEntries = fs.readdirSync(dir).sort()
    const mutations = []
    const origOpen = fs.openSync
    const origWrite = fs.writeFileSync
    const origUnlink = fs.unlinkSync
    const origMkdir = fs.mkdirSync
    const origRename = fs.renameSync
    const origLink = fs.linkSync
    const spies = [
      t.mock.method(fs, 'openSync', (p, flags, mode) => {
        if (typeof flags === 'number' ? Boolean(flags & WRITE_FLAGS) : /[wa+]/.test(String(flags))) {
          mutations.push(`openSync(${p}, ${flags})`)
        }
        return origOpen(p, flags, mode)
      }),
      t.mock.method(fs, 'writeFileSync', (...args) => {
        mutations.push(`writeFileSync(${args[0]})`)
        return origWrite(...args)
      }),
      t.mock.method(fs, 'unlinkSync', p => {
        mutations.push(`unlinkSync(${p})`)
        return origUnlink(p)
      }),
      t.mock.method(fs, 'mkdirSync', (p, opts) => {
        mutations.push(`mkdirSync(${p})`)
        return origMkdir(p, opts)
      }),
      t.mock.method(fs, 'renameSync', (a, b) => {
        mutations.push(`renameSync(${a}, ${b})`)
        return origRename(a, b)
      }),
      t.mock.method(fs, 'linkSync', (a, b) => {
        mutations.push(`linkSync(${a}, ${b})`)
        return origLink(a, b)
      }),
    ]
    try {
      await fn()
    } finally {
      for (const s of spies) s.mock.restore()
    }
    assert.deepEqual(mutations, [], `${label}: read-only blob lookups must perform ZERO write/create/unlink syscalls`)
    assert.deepEqual(fs.readdirSync(dir).sort(), beforeEntries, `${label}: directory listing must be unchanged`)
  }

  // Case A: Completely empty files-mode directory
  {
    const fx = makeFixture(t, 'dsh-r12-ocr9-7a-empty-')
    await checkZeroWrites('empty-dir', fx.directory, fx.projectRoot, fx.storageRoot, async () => {
      const adapter = createDshStorageAdapter({
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'files',
        readOnly: true,
      })
      assert.equal(adapter.blobs.exists('plain.txt'), false)
      assert.equal(adapter.blobs.exists('Plain.txt'), false)
      assert.equal(adapter.blobs.stat('plain.txt'), null)
      assert.deepEqual(adapter.blobs.list(''), [])
      assert.equal(adapter.blobs.usageBytes(''), 0)
      assert.equal(adapter.blobs.refFor('plain.txt'), path.join(fx.directory, 'plain.txt'))
      assert.equal(adapter.blobs.keyFromRef(path.join(fx.directory, 'plain.txt')), 'plain.txt')
      await adapter.close()
    })
  }

  // Case B: Populated directory with plain.txt (also checks direct DshBlobStore readOnly)
  {
    const fx = makeFixture(t, 'dsh-r12-ocr9-7b-pop-')
    fs.writeFileSync(path.join(fx.directory, 'plain.txt'), 'hello-ro', { mode: 0o600 })
    await checkZeroWrites('populated-dir', fx.directory, fx.projectRoot, fx.storageRoot, async () => {
      const roStore = new DshBlobStore({ directory: fx.directory, readOnly: true })
      assert.equal(roStore.exists('plain.txt'), true)
      assert.equal(roStore.exists('missing.txt'), false)
      assert.equal(roStore.readText('plain.txt'), 'hello-ro')
      assert.equal(Buffer.from(roStore.readRange('plain.txt', 0, 5)).toString('utf8'), 'hello')
      assert.equal(roStore.stat('plain.txt')?.size, 8)
      assert.deepEqual(roStore.list(''), ['plain.txt'])
      assert.equal(roStore.usageBytes(''), 8)
    })
  }
})

// ---------------------------------------------------------------------------
// 16. [OC R9 #11 (P2) proactive hardening]
//     Pure-ASCII case-flip helpers MUST NEVER expand `ß` to `SS` (which fails
//     NTFS 1:1 $UpCase lookup and falsely classifies an NTFS directory with
//     `Straße.txt` or `ß` as case-sensitive)!
// ---------------------------------------------------------------------------
test('OC R9 #11: case-flip helpers never expand ß to SS so NTFS directories with Straße.txt and ß stay classified as case-insensitive', t => {
  // Helper: NTFS 1:1 simple case fold (ASCII A-Z <-> a-z ONLY; ß stays ß, NEVER expands to SS!)
  const ntfsSimpleFold = p => String(p).replace(/[A-Z]/g, ch => ch.toLowerCase())

  // Part A: storePathKey('C:\\Data\\Straße', 'win32') & storePathKey('C:\\Data\\ß', 'win32')
  {
    const fakeStat = (ino, isDir) => ({
      dev: 1n,
      ino,
      size: 0n,
      mode: isDir ? 0o040755n : 0o100644n,
      isDirectory: () => isDir,
      isFile: () => !isDir,
      isSymbolicLink: () => false,
    })
    const ntfsEntries = new Map([
      ['c:\\', { ino: 1n, isDir: true, children: ['Data'] }],
      ['c:\\data', { ino: 2n, isDir: true, children: ['Straße', 'ß'] }],
      ['c:\\data\\straße', { ino: 3n, isDir: true, children: ['Straße.txt'] }],
      ['c:\\data\\ß', { ino: 4n, isDir: true, children: [] }],
      ['c:\\data\\straße\\straße.txt', { ino: 5n, isDir: false, children: null }],
    ])
    const probedPaths = []
    const origReaddir = fs.readdirSync
    const origLstat = fs.lstatSync
    const readdirSpy = t.mock.method(fs, 'readdirSync', (p, opts) => {
      const s = String(p)
      if (/^[a-zA-Z]:\\/.test(s)) {
        const hit = ntfsEntries.get(ntfsSimpleFold(s))
        if (hit?.isDir) return hit.children
        throw Object.assign(new Error(`ENOENT: ${s}`), { code: 'ENOENT' })
      }
      return origReaddir(p, opts)
    })
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const s = String(p)
      if (/^[a-zA-Z]:\\/.test(s)) {
        probedPaths.push(s)
        const hit = ntfsEntries.get(ntfsSimpleFold(s))
        if (hit) return fakeStat(hit.ino, hit.isDir)
        if (opts?.throwIfNoEntry === false) return undefined
        throw Object.assign(new Error(`ENOENT: ${s}`), { code: 'ENOENT' })
      }
      return origLstat(p, opts)
    })
    try {
      assert.equal(
        storePathKey('C:\\Data\\Straße', 'win32'),
        'c:\\data\\straße',
        'NTFS dir Straße must remain case-insensitive (folded to lowercase)',
      )
      assert.equal(
        storePathKey('C:\\Data\\STRaße', 'win32'),
        'c:\\data\\straße',
        'case variant STRaße must fold identically to Straße on NTFS',
      )
      assert.equal(
        storePathKey('C:\\Data\\Straße\\Straße.txt', 'win32'),
        'c:\\data\\straße\\straße.txt',
        'NTFS file Straße.txt must fold to lowercase without false CS classification',
      )
      assert.equal(
        storePathKey('C:\\Data\\ß', 'win32'),
        'c:\\data\\ß',
        'NTFS dir ß must not probe SS',
      )
      assert.equal(
        probedPaths.some(p => /STRASSE|\\SS$/i.test(p)),
        false,
        `case-sensitivity probe must NEVER expand ß -> SS (probed: ${JSON.stringify(probedPaths)})`,
      )
    } finally {
      lstatSpy.mock.restore()
      readdirSpy.mock.restore()
    }
  }

  // Part B: DshBlobStore flipCaseName / isDirectoryCaseInsensitive on NTFS dir containing ß + Straße.txt
  {
    const fx = makeFixture(t, 'dsh-r12-ocr9-11b-blob-eszett-')
    const eszettOnly = path.join(fx.directory, 'ß')
    const strasseFile = path.join(fx.directory, 'Straße.txt')
    fs.writeFileSync(eszettOnly, 'eszett-only', { mode: 0o600 })
    fs.writeFileSync(strasseFile, 'orig-strasse', { mode: 0o600 })

    // Model NTFS 1:1 ASCII case-folding inside fx.directory:
    // - 'sTRAßE.TXT' / 'straße.txt' / 'STRAßE.TXT' resolve to strasseFile!
    // - 'SS' / 'STRASSE.TXT' return ENOENT (NTFS does NOT map ß <-> SS)!
    const origLstat = fs.lstatSync
    const origOpen = fs.openSync
    const origRename = fs.renameSync
    const origUnlink = fs.unlinkSync
    const origRealpath = fs.realpathSync
    const resolveNtfs = p => {
      const s = String(p)
      if (path.dirname(s) !== fx.directory) return s
      const base = path.basename(s)
      if (ntfsSimpleFold(base) === 'straße.txt') return strasseFile
      return s
    }
    const probed = []
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (path.dirname(String(p)) === fx.directory) probed.push(path.basename(String(p)))
      return origLstat(resolveNtfs(p), opts)
    })
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(resolveNtfs(p), flags, mode))
    const renameSpy = t.mock.method(fs, 'renameSync', (a, b) => origRename(a, resolveNtfs(b)))
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => origUnlink(resolveNtfs(p)))
    const realpathSpy = t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(resolveNtfs(p), opts))
    try {
      const store = new DshBlobStore({ directory: fx.directory })
      assert.throws(
        () => store.tx(() => {
          store.writeBytes('Straße.txt', Buffer.from('v2-upper'))
          store.writeBytes('straße.txt', Buffer.from('v3-lower'))
          throw new Error('abort-strasse')
        }),
        /abort-strasse/,
      )
      assert.equal(fs.readFileSync(strasseFile, 'utf8'), 'orig-strasse', 'NTFS alias writes must roll back cleanly to orig-strasse')
      assert.equal(probed.includes('SS'), false, 'flipCaseName must NEVER probe SS for ß')
      assert.equal(probed.includes('STRASSE.TXT'), false, 'flipCaseName must NEVER probe STRASSE.TXT for Straße.txt')
    } finally {
      realpathSpy.mock.restore()
      unlinkSpy.mock.restore()
      renameSpy.mock.restore()
      openSpy.mock.restore()
      lstatSpy.mock.restore()
    }
  }
})

// ---------------------------------------------------------------------------
// 17. [OC R9 #12 (P2) proactive hardening]
//     Distinct POSIX directories `finance\weekly` and `finance/weekly` MUST
//     NEVER collide in canonical key, owner keys, containment checks, ledger
//     reservations, or workflow storage routing!
// ---------------------------------------------------------------------------
test('OC R9 #12: distinct POSIX directories finance\\weekly and finance/weekly never collide across storePathKey, owner keys, containment, ledgers, or storage adapters', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const fx = makeFixture(t, 'dsh-r12-ocr9-12-posix-bs-')
  const dirBackslash = path.join(fx.storageRoot, 'finance\\weekly')
  const dirSlash = path.join(fx.storageRoot, 'finance', 'weekly')
  fs.mkdirSync(dirBackslash, { recursive: true, mode: 0o700 })
  fs.mkdirSync(dirSlash, { recursive: true, mode: 0o700 })

  // 1. Canonical path keys, owner keys, and containment on both linux and darwin
  for (const plat of ['linux', 'darwin']) {
    const keyBs = storePathKey(dirBackslash, plat)
    const keySl = storePathKey(dirSlash, plat)
    assert.notEqual(keyBs, keySl, `${plat}: finance\\weekly and finance/weekly must have distinct storePathKey`)
    assert.ok(keyBs.endsWith('/finance\\weekly'), `${plat}: storePathKey must preserve literal backslash (${keyBs})`)
    assert.ok(keySl.endsWith('/finance/weekly'), `${plat}: storePathKey must preserve nested slash (${keySl})`)

    const ownersBs = blobsTxOwnerKeys(dirBackslash, plat)
    const ownersSl = blobsTxOwnerKeys(dirSlash, plat)
    for (const k of ownersBs) {
      assert.equal(ownersSl.includes(k), false, `${plat}: finance\\weekly and finance/weekly must share ZERO blobsTxOwnerKeys (leaked: ${k})`)
    }

    assert.equal(pathContains(dirBackslash, dirSlash, plat), false, `${plat}: finance/weekly is NOT inside finance\\weekly`)
    assert.equal(pathContains(dirSlash, dirBackslash, plat), false, `${plat}: finance\\weekly is NOT inside finance/weekly`)
    assert.equal(withinWorkspace(dirBackslash, dirSlash, plat), false)
    assert.equal(withinWorkspace(dirSlash, dirBackslash, plat), false)
    assert.equal(relativeWithin(dirBackslash, path.join(dirBackslash, 'note.txt'), plat), 'note.txt')
    assert.equal(relativeWithin(dirSlash, path.join(dirSlash, 'note.txt'), plat), 'note.txt')
    assert.equal(relativeWithin(dirBackslash, path.join(dirSlash, 'note.txt'), plat), null)
  }

  // 2. End-to-end isolation of two live SQLite adapters + workflowLocation + non-normalized symlink check + ledger reservation
  const adapterBs = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: dirBackslash,
    storageFormat: 'sqlite',
  })
  const adapterSl = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: dirSlash,
    storageFormat: 'sqlite',
  })
  try {
    assert.notEqual(adapterBs.identity(), adapterSl.identity())
    assert.notEqual(JSON.parse(adapterBs.identity()).directory, JSON.parse(adapterSl.identity()).directory)

    adapterBs.blobs.writeBytes('report.txt', Buffer.from('from-backslash-dir'))
    adapterSl.blobs.writeBytes('report.txt', Buffer.from('from-slash-dir'))
    assert.equal(adapterBs.blobs.readText('report.txt'), 'from-backslash-dir')
    assert.equal(adapterSl.blobs.readText('report.txt'), 'from-slash-dir')

    // Non-normalized raw path containing `..` beneath `finance\weekly` exercises
    // assertNoSymlinkPathComponents — must NOT split `finance\weekly` on `\`!
    const rawBsPath = `${dirBackslash}/sub/../report.txt`
    const locBs = workflowLocation(rawBsPath)
    assert.ok(locBs, 'workflowLocation must resolve non-normalized path beneath finance\\weekly')
    assert.equal(locBs.name, 'report.txt')
    assert.equal(readStored(rawBsPath, 'utf8'), 'from-backslash-dir')

    const rawSlPath = `${dirSlash}/sub/../report.txt`
    const locSl = workflowLocation(rawSlPath)
    assert.ok(locSl)
    assert.equal(locSl.name, 'report.txt')
    assert.equal(readStored(rawSlPath, 'utf8'), 'from-slash-dir')

    // Custom ledger reservation in finance\weekly must NOT leak to finance/weekly
    registerReservedLedgerFile(dirBackslash, 'custom-bs-ledger.json', 'linux', { persist: false })
    assert.equal(isReservedLedgerKey(dirBackslash, 'custom-bs-ledger.json', 'linux'), true)
    assert.equal(isReservedLedgerKey(dirSlash, 'custom-bs-ledger.json', 'linux'), false)
  } finally {
    await adapterBs.close()
    await adapterSl.close()
  }
})
