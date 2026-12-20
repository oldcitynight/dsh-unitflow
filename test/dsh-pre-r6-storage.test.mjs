// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomBytes, randomUUID } from 'node:crypto'
import { Worker } from 'node:worker_threads'
import { digest } from 'unitflow-core/graph'
import { MemoryFlowJournalStore } from 'unitflow-core/engine/workflow/memory-journal-store.mjs'
import { WorkflowDatabase, sha256 } from '../workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../workflow-backup.mjs'
import {
  graphView,
  hasStored,
  namesStored,
  readStored,
  statStored,
  unlinkStored,
} from '../workflow-io.mjs'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { DshBlobStore, exclusivePublishLockPath } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { TrackedGraphStore, documentChecksum } from '../graph-presence.mjs'
import { FileGraphStore, acquireFileLease } from '../platform/store.mjs'
import { atomicPublishExclusive } from '../platform/fs.mjs'
import { createDirectHost } from '../host.mjs'
import { createTempWorkspace, startMockSseServer } from './helpers/mock-sse-server.mjs'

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


function makeFixture(t, prefix = 'dsh-pre-r6-') {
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
// 1. [OpenCode R3 #2] Durable SQLite tombstone for delete() prevents shadow resurrection
// ---------------------------------------------------------------------------
test('Pre-R6 #1: durable SQLite tombstone prevents physical shadow resurrection on EBUSY unlink, survives DB reopen, rolls back on tx/savepoint abort, and clears on subsequent write/put', async t => {
  const fx = makeFixture(t, 'dsh-pre-r6-tombstone-')
  let adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    const blobs = adapter.blobs
    const db = adapter._storage.db

    // Subcase A: Physical shadow + SQLite row; unlinkSync fails with EBUSY on commit
    const shadowA = path.join(fx.directory, 'shadow-ebusy.txt')
    fs.writeFileSync(shadowA, 'old-shadow-A', { mode: 0o600 })
    db.put('shadow-ebusy.txt', Buffer.from('sqlite-A'), { publicBlob: true })
    assert.equal(fs.existsSync(shadowA), true)
    assert.equal(blobs.readText('shadow-ebusy.txt'), 'sqlite-A')

    // Subcase B: Physical-only file (no SQLite row); unlinkSync fails with EBUSY on commit
    const shadowB = path.join(fx.directory, 'phys-only-ebusy.txt')
    fs.writeFileSync(shadowB, 'old-physical-only-B', { mode: 0o600 })

    // Subcase C: Direct unlinkStored on physical file while unlinkSync fails with EBUSY
    const shadowC = path.join(fx.directory, 'unlink-stored-ebusy.txt')
    fs.writeFileSync(shadowC, 'old-unlink-stored-C', { mode: 0o600 })

    // Subcase D: Rollback and nested SAVEPOINT rollback roll back tombstones without touching disk
    const shadowRollback = path.join(fx.directory, 'rollback-keep.txt')
    fs.writeFileSync(shadowRollback, 'must-survive-rollback', { mode: 0o600 })
    assert.throws(
      () => blobs.tx(() => {
        blobs.delete('rollback-keep.txt')
        assert.equal(db.hasTombstone('rollback-keep.txt'), true)
        assert.equal(blobs.exists('rollback-keep.txt'), false)
        assert.throws(() => blobs.readText('rollback-keep.txt'), { code: 'ENOENT' })
        assert.equal(fs.existsSync(shadowRollback), true, 'physical file must not be unlinked before commit')
        throw new Error('abort-outer')
      }),
      /abort-outer/,
    )
    assert.equal(db.hasTombstone('rollback-keep.txt'), false)
    assert.equal(blobs.exists('rollback-keep.txt'), true)
    assert.equal(blobs.readText('rollback-keep.txt'), 'must-survive-rollback')

    blobs.tx(() => {
      blobs.writeBytes('outer-ok.txt', Buffer.from('outer-ok'))
      try {
        blobs.tx(() => {
          blobs.delete('rollback-keep.txt')
          assert.equal(db.hasTombstone('rollback-keep.txt'), true)
          assert.equal(blobs.exists('rollback-keep.txt'), false)
          throw new Error('abort-savepoint')
        })
      } catch (err) {
        assert.match(err.message, /abort-savepoint/)
      }
      assert.equal(db.hasTombstone('rollback-keep.txt'), false)
      assert.equal(blobs.exists('rollback-keep.txt'), true)
    })
    assert.equal(fs.existsSync(shadowRollback), true)
    assert.equal(blobs.readText('rollback-keep.txt'), 'must-survive-rollback')
    assert.equal(blobs.readText('outer-ok.txt'), 'outer-ok')

    // Now simulate EBUSY on fs.unlinkSync for all three shadow files during commit!
    const origUnlink = fs.unlinkSync
    let ebusyCount = 0
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', target => {
      if (target === shadowA || target === shadowB || target === shadowC) {
        ebusyCount++
        throw Object.assign(new Error(`EBUSY: resource busy or locked, unlink '${target}'`), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })

    blobs.delete('shadow-ebusy.txt')
    blobs.delete('phys-only-ebusy.txt')
    unlinkStored(shadowC)
    unlinkSpy.mock.restore()

    assert.equal(ebusyCount, 3, 'all three physical shadow unlink attempts must have been exercised')
    assert.equal(fs.existsSync(shadowA), true, 'shadow A must still remain physically on disk due to EBUSY')
    assert.equal(fs.existsSync(shadowB), true, 'shadow B must still remain physically on disk due to EBUSY')
    assert.equal(fs.existsSync(shadowC), true, 'shadow C must still remain physically on disk due to EBUSY')

    const assertAllDeletedAndNeverResurrected = (storeBlobs, dir) => {
      for (const [key, full] of [
        ['shadow-ebusy.txt', shadowA],
        ['phys-only-ebusy.txt', shadowB],
        ['unlink-stored-ebusy.txt', shadowC],
      ]) {
        assert.equal(storeBlobs.exists(key), false, `${key}: exists() must be false`)
        assert.equal(storeBlobs.stat(key), null, `${key}: stat() must be null`)
        assert.equal(storeBlobs.list('').includes(key), false, `${key}: list() must exclude tombstoned key`)
        assert.throws(() => storeBlobs.readBytes(key), { code: 'ENOENT' }, `${key}: readBytes() must throw ENOENT`)
        assert.throws(() => storeBlobs.readRange(key, 0, 4), { code: 'ENOENT' }, `${key}: readRange() must throw ENOENT`)
        assert.equal(hasStored(full), false, `${key}: hasStored() must be false`)
        assert.throws(() => readStored(full, 'utf8'), { code: 'ENOENT' }, `${key}: readStored() must throw ENOENT`)
        assert.throws(() => statStored(full), { code: 'ENOENT' }, `${key}: statStored() must throw ENOENT`)
        assert.equal(namesStored(dir).includes(key), false, `${key}: namesStored() must exclude tombstoned key`)
      }
      // usageBytes must NOT count the tombstoned physical shadow files!
      assert.equal(
        storeBlobs.usageBytes(''),
        Buffer.byteLength('must-survive-rollback') + Buffer.byteLength('outer-ok'),
      )
    }

    assertAllDeletedAndNeverResurrected(blobs, fx.directory)

    // Close and REOPEN fresh storage adapter + readOnly WorkflowDatabase while shadows remain on disk!
    const binding = adapter._storage.binding
    await adapter.close()
    adapter = null

    const roDb = new WorkflowDatabase(fx.directory, binding, { readOnly: true })
    try {
      assert.equal(roDb.hasTombstone('shadow-ebusy.txt'), true)
      assert.equal(roDb.hasTombstone('phys-only-ebusy.txt'), true)
      assert.equal(roDb.hasTombstone('unlink-stored-ebusy.txt'), true)
    } finally {
      roDb.close()
    }

    adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
    })
    assertAllDeletedAndNeverResurrected(adapter.blobs, fx.directory)

    // Subsequent writeBytes (both exclusive: true and ordinary) clears tombstone atomically in SQLite!
    adapter.blobs.writeBytes('shadow-ebusy.txt', Buffer.from('recreated-exclusive'), { exclusive: true })
    assert.equal(adapter._storage.db.hasTombstone('shadow-ebusy.txt'), false)
    assert.equal(adapter.blobs.readText('shadow-ebusy.txt'), 'recreated-exclusive')
    assert.equal(fs.existsSync(shadowA), false, 'stale physical shadow must be unlinked once EBUSY clears')

    adapter._storage.db.put('phys-only-ebusy.txt', Buffer.from('recreated-put'), { publicBlob: true })
    assert.equal(adapter._storage.db.hasTombstone('phys-only-ebusy.txt'), false)
    assert.equal(adapter.blobs.readText('phys-only-ebusy.txt'), 'recreated-put')
  } finally {
    if (adapter) await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 2. [OpenCode R3 #13] JSON-safe stat().ino (NO raw BigInt) & Core collectOrphans
// ---------------------------------------------------------------------------
test('Pre-R6 #2: blobs.stat().ino is always JSON-safe (Number or String, never BigInt) and Core collectOrphans preview + execute succeeds in BOTH SQLite and files mode', async t => {
  // Part A: Direct stat() checks including > MAX_SAFE_INTEGER 64-bit BigInt inode normalization
  for (const mode of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-pre-r6-stat-${mode}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: mode,
    })
    try {
      adapter.blobs.writeBytes('sample.txt', Buffer.from('hello-stat'))
      const st = adapter.blobs.stat('sample.txt')
      assert.ok(st)
      assert.notEqual(typeof st.ino, 'bigint', `${mode}: stat().ino must NEVER be a raw BigInt`)
      assert.ok(typeof st.ino === 'number' || typeof st.ino === 'string')
      assert.doesNotThrow(() => JSON.stringify(st), `${mode}: JSON.stringify(blobs.stat()) must succeed`)
      assert.doesNotThrow(() => JSON.stringify(adapter.blobs.stat('')), `${mode}: root stat must be JSON-safe`)
    } finally {
      await adapter.close()
    }
  }

  // Verify synthetic > MAX_SAFE_INTEGER BigInt inode normalizes losslessly to String
  const fxBig = makeFixture(t, 'dsh-pre-r6-bigino-')
  const bigBlobs = new DshBlobStore({ directory: fxBig.directory })
  bigBlobs.writeBytes('huge.txt', Buffer.from('big-inode'))
  const hugeIno = (1n << 62n) + 12345n
  const origLstat = fs.lstatSync
  const hugeFull = path.join(fxBig.directory, 'huge.txt')
  const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
    const res = origLstat(p, opts)
    if (p === hugeFull && opts?.bigint && res) {
      return Object.assign(Object.create(Object.getPrototypeOf(res)), res, { ino: hugeIno })
    }
    return res
  })
  try {
    const st = bigBlobs.stat('huge.txt')
    assert.equal(typeof st.ino, 'string', 'inode > MAX_SAFE_INTEGER must normalize to lossless String')
    assert.equal(st.ino, hugeIno.toString())
    assert.doesNotThrow(() => JSON.stringify(st))
  } finally {
    lstatSpy.mock.restore()
  }

  // Part B: End-to-end Core collectOrphans preview + execute in BOTH SQLite and files mode!
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`dsh-pre-r6-orphans-${mode}-`)
    const server = await startMockSseServer(() => ({
      id: `resp_orphan_${mode}`,
      text: 'Task finished cleanly.',
    }))
    let host = null
    try {
      host = await createDirectHost({
        storageFormat: mode,
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        directory: ws.directory,
        provider: 'mock-openai',
        model: 'mock-orphan-model',
        transport: 'direct',
        systemPrompt: 'Deterministic orphan test worker.',
        allowedTools: ['read'],
        supervision: false,
        direct: {
          endpoint: server.endpoint,
          api: 'openai-compatible',
          protocol: 'chat-completions',
          durable: true,
          runtime: {
            modules: ['filesystem', 'state'],
            sandboxMode: 'workspace-write',
            approvalPolicy: 'never',
            instructions: false,
          },
        },
        maxOutputTokens: 512,
        maxRequestsPerTask: 4,
        timeoutMs: 30000,
      })

      host.runner.submit({
        taskGraph: {
          title: 'Orphan Maintenance Test',
          nodes: [
            { key: 'root', kind: 'container', label: 'Root' },
            { key: 'work', kind: 'leaf', label: 'Work', parent: 'root' },
          ],
          edges: [],
        },
        contextGraph: {
          nodes: [{ key: 'spec', content: 'Complete immediately.', parents: [] }],
          bindings: [{ task: 'work', instruction: 'Finish now.', contexts: ['spec'], inheritReports: [], tools: ['read'] }],
        },
      })
      const finished = await host.runner.runNext({ expectedRevision: 1, choice: 0 })
      const state = host.runner.graph.read()
      const leaf = Object.values(state.graph.state.leaves).find(item => item.attemptId)
      assert.ok(leaf?.attemptId, `${mode}: completed leaf must have attemptId`)

      // Drop a real interrupted-write orphan inside the attempt's continuation/ prefix!
      const hostBlobs = host.runner.host.storage.blobs
      const orphanKey = `${leaf.attemptId}/continuation/.journal-${randomUUID()}.tmp`
      hostBlobs.writeBytes(orphanKey, Buffer.from('{"interrupted":true}\n'))
      assert.equal(hostBlobs.exists(orphanKey), true)

      // Preview MUST succeed without BigInt serialization error!
      const preview = await host.runner.collectOrphans({ expectedRevision: finished.revision })
      assert.equal(preview.dryRun, true, `${mode}: preview must be dryRun`)
      assert.match(preview.planChecksum, /^[a-f0-9]{64}$/)
      assert.equal(preview.files.length, 1, `${mode}: preview must discover the exact orphan`)
      assert.equal(preview.files[0].key, orphanKey)
      assert.notEqual(typeof preview.files[0].ino, 'bigint')
      assert.doesNotThrow(() => JSON.stringify(preview))

      // Live execution using planChecksum deletes ONLY the orphan
      const cleaned = await host.runner.collectOrphans({
        expectedRevision: finished.revision,
        planChecksum: preview.planChecksum,
      })
      assert.equal(cleaned.dryRun, false)
      assert.equal(cleaned.removed, 1)
      assert.equal(hostBlobs.exists(orphanKey), false)
    } finally {
      if (host) await host.close()
      await server.close()
      ws.cleanup()
    }
  }
})

// ---------------------------------------------------------------------------
// 3. [OpenCode R3 #14] SQLite journal listStepsOrdered numeric-first ordering
// ---------------------------------------------------------------------------
test('Pre-R6 #3: SqliteFlowJournalStore.listStepsOrdered puts canonical non-negative integers numerically ascending first, then non-numeric keys lexicographically', t => {
  for (const mode of ['hosted', 'standalone']) {
    const fx = makeFixture(t, `dsh-pre-r6-steps-${mode}-`)
    const hostDb = mode === 'hosted' ? new WorkflowDatabase(fx.directory, 'pre-r6-steps', { create: true }) : null
    const sqlite = mode === 'hosted'
      ? new SqliteFlowJournalStore({ workflowDatabase: hostDb })
      : new SqliteFlowJournalStore({ directory: fx.directory })
    const memory = new MemoryFlowJournalStore()
    try {
      const inv1 = 'inv-core-parity'
      const coreKeys = ['alpha', '10', '2', 'beta', '0', '1', '100', '9']
      for (const k of coreKeys) {
        sqlite.startStep(inv1, k, `h-${k}`)
        sqlite.finishStep(inv1, k, `h-${k}`, { k })
        memory.startStep(inv1, k, `h-${k}`)
        memory.finishStep(inv1, k, `h-${k}`, { k })
      }
      const sqlOrder = sqlite.listStepsOrdered(inv1).map(r => r.k)
      const memOrder = memory.listStepsOrdered(inv1).map(r => r.k)
      assert.deepEqual(sqlOrder, ['0', '1', '2', '9', '10', '100', 'alpha', 'beta'], `${mode}: canonical numeric-first order`)
      assert.deepEqual(sqlOrder, memOrder, `${mode}: must match MemoryFlowJournalStore 100%`)

      // Edge case: exact reproducer ["alpha", "2", "10"] + leading-zero / negative / mixed / >int64 keys
      // Must match UnitFlowCore MemoryFlowJournalStore comparator 100%.
      const inv2 = 'inv-edge-keys'
      const edgeKeys = ['alpha', '2', '10', '01', '-1', '2a', '99999999999999999999', '0']
      for (const k of edgeKeys) {
        sqlite.startStep(inv2, k, `h-${k}`)
        memory.startStep(inv2, k, `h-${k}`)
      }
      assert.deepEqual(
        sqlite.listStepsOrdered(inv2).map(r => r.k),
        memory.listStepsOrdered(inv2).map(r => r.k),
        `${mode}: edge keys must match MemoryFlowJournalStore comparator 100%`,
      )
    } finally {
      sqlite.close()
      hostDb?.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 4. [OpenCode R3 #16] Distinct named SQLite ledgers namespaced by fileName
// ---------------------------------------------------------------------------
test('Pre-R6 #4: distinct named SQLite ledgers (first.json, second.json, default, state, witness.json) are fully isolated on the same backing store', async t => {
  const fx = makeFixture(t, 'dsh-pre-r6-named-ledgers-')
  let adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    const db = adapter._storage.db
    const opts = fileName => ({
      fileName,
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })

    // Public blob 'graph' coexists cleanly alongside all ledgers
    adapter.blobs.writeBytes('graph', Buffer.from('public-graph'))

    const defaultLedger = adapter.openLedger({ codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate })
    const first = adapter.openLedger(opts('first.json'))
    const second = adapter.openLedger(opts('second.json'))
    const stateNamed = adapter.openLedger(opts('state'))
    const witnessNamed = adapter.openLedger(opts('witness.json'))

    // Commit independent revisions to each ledger
    defaultLedger.compareAndSwap(0, () => ({ revision: 1, name: 'default-v1' }))
    first.compareAndSwap(0, () => ({ revision: 1, name: 'first-v1' }))
    first.compareAndSwap(1, prev => ({ revision: prev.revision + 1, name: 'first-v2' }))
    second.compareAndSwap(0, () => ({ revision: 1, name: 'second-v1' }))
    stateNamed.compareAndSwap(0, () => ({ revision: 1, name: 'state-named-v1' }))
    witnessNamed.compareAndSwap(0, () => ({ revision: 1, name: 'witness-named-v1' }))

    // Verify complete isolation across all 5 ledgers
    assert.deepEqual(defaultLedger.read(), { revision: 1, name: 'default-v1' })
    assert.deepEqual(first.read(), { revision: 2, name: 'first-v2' })
    assert.deepEqual(second.read(), { revision: 1, name: 'second-v1' })
    assert.deepEqual(stateNamed.read(), { revision: 1, name: 'state-named-v1' })
    assert.deepEqual(witnessNamed.read(), { revision: 1, name: 'witness-named-v1' })

    // Verify default uses .unitflow-ledger/state & witness while named ledgers use distinct isolated keys
    assert.ok(db.info('.unitflow-ledger/state'))
    assert.ok(db.info('.unitflow-ledger/witness'))
    assert.ok(db.info('.unitflow-ledger/by-name/f-first.json/state'))
    assert.ok(db.info('.unitflow-ledger/by-name/f-first.json/witness'))
    assert.ok(db.info('.unitflow-ledger/by-name/f-second.json/state'))
    assert.ok(db.info('.unitflow-ledger/by-name/f-second.json/witness'))
    assert.ok(db.info('.unitflow-ledger/by-name/f-state/state'))
    assert.ok(db.info('.unitflow-ledger/by-name/f-witness.json/state'))
    assert.ok(db.info('.unitflow-ledger/by-name/f-witness.json/witness'))

    // Tamper ONLY first.json's state -> ONLY first.json enters GRAPH_WITNESS_CONFLICT; all others stay READY!
    db.put('.unitflow-ledger/by-name/f-first.json/state', Buffer.from(JSON.stringify({ revision: 2, name: 'TAMPERED' }) + '\n'))
    assert.equal(first.inspect().presence.state, 'GRAPH_WITNESS_CONFLICT')
    assert.equal(second.inspect().presence.state, 'READY')
    assert.equal(defaultLedger.inspect().presence.state, 'READY')
    assert.equal(stateNamed.inspect().presence.state, 'READY')
    assert.equal(witnessNamed.inspect().presence.state, 'READY')

    // Restore first.json -> recovers cleanly without affecting second.json
    const plan = first.recoveryPlan()
    assert.equal(plan.canRestore, true)
    assert.equal(first.restore(plan.expectedWitnessChecksum).restored, true)
    assert.deepEqual(first.read(), { revision: 2, name: 'first-v2' })
    assert.deepEqual(second.read(), { revision: 1, name: 'second-v1' })

    // Public blobs remain untouched and internal ledger keys stay hidden from public blob API
    assert.equal(adapter.blobs.readText('graph'), 'public-graph')
    adapter.blobs.delete('graph')
    adapter.blobs.writeBytes('graph/state', Buffer.from('public-graph-state'))
    assert.equal(adapter.blobs.readText('graph/state'), 'public-graph-state')
    assert.equal(adapter.blobs.list('').includes('.unitflow-ledger'), false)

    // Reopen fresh adapter and verify all named ledgers survive persistence cleanly
    await adapter.close()
    adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
    })
    assert.deepEqual(adapter.openLedger(opts('first.json')).read(), { revision: 2, name: 'first-v2' })
    assert.deepEqual(adapter.openLedger(opts('second.json')).read(), { revision: 1, name: 'second-v1' })
    assert.deepEqual(adapter.openLedger({ codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate }).read(), { revision: 1, name: 'default-v1' })
  } finally {
    if (adapter) await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 5. [OpenCode R3 #3 & Pi R2 #15] Legacy generic ledger witness upgrade & PREPARED checksum fidelity
// ---------------------------------------------------------------------------
test('Pre-R6 #5: digestVersion:2 witnesses, legacy v1 generic witness upgrade (READY when unchanged, CONFLICT when mutated), and zero PREPARED checksum aliasing', async t => {
  const fakeHex = 'b'.repeat(64)

  for (const mode of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-pre-r6-witness-${mode}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: mode,
    })
    try {
      const factory = fields => {
        const raw = new FileGraphStore(fields)
        return adapter._storage?.db ? graphView(raw, fields, adapter._storage.db) : raw
      }
      const makeStore = (fileName, codec = null) => new TrackedGraphStore(
        {
          projectRoot: fx.storageRoot,
          directory: fx.directory,
          fileName,
          codec,
          validator: genericValidate,
          updateValidator: genericUpdateValidate,
        },
        factory,
      )

      // Subcase A: Newly written witnesses carry digestVersion: 2 and canonical digest(doc)
      const freshStore = makeStore('fresh-v2.json')
      const docV1 = { revision: 1, checksum: fakeHex, payload: 'authentic' }
      freshStore.compareAndSwap(0, () => docV1)
      const freshWitness = freshStore.witness.read()
      assert.equal(freshWitness.digestVersion, 2, `${mode}: newly written witness must stamp digestVersion: 2`)
      assert.equal(freshWitness.candidateChecksum, digest(docV1), `${mode}: v2 witness must record full canonical digest`)

      // Subcase B: Legacy v1 COMMITTED witness (no digestVersion, candidateChecksum === doc.checksum)
      const legacyStore = makeStore('legacy-v1.json')
      const legacyDoc = { revision: 1, checksum: fakeHex, payload: 'legacy-original' }
      const legacyBody = {
        revision: 2,
        binding: legacyStore.binding,
        phase: 'COMMITTED',
        committed: legacyDoc,
        candidateChecksum: fakeHex, // Legacy v1 trusted doc.checksum!
      }
      const legacyWitness = { ...legacyBody, checksum: digest(legacyBody) }
      assert.equal(legacyWitness.digestVersion, undefined)

      if (mode === 'files') {
        fs.mkdirSync(path.dirname(legacyStore.witness.file), { recursive: true, mode: 0o700 })
        fs.writeFileSync(legacyStore.file, JSON.stringify(legacyDoc) + '\n', { mode: 0o600 })
        fs.writeFileSync(legacyStore.witness.file, JSON.stringify(legacyWitness) + '\n', { mode: 0o600 })
      } else {
        adapter._storage.db.put('.unitflow-ledger/by-name/f-legacy-v1.json/state', JSON.stringify(legacyDoc) + '\n')
        adapter._storage.db.put('.unitflow-ledger/by-name/f-legacy-v1.json/witness', JSON.stringify(legacyWitness) + '\n')
      }

      // Unchanged legacy ledger MUST validate cleanly and return READY!
      const inspectedReady = legacyStore.inspect()
      assert.equal(inspectedReady.presence.state, 'READY', `${mode}: unchanged legacy v1 generic ledger must return READY`)
      assert.deepEqual(legacyStore.read(), legacyDoc)

      // CRITICAL SECURITY INVARIANT: Mutated doc with SAME 64-hex checksum MUST STILL return GRAPH_WITNESS_CONFLICT!
      const mutatedDoc = { revision: 1, checksum: fakeHex, payload: 'MUTATED-COLLIDING' }
      if (mode === 'files') {
        fs.writeFileSync(legacyStore.file, JSON.stringify(mutatedDoc) + '\n', { mode: 0o600 })
      } else {
        adapter._storage.db.put('.unitflow-ledger/by-name/f-legacy-v1.json/state', JSON.stringify(mutatedDoc) + '\n')
      }
      const inspectedConflict = legacyStore.inspect()
      assert.equal(inspectedConflict.presence.state, 'GRAPH_WITNESS_CONFLICT', `${mode}: mutated legacy doc with colliding checksum must fail closed with GRAPH_WITNESS_CONFLICT`)
      assert.throws(() => legacyStore.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })

      // Restore recovers exact legacyDoc, and next CAS upgrades witness to digestVersion: 2
      const plan = legacyStore.recoveryPlan()
      assert.equal(plan.canRestore, true)
      assert.equal(legacyStore.restore(plan.expectedWitnessChecksum).restored, true)
      assert.deepEqual(legacyStore.read(), legacyDoc)

      legacyStore.compareAndSwap(1, prev => ({ ...prev, revision: 2, payload: 'upgraded-v2' }))
      assert.equal(legacyStore.witness.read().digestVersion, 2)

      // Subcase C: Forged digestVersion: 2 witness with v1 fakeHex candidateChecksum MUST fail WITNESS_INVALID!
      const forgedBody = {
        revision: 4,
        binding: legacyStore.binding,
        phase: 'COMMITTED',
        digestVersion: 2,
        committed: legacyDoc,
        candidateChecksum: fakeHex,
      }
      const forgedWitness = { ...forgedBody, checksum: digest(forgedBody) }
      if (mode === 'files') {
        fs.writeFileSync(legacyStore.witness.file, JSON.stringify(forgedWitness) + '\n', { mode: 0o600 })
      } else {
        adapter._storage.db.put('.unitflow-ledger/by-name/f-legacy-v1.json/witness', JSON.stringify(forgedWitness) + '\n')
      }
      assert.equal(legacyStore.inspect().presence.state, 'WITNESS_INVALID', `${mode}: v2 witness must never accept unverified v1 attachment checksum`)

      // Subcase D [Pi R2 #15]: PREPARED witness records digestVersion:2 + full canonical digest(doc),
      // so a doc WITH vs WITHOUT an optional `checksum` field (even graph-shaped!) NEVER aliases during PREPARED recovery!
      const prepStore = makeStore('prepared-fidelity.json', undefined) // default unitSnapshotCodec!
      const graphShapedWithoutChecksum = {
        schema: 1,
        revision: 1,
        graph: { state: {}, events: [], checksum: '1'.repeat(64) },
        contexts: { version: '2'.repeat(64) },
        reports: [],
      }
      const graphShapedWithChecksum = {
        ...graphShapedWithoutChecksum,
        checksum: digest(graphShapedWithoutChecksum),
      }
      // Note that legacy documentChecksum() returned the same value for both!
      assert.equal(documentChecksum(graphShapedWithoutChecksum), documentChecksum(graphShapedWithChecksum))

      // Write PREPARED witness for doc WITHOUT checksum (as compareAndSwapPrepared does)
      const prepWitness = prepStore.writeWitness(null, 'PREPARED', null, digest(graphShapedWithoutChecksum))
      assert.equal(prepWitness.digestVersion, 2)
      assert.equal(prepWitness.candidateChecksum, digest(graphShapedWithoutChecksum))

      // Place doc WITH checksum on disk -> MUST NOT alias or reconcile!
      if (mode === 'files') {
        fs.writeFileSync(prepStore.file, JSON.stringify(graphShapedWithChecksum) + '\n', { mode: 0o600 })
      } else {
        adapter._storage.db.put('.unitflow-ledger/by-name/f-prepared-fidelity.json/state', JSON.stringify(graphShapedWithChecksum) + '\n')
      }
      assert.equal(
        prepStore.inspect().presence.state,
        'COMMIT_REQUIRES_RECONCILIATION',
        `${mode}: doc WITH optional checksum must NEVER alias PREPARED witness for doc WITHOUT checksum`,
      )

      // Place exact doc WITHOUT checksum on disk -> reconciles cleanly to COMMITTED v2 READY!
      if (mode === 'files') {
        fs.writeFileSync(prepStore.file, JSON.stringify(graphShapedWithoutChecksum) + '\n', { mode: 0o600 })
      } else {
        adapter._storage.db.put('.unitflow-ledger/by-name/f-prepared-fidelity.json/state', JSON.stringify(graphShapedWithoutChecksum) + '\n')
      }
      const reconciled = prepStore.inspect()
      assert.equal(reconciled.presence.state, 'READY', `${mode}: exact matching PREPARED doc must reconcile to READY`)
      assert.equal(prepStore.witness.read().digestVersion, 2)
      assert.equal(prepStore.witness.read().phase, 'COMMITTED')
      assert.deepEqual(prepStore.read(), graphShapedWithoutChecksum)
    } finally {
      await adapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 6. [Pi R2 #5 & #6] Backup verifies ALL retained generations before eviction & atomic exclusive restore
// ---------------------------------------------------------------------------
test('Pre-R6 #6A: backupWorkflow verifies ALL retained generations before publish/eviction and preserves healthy older generation on corruption or missing block', t => {
  const fx = makeFixture(t, 'dsh-pre-r6-backup-retain-')
  const binding = 'pre-r6-retain-verify'
  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  const recoveryDir = path.join(fx.directory, 'recovery')
  const manifestPath = path.join(recoveryDir, 'manifest.json')
  try {
    // Gen 1 (healthy older generation we MUST NOT evict if Gen 2 is corrupted!)
    db.put('gen1-payload.bin', randomBytes(150 * 1024))
    const gen1 = backupWorkflow(db)

    // Gen 2 (adds a unique 150KB incompressible blob so Gen 2 has blocks unique to Gen 2!)
    db.remove('gen1-payload.bin')
    db.put('gen2-only.bin', randomBytes(150 * 1024))
    const gen2 = backupWorkflow(db)

    const manifestBefore = fs.readFileSync(manifestPath, 'utf8')
    const parsedBefore = JSON.parse(manifestBefore).content
    const gen1Groups = new Set(parsedBefore.generations[1].groups)
    const gen2UniqueKey = parsedBefore.generations[0].groups.find(k => !gen1Groups.has(k))
    assert.ok(gen2UniqueKey, 'Gen 2 must have at least one unique block not in Gen 1')

    // Corrupt 1 byte of Gen 2's unique block on disk!
    const uniqueObj = parsedBefore.objects[gen2UniqueKey]
    const uniquePartPath = path.join(recoveryDir, uniqueObj.part)
    const origPartBytes = fs.readFileSync(uniquePartPath)
    const corruptedBytes = Buffer.from(origPartBytes)
    corruptedBytes[uniqueObj.at + Math.floor(uniqueObj.n / 2)] ^= 0xff
    fs.writeFileSync(uniquePartPath, corruptedBytes, { mode: 0o600 })

    // Prepare Gen 3 with brand new content (does NOT share gen2UniqueKey, so self-heal won't touch it!).
    // Publishing Gen 3 would retain [gen3, gen2] and EVICT healthy Gen 1!
    db.remove('gen2-only.bin')
    db.put('gen3-only.bin', randomBytes(150 * 1024))

    const partsBeforeAttempt = new Set(fs.readdirSync(recoveryDir).filter(n => n.startsWith('part-')))
    assert.throws(
      () => backupWorkflow(db),
      { code: 'WORKFLOW_BACKUP_BLOCK_CHANGED' },
      'capture() must fail closed with WORKFLOW_BACKUP_BLOCK_CHANGED when an older retained generation has a corrupted block',
    )

    // Manifest MUST be untouched (Gen 1 NOT evicted!) and no newly created orphan segments leaked!
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), manifestBefore, 'manifest.json must NOT be overwritten on failed capture')
    const partsAfterCorrupt = new Set(fs.readdirSync(recoveryDir).filter(n => n.startsWith('part-')))
    assert.deepEqual([...partsAfterCorrupt].sort(), [...partsBeforeAttempt].sort())

    // Also test MISSING segment file for Gen 2's unique block -> fails closed with WORKFLOW_BACKUP_BLOCK_CHANGED!
    fs.unlinkSync(uniquePartPath)
    assert.throws(
      () => backupWorkflow(db),
      { code: 'WORKFLOW_BACKUP_BLOCK_CHANGED' },
      'capture() must fail closed with WORKFLOW_BACKUP_BLOCK_CHANGED when an older retained generation segment is missing',
    )
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), manifestBefore)

    // Healthy Gen 1 MUST still be 100% restorable!
    const restoreDir = path.join(fx.base, 'restore-gen1')
    fs.mkdirSync(restoreDir, { mode: 0o700 })
    restoreWorkflow(recoveryDir, path.join(restoreDir, 'workflow.sqlite'), gen1.generation)
    const restored1 = new WorkflowDatabase(restoreDir, binding, { readOnly: true })
    try {
      assert.ok(restored1.info('gen1-payload.bin'))
    } finally {
      restored1.close()
    }
    assert.ok(gen2.generation)
  } finally {
    db.close()
  }
})

test('Pre-R6 #6B: atomicPublishExclusive and restoreWorkflow NEVER overwrite an independently created destination (both linkSync and EXDEV/EPERM/ENOTSUP fallback)', t => {
  const fx = makeFixture(t, 'dsh-pre-r6-restore-excl-')
  const binding = 'pre-r6-restore-excl'
  const srcDir = path.join(fx.base, 'src')
  fs.mkdirSync(srcDir, { mode: 0o700 })
  const db = new WorkflowDatabase(srcDir, binding, { create: true })
  let genId
  try {
    db.put('attempt_r6/continuation/state.json', JSON.stringify({ ok: true }))
    genId = backupWorkflow(db).generation
  } finally {
    db.close()
  }
  const recoveryDir = path.join(srcDir, 'recovery')

  // Part 1: Direct unit test on atomicPublishExclusive (linkSync + EXDEV/EPERM/ENOTSUP fallback)
  for (const fallbackCode of [null, 'EXDEV', 'EPERM', 'ENOTSUP']) {
    const unitDir = path.join(fx.base, `unit-${fallbackCode ?? 'link'}`)
    fs.mkdirSync(unitDir, { mode: 0o700 })
    const stagedOk = path.join(unitDir, '.staged-ok')
    const dstOk = path.join(unitDir, 'published.bin')
    fs.writeFileSync(stagedOk, 'exclusive-payload', { mode: 0o600 })
    atomicPublishExclusive(stagedOk, dstOk, {
      link: fallbackCode
        ? () => { throw Object.assign(new Error(fallbackCode), { code: fallbackCode }) }
        : fs.linkSync,
    })
    assert.equal(fs.existsSync(stagedOk), false)
    assert.equal(fs.readFileSync(dstOk, 'utf8'), 'exclusive-payload')

    // Existing destination MUST fail with EEXIST without overwriting!
    const stagedClash = path.join(unitDir, '.staged-clash')
    fs.writeFileSync(stagedClash, 'DO-NOT-OVERWRITE', { mode: 0o600 })
    assert.throws(
      () => atomicPublishExclusive(stagedClash, dstOk, {
        link: fallbackCode
          ? () => { throw Object.assign(new Error(fallbackCode), { code: fallbackCode }) }
          : fs.linkSync,
      }),
      { code: 'EEXIST' },
    )
    assert.equal(fs.readFileSync(dstOk, 'utf8'), 'exclusive-payload', 'existing destination must NEVER be overwritten')
  }

  // Part 2: restoreWorkflow concurrent independent creator race (bypassing .workflow-open.lock!)
  // Tested for BOTH primary linkSync AND EXDEV/EPERM/ENOTSUP O_CREAT|O_EXCL fallback!
  for (const fallbackCode of [null, 'EXDEV', 'EPERM', 'ENOTSUP']) {
    const destDir = path.join(fx.base, `race-${fallbackCode ?? 'link'}`)
    fs.mkdirSync(destDir, { mode: 0o700 })
    const destFile = path.join(destDir, 'workflow.sqlite')
    const independentPayload = `INDEPENDENT-CREATOR-${fallbackCode ?? 'link'}`

    const origLink = fs.linkSync
    let racerFired = false
    const linkSpy = t.mock.method(fs, 'linkSync', (from, to) => {
      if (to === destFile && !racerFired) {
        racerFired = true
        // Independent creator creates destination AFTER restoreLocked's lstatSync check!
        fs.writeFileSync(destFile, independentPayload, { mode: 0o600 })
      }
      if (to === destFile && fallbackCode) {
        throw Object.assign(new Error(`simulated ${fallbackCode}`), { code: fallbackCode })
      }
      return origLink(from, to)
    })

    try {
      assert.throws(
        () => restoreWorkflow(recoveryDir, destFile, genId),
        { code: 'EEXIST' },
        `${fallbackCode ?? 'linkSync'}: restoreWorkflow must fail cleanly with EEXIST when independent creator wins`,
      )
    } finally {
      linkSpy.mock.restore()
    }
    assert.equal(racerFired, true)
    assert.equal(
      fs.readFileSync(destFile, 'utf8'),
      independentPayload,
      `${fallbackCode ?? 'linkSync'}: independently created destination must NEVER be overwritten`,
    )
    assert.equal(
      fs.readdirSync(destDir).some(name => name.startsWith('.restore-')),
      false,
      'failed restore must clean up its .restore-* staged file',
    )
    assert.equal(
      fs.existsSync(path.join(destDir, 'attempt_r6')),
      false,
      'failed restore must roll back newly created empty record directories',
    )
  }

  // Part 3: Healthy restoreWorkflow under EXDEV/ENOTSUP fallback succeeds and DB passes integrity_check!
  for (const fallbackCode of ['EXDEV', 'ENOTSUP']) {
    const okDir = path.join(fx.base, `restore-ok-${fallbackCode}`)
    fs.mkdirSync(okDir, { mode: 0o700 })
    const okFile = path.join(okDir, 'workflow.sqlite')
    const linkSpy = t.mock.method(fs, 'linkSync', () => {
      throw Object.assign(new Error(`simulated ${fallbackCode}`), { code: fallbackCode })
    })
    try {
      assert.equal(restoreWorkflow(recoveryDir, okFile, genId), genId)
    } finally {
      linkSpy.mock.restore()
    }
    const opened = new WorkflowDatabase(okDir, binding, { readOnly: true })
    try {
      assert.equal(opened.q('PRAGMA integrity_check').get().integrity_check, 'ok')
      assert.equal(JSON.parse(opened.read('attempt_r6/continuation/state.json').toString('utf8')).ok, true)
    } finally {
      opened.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 7. [Pi R2 #11] Files-mode blobs.tx() genuine transactional rollback
// ---------------------------------------------------------------------------
test('Pre-R6 #7: files-mode blobs.tx() rejects async/thenable callbacks, rolls back overwrites/deletes/new files/dirs/modes, and supports nested savepoints', async t => {
  const fx = makeFixture(t, 'dsh-pre-r6-files-tx-')
  const blobs = new DshBlobStore({ directory: fx.directory })
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  // Seed initial files with distinct custom modes (0o640 & 0o644)
  const fOverwrite = path.join(fx.directory, 'existing-overwrite.txt')
  const fDelete = path.join(fx.directory, 'existing-delete.txt')
  const fMorph = path.join(fx.directory, 'morph')
  fs.writeFileSync(fOverwrite, 'orig-overwrite', { mode: 0o640 })
  fs.chmodSync(fOverwrite, 0o640)
  fs.writeFileSync(fDelete, 'orig-delete', { mode: 0o644 })
  fs.chmodSync(fDelete, 0o644)
  fs.writeFileSync(fMorph, 'orig-morph-file', { mode: 0o600 })
  fs.chmodSync(fMorph, 0o600)

  // Subcase A: Reject async function synchronously without running body
  let asyncRan = false
  assert.throws(
    () => blobs.tx(async () => {
      asyncRan = true
      blobs.writeBytes('should-not-run.txt', Buffer.from('bad'))
    }),
    { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
  )
  assert.equal(asyncRan, false)
  assert.equal(blobs.exists('should-not-run.txt'), false)

  // Subcase B: Sync callback mutating files then returning Promise -> rolls back mutations & blocks delayed writes!
  let delayedErr = null
  assert.throws(
    () => blobs.tx(() => {
      blobs.writeBytes('existing-overwrite.txt', Buffer.from('thenable-mutated'))
      blobs.writeBytes('thenable-new.txt', Buffer.from('created-before-promise'))
      return Promise.resolve().then(() => {
        try {
          blobs.writeBytes('delayed-after-reject.txt', Buffer.from('evil'))
        } catch (err) {
          delayedErr = err
          throw err
        }
      })
    }),
    { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
  )
  await new Promise(resolve => setTimeout(resolve, 25))
  assert.equal(delayedErr?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
  assert.equal(blobs.readText('existing-overwrite.txt'), 'orig-overwrite')
  if (process.platform !== 'win32') assert.equal(fs.statSync(fOverwrite).mode & 0o777, 0o640)
  assert.equal(blobs.exists('thenable-new.txt'), false)
  assert.equal(blobs.exists('delayed-after-reject.txt'), false)
  assert.deepEqual(unhandled, [], 'no unhandledRejection may be emitted')

  // Subcase C: Multi-mutation rollback (overwrite + delete + new nested dir/file + file->dir morph)
  assert.throws(
    () => blobs.tx(() => {
      blobs.writeBytes('existing-overwrite.txt', Buffer.from('v2'))
      blobs.writeBytes('existing-overwrite.txt', Buffer.from('v3'))
      blobs.delete('existing-delete.txt')
      blobs.writeBytes('brand-new.txt', Buffer.from('created'))
      blobs.writeBytes('new-dir/nested/deep.txt', Buffer.from('deep-val'))
      // Delete regular file 'morph' and create directory 'morph/child.txt' in its place!
      blobs.delete('morph')
      blobs.writeBytes('morph/child.txt', Buffer.from('morphed-child'))
      throw new Error('rollback-all')
    }),
    /rollback-all/,
  )
  assert.equal(blobs.readText('existing-overwrite.txt'), 'orig-overwrite')
  if (process.platform !== 'win32') assert.equal(fs.statSync(fOverwrite).mode & 0o777, 0o640, 'original mode 0o640 must be restored')
  assert.equal(blobs.readText('existing-delete.txt'), 'orig-delete')
  if (process.platform !== 'win32') assert.equal(fs.statSync(fDelete).mode & 0o777, 0o644, 'original mode 0o644 must be restored')
  assert.equal(blobs.exists('brand-new.txt'), false)
  assert.equal(blobs.exists('new-dir/nested/deep.txt'), false)
  assert.equal(fs.existsSync(path.join(fx.directory, 'new-dir')), false, 'newly created empty nested dirs must be cleaned on rollback')
  assert.equal(fs.lstatSync(fMorph).isFile(), true, 'morphed regular file must be restored as regular file')
  assert.equal(blobs.readText('morph'), 'orig-morph-file')

  // Subcase D: Nested savepoints (inner rollback + outer commit, AND inner commit + outer rollback)
  const committedVal = blobs.tx(() => {
    blobs.writeBytes('existing-overwrite.txt', Buffer.from('outer-v1'))
    try {
      blobs.tx(() => {
        blobs.writeBytes('existing-overwrite.txt', Buffer.from('inner-reverted'))
        blobs.writeBytes('inner-temp.txt', Buffer.from('gone'))
        blobs.delete('existing-delete.txt')
        throw new Error('inner-fail')
      })
    } catch (err) {
      assert.match(err.message, /inner-fail/)
    }
    assert.equal(blobs.readText('existing-overwrite.txt'), 'outer-v1')
    assert.equal(blobs.exists('inner-temp.txt'), false)
    assert.equal(blobs.readText('existing-delete.txt'), 'orig-delete')
    return 'committed-ok'
  })
  assert.equal(committedVal, 'committed-ok')
  assert.equal(blobs.readText('existing-overwrite.txt'), 'outer-v1')

  // Inner commits then outer rolls back -> BOTH inner and outer changes rolled back!
  assert.throws(
    () => blobs.tx(() => {
      blobs.writeBytes('existing-overwrite.txt', Buffer.from('outer-v2'))
      blobs.tx(() => {
        blobs.writeBytes('existing-overwrite.txt', Buffer.from('inner-v3'))
        blobs.writeBytes('inner-promoted.txt', Buffer.from('promoted'))
      })
      assert.equal(blobs.readText('inner-promoted.txt'), 'promoted')
      throw new Error('outer-fail')
    }),
    /outer-fail/,
  )
  assert.equal(blobs.readText('existing-overwrite.txt'), 'outer-v1')
  assert.equal(blobs.exists('inner-promoted.txt'), false)
})

// ---------------------------------------------------------------------------
// 8. [Pi R2 #12 & #13] Concurrent sibling parent-dir mkdir EEXIST race & case-folded publish lease
// ---------------------------------------------------------------------------
test('Pre-R6 #8: parent-dir mkdir EEXIST race proceeds on real dir / rejects symlink or file, and case/NFC-folded aliases share one exclusive publish lease', async t => {
  // Subcase A [Pi R2 #12]: Sibling race on mkdirSync throwing EEXIST
  const fxDir = makeFixture(t, 'dsh-pre-r6-mkdir-race-')
  const blobs = new DshBlobStore({ directory: fxDir.directory })
  const racedDir = path.join(fxDir.directory, 'raced-parent')
  const origMkdir = fs.mkdirSync

  let racedRealDir = false
  const mkdirRealSpy = t.mock.method(fs, 'mkdirSync', (target, opts) => {
    if (target === racedDir && !racedRealDir) {
      racedRealDir = true
      origMkdir(target, { mode: 0o700 }) // Sibling creates real directory first!
      throw Object.assign(new Error(`EEXIST: file already exists, mkdir '${target}'`), { code: 'EEXIST' })
    }
    return origMkdir(target, opts)
  })
  try {
    blobs.writeBytes('raced-parent/nested/item.txt', Buffer.from('raced-ok'))
  } finally {
    mkdirRealSpy.mock.restore()
  }
  assert.equal(racedRealDir, true)
  assert.equal(blobs.readText('raced-parent/nested/item.txt'), 'raced-ok')

  // If attacker races a symlink into place before mkdirSync -> MUST fail closed with WORKFLOW_STORAGE_UNSAFE_FILE!
  const racedSym = path.join(fxDir.directory, 'raced-sym')
  const outsideDir = path.join(fxDir.base, 'outside-dir')
  fs.mkdirSync(outsideDir, { mode: 0o700 })
  let racedSymlink = false
  const mkdirSymSpy = t.mock.method(fs, 'mkdirSync', (target, opts) => {
    if (target === racedSym && !racedSymlink) {
      racedSymlink = true
      fs.symlinkSync(outsideDir, target)
      throw Object.assign(new Error(`EEXIST: file already exists, mkdir '${target}'`), { code: 'EEXIST' })
    }
    return origMkdir(target, opts)
  })
  try {
    assert.throws(
      () => blobs.writeBytes('raced-sym/escape.txt', Buffer.from('nope')),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
  } finally {
    mkdirSymSpy.mock.restore()
  }
  assert.equal(racedSymlink, true)
  assert.equal(fs.existsSync(path.join(outsideDir, 'escape.txt')), false)

  // If attacker races a regular file into place before mkdirSync -> MUST fail closed with WORKFLOW_STORAGE_UNSAFE_FILE!
  const racedFile = path.join(fxDir.directory, 'raced-file')
  let racedRegFile = false
  const mkdirFileSpy = t.mock.method(fs, 'mkdirSync', (target, opts) => {
    if (target === racedFile && !racedRegFile) {
      racedRegFile = true
      fs.writeFileSync(target, 'not-a-dir', { mode: 0o600 })
      throw Object.assign(new Error(`EEXIST: file already exists, mkdir '${target}'`), { code: 'EEXIST' })
    }
    return origMkdir(target, opts)
  })
  try {
    assert.throws(
      () => blobs.writeBytes('raced-file/child.txt', Buffer.from('nope')),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
  } finally {
    mkdirFileSpy.mock.restore()
  }
  assert.equal(racedRegFile, true)

  // Subcase B [Pi R2 #13]: Case-folded + NFC-normalized exclusive publish lease key
  const dir = fxDir.directory
  assert.equal(
    exclusivePublishLockPath(path.join(dir, 'Report.JSON')),
    exclusivePublishLockPath(path.join(dir, 'report.json')),
    'ASCII case aliases must map to the exact same publish lease',
  )
  assert.equal(
    exclusivePublishLockPath(path.join(dir, 'caf\u00e9.txt')),
    exclusivePublishLockPath(path.join(dir, 'cafe\u0301.txt')),
    'NFC and NFD Unicode aliases must map to the exact same publish lease',
  )
  assert.equal(
    exclusivePublishLockPath(path.join(dir, 'CAF\u00c9.TXT')),
    exclusivePublishLockPath(path.join(dir, 'cafe\u0301.txt')),
    'Uppercased NFC and lowercased NFD aliases must map to the exact same publish lease',
  )

  // Live cross-thread serialization: hold lease for 'CaseTarget.TXT', start Worker writing 'casetarget.txt',
  // verify worker CANNOT finish until we release the shared case-folded lease!
  const blobStoreUrl = new URL('../adapter/blob-store.mjs', import.meta.url).href
  const sharedLeasePath = exclusivePublishLockPath(path.join(dir, 'CaseTarget.TXT'))
  const heldLease = acquireFileLease(sharedLeasePath, {
    busy: 'EBUSY',
    invalid: 'LOCK_OWNERSHIP_CHANGED',
    unavailable: 'DIRECT_EXECUTION_LEASE_UNAVAILABLE',
  })

  let workerFinishedAt = null
  const worker = new Worker(
    `
      import { workerData, parentPort } from 'node:worker_threads'
      import { DshBlobStore } from ${JSON.stringify(blobStoreUrl)}
      const store = new DshBlobStore({ directory: workerData.dir })
      store.writeBytes('casetarget.txt', Buffer.from('serialized-ok'), { exclusive: true })
      parentPort.postMessage({ ok: true, doneAt: Date.now() })
    `,
    { eval: true, workerData: { dir } },
  )
  const donePromise = new Promise((resolve, reject) => {
    worker.once('message', msg => { workerFinishedAt = msg.doneAt; resolve(msg) })
    worker.once('error', reject)
  })

  // Wait 80ms while holding the lease for 'CaseTarget.TXT' -> 'casetarget.txt' MUST still be blocked!
  await new Promise(resolve => setTimeout(resolve, 80))
  assert.equal(workerFinishedAt, null, 'writer for casetarget.txt MUST wait while CaseTarget.TXT lease is held')
  assert.equal(fs.existsSync(path.join(dir, 'casetarget.txt')), false)

  const releasedAt = Date.now()
  heldLease.release()
  const msg = await donePromise
  await worker.terminate()

  assert.equal(msg.ok, true)
  assert.ok(msg.doneAt >= releasedAt, 'writer must complete ONLY after shared case-folded lease is released')
  assert.equal(blobs.readText('casetarget.txt'), 'serialized-ok')
})
