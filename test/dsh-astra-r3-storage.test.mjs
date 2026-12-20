// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import { execFileSync, spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { digest } from 'unitflow-core/graph'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createDshBlobStore } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { TrackedGraphStore } from '../graph-presence.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import { WorkflowDatabase, openReadOnlySqlite, sha256 } from '../workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../workflow-backup.mjs'
import {
  openWorkflowStorage,
  storePathKey,
  workflowLocation,
  writeStored,
  storageBinding,
} from '../workflow-io.mjs'
import {
  convertAll,
  convertCordisPatch,
  convertProfile,
  convertWorkflowInstance,
} from '../scripts/convert.mjs'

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


function makeFixture(t, prefix = 'dsh-astra-r3-storage-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const projectRoot = path.join(base, 'project')
  const storageRoot = path.join(base, 'storage')
  const directory = path.join(storageRoot, 'workflow')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  t.after(() => __ufWinSafeRm(base))
  return { base, projectRoot, storageRoot, directory }
}

function sealGraphDoc(revision, value) {
  const body = { revision, value }
  return { ...body, checksum: digest(body) }
}

function makeSimpleValidators() {
  return {
    validate(doc) {
      if (!doc || typeof doc.value !== 'string') throw Object.assign(new Error('INVALID_DOC'), { code: 'INVALID_DOC' })
      const { checksum, ...body } = doc
      if (checksum !== digest(body)) throw Object.assign(new Error('BAD_CHECKSUM'), { code: 'BAD_CHECKSUM' })
    },
    validateUpdate(before, after) {
      if (after.revision !== (before?.revision ?? 0) + 1) throw Object.assign(new Error('BAD_REV'), { code: 'BAD_REV' })
    },
  }
}

function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

async function spawnLeaseHolder(lockPath, { holdMs = 3000, ageBackMs = 0, writeTargetPath = null, writeTargetBytes = null } = {}) {
  const leaseModule = pathToFileURL(path.resolve(import.meta.dirname, '../platform/lease.mjs')).href
  const script = `
    import fs from 'node:fs';
    import { acquireFileLease } from ${JSON.stringify(leaseModule)};
    const [lockPath, holdMsStr, ageBackMsStr, targetPath, targetContent] = process.argv.slice(1);
    const holdMs = Number(holdMsStr);
    const ageBackMs = Number(ageBackMsStr);
    const lease = acquireFileLease(lockPath, { busy: 'EBUSY', invalid: 'LOCK_OWNERSHIP_CHANGED' });
    if (ageBackMs > 0) {
      const sentinel = lockPath + '.owner';
      const owner = JSON.parse(fs.readFileSync(sentinel, 'utf8'));
      owner.acquiredAt = Date.now() - ageBackMs;
      fs.writeFileSync(sentinel, JSON.stringify(owner));
      const oldTime = new Date(Date.now() - ageBackMs);
      fs.utimesSync(sentinel, oldTime, oldTime);
    }
    process.stdout.write('HELD\\n');
    const finish = () => {
      try {
        if (targetPath && targetContent) {
          fs.writeFileSync(targetPath, targetContent, { mode: 0o600 });
        }
      } finally {
        try { lease.release(); } catch {}
        process.exit(0);
      }
    };
    const timer = setTimeout(finish, holdMs);
    process.on('SIGTERM', () => { clearTimeout(timer); finish(); });
  `
  const child = spawn(
    process.execPath,
    ['--input-type=module', '-e', script, lockPath, String(holdMs), String(ageBackMs), writeTargetPath ?? '', writeTargetBytes ?? ''],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  )
  await new Promise((resolve, reject) => {
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', chunk => {
      stdout += chunk.toString('utf8')
      if (stdout.includes('HELD')) resolve()
    })
    child.stderr.on('data', chunk => { stderr += chunk.toString('utf8') })
    child.once('exit', code => {
      if (!stdout.includes('HELD')) reject(new Error(`Lease holder exited early (${code}): ${stderr}`))
    })
  })
  return {
    child,
    stop() {
      return new Promise(resolve => {
        if (child.exitCode !== null) return resolve()
        child.once('exit', () => resolve())
        child.kill('SIGTERM')
      })
    },
  }
}

// ---------------------------------------------------------------------------
// 1. [R3 P1 #2] Exclusive blob publish under linkSync ENOTSUP NEVER steals live owner lock
// ---------------------------------------------------------------------------
test('R3 P1 #2: exclusive blob publish under linkSync ENOTSUP never steals a live-PID lock even when >30s old, and lease.check() blocks clobbering', async t => {
  const fx = makeFixture(t)
  const blobs = createDshBlobStore({ directory: fx.directory })
  const dir = path.join(fx.directory, 'pub')
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  const key = 'pub/record.json'
  const fullPath = path.join(dir, 'record.json')
  const lockPath = path.join(dir, `.exclusive-publish-${sha256Hex(Buffer.from('record.json')).slice(0, 16)}.lock`)

  // Subcase A: Live child holds the exclusive publish lease AND its owner metadata is aged 120s (>30s).
  // A competing publisher MUST NOT steal the live lock; it must fail with EBUSY while holder is alive.
  const holder = await spawnLeaseHolder(lockPath, { holdMs: 10000, ageBackMs: 120_000 })
  try {
    const linkSpy = t.mock.method(fs, 'linkSync', () => {
      throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
    })
    // Advance Date.now after 3 attempts so the busy timeout completes quickly without weakening retry behavior.
    const realNow = Date.now
    let nowCalls = 0
    const nowSpy = t.mock.method(Date, 'now', () => {
      nowCalls++
      return nowCalls > 4 ? realNow() + 10_000 : realNow()
    })
    try {
      assert.throws(
        () => blobs.writeBytes(key, Buffer.from('publisher-B'), { exclusive: true }),
        { code: 'EBUSY' },
        'must NEVER steal exclusive publish lock from a live owner even if acquiredAt > 30s ago',
      )
      assert.equal(fs.existsSync(fullPath), false, 'contending publisher B must not publish while live holder A owns lease')
    } finally {
      nowSpy.mock.restore()
      linkSpy.mock.restore()
    }
  } finally {
    await holder.stop()
  }

  // Subcase B: Live holder publishes record.json and releases within 60ms -> competing publisher B waits,
  // acquires lease, sees record.json exists, and rejects with EEXIST without clobbering A's bytes!
  const holder2 = await spawnLeaseHolder(lockPath, {
    holdMs: 60,
    writeTargetPath: fullPath,
    writeTargetBytes: 'winner-A-bytes',
  })
  try {
    const linkSpy = t.mock.method(fs, 'linkSync', () => {
      throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
    })
    try {
      assert.throws(
        () => blobs.writeBytes(key, Buffer.from('loser-B-bytes'), { exclusive: true }),
        { code: 'EEXIST' },
        'second exclusive publisher must see winner A bytes and fail with EEXIST',
      )
    } finally {
      linkSpy.mock.restore()
    }
    assert.equal(blobs.readText(key), 'winner-A-bytes', 'winner A bytes must remain intact')
  } finally {
    await holder2.stop()
  }

  // Subcase C: If lease sentinel is tampered/unlinked right before rename, lease.check() rejects BEFORE atomicRename!
  const keyC = 'pub/fenced.json'
  const fullPathC = path.join(dir, 'fenced.json')
  const lockPathC = path.join(dir, `.exclusive-publish-${sha256Hex(Buffer.from('fenced.json')).slice(0, 16)}.lock`)
  const origLstat = fs.lstatSync
  let sabotaged = false
  const linkSpyC = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
  })
  const lstatSpyC = t.mock.method(fs, 'lstatSync', (target, opts) => {
    const res = origLstat(target, opts)
    // Right after checking destination absence inside the lease, remove the owner sentinel
    // to simulate ownership loss before atomicRename!
    if (!sabotaged && path.resolve(String(target)) === fullPathC && res === undefined) {
      const sentinel = lockPathC + '.owner'
      if (fs.existsSync(sentinel)) {
        sabotaged = true
        fs.unlinkSync(sentinel)
      }
    }
    return res
  })
  try {
    assert.throws(
      () => blobs.writeBytes(keyC, Buffer.from('fenced-payload'), { exclusive: true }),
      { code: 'LOCK_OWNERSHIP_CHANGED' },
      'lease.check() before atomicRename must fail closed if lease ownership was lost',
    )
    assert.equal(fs.existsSync(fullPathC), false, 'failed lease.check() must prevent atomicRename')
  } finally {
    lstatSpyC.mock.restore()
    linkSpyC.mock.restore()
  }
})

// ---------------------------------------------------------------------------
// 2. [R3 P1 #3] Witness contention during graph commit finalization retries & converges cleanly
// ---------------------------------------------------------------------------
test('R3 P1 #3: TrackedGraphStore retries transient witness lock contention after durable graph publish and succeeds once witness reconciles', async t => {
  const { validate, validateUpdate } = makeSimpleValidators()

  // Subcase A: Simulated transient CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL while concurrent inspect() reconciles witness
  const fxA = makeFixture(t, 'dsh-astra-r3-witness-a-')
  const storeA = new TrackedGraphStore({
    projectRoot: fxA.storageRoot,
    directory: fxA.directory,
    fileName: 'dynamic-context.json',
    validator: validate,
    updateValidator: validateUpdate,
  })
  const origWitnessCas = storeA.witness.compareAndSwap.bind(storeA.witness)
  let witnessCalls = 0
  let busyAttempts = 0
  storeA.witness.compareAndSwap = (expectedRev, upd) => {
    witnessCalls++
    // Call 1 is PREPARED; Calls 2 & 3 are finalization attempts hitting transient witness contention.
    if (witnessCalls === 2) {
      busyAttempts++
      throw Object.assign(new Error('CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL'), { code: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL' })
    }
    if (witnessCalls === 3) {
      busyAttempts++
      // Simulate concurrent inspect() finishing reconciliation right as the 2nd busy error occurs!
      origWitnessCas(expectedRev, upd)
      throw Object.assign(new Error('DIRECT_EXECUTION_LEASE_HELD'), { code: 'DIRECT_EXECUTION_LEASE_HELD' })
    }
    return origWitnessCas(expectedRev, upd)
  }

  const rev1 = storeA.compareAndSwap(0, () => sealGraphDoc(1, 'committed-under-witness-contention'))
  assert.equal(busyAttempts, 2)
  assert.equal(rev1.revision, 1)
  assert.equal(rev1.value, 'committed-under-witness-contention')
  assert.equal(storeA.inspect().presence.state, 'READY')
  assert.equal(storeA.read().value, 'committed-under-witness-contention')

  // Subcase B: Real OS child process holding store.witness.lock for 80ms right after graph rename
  const fxB = makeFixture(t, 'dsh-astra-r3-witness-b-')
  const storeB = new TrackedGraphStore({
    projectRoot: fxB.storageRoot,
    directory: fxB.directory,
    fileName: 'dynamic-context.json',
    validator: validate,
    updateValidator: validateUpdate,
  })
  // Hold witness lease in a real child process AFTER PREPARED is written and graph file is renamed!
  const leaseModule = pathToFileURL(path.resolve(import.meta.dirname, '../platform/lease.mjs')).href
  const origRename = fs.renameSync
  let childPromise = null
  const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (!childPromise && path.resolve(String(to)) === storeB.file) {
      // Spawn a child holding witness.lock for 80ms; wait synchronously until it prints HELD so contention is guaranteed!
      const script = `
        import fs from 'node:fs';
        import { acquireFileLease } from ${JSON.stringify(leaseModule)};
        const [lockPath, readyFile] = process.argv.slice(1);
        const lease = acquireFileLease(lockPath, { busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL' });
        fs.writeFileSync(readyFile, 'held');
        setTimeout(() => { lease.release(); process.exit(0); }, 80);
      `
      const readyFile = path.join(fxB.base, 'witness-held.flag')
      const child = spawn(process.execPath, ['--input-type=module', '-e', script, storeB.witness.lock, readyFile], {
        stdio: 'ignore',
      })
      const waitBuf = new Int32Array(new SharedArrayBuffer(4))
      const waitDeadline = Date.now() + 2000
      while (!fs.existsSync(readyFile) && Date.now() < waitDeadline) {
        Atomics.wait(waitBuf, 0, 0, 5)
      }
      assert.equal(fs.existsSync(readyFile), true, 'child must hold witness.lock before finalization')
      childPromise = new Promise(resolve => child.once('exit', () => resolve()))
    }
    return res
  })

  try {
    const committedB = storeB.compareAndSwap(0, () => sealGraphDoc(1, 'real-cross-proc-witness-contention'))
    assert.equal(committedB.revision, 1)
    assert.equal(committedB.value, 'real-cross-proc-witness-contention')
    assert.equal(storeB.inspect().presence.state, 'READY')
    assert.equal(storeB.read().value, 'real-cross-proc-witness-contention')
  } finally {
    renameSpy.mock.restore()
    if (childPromise) await childPromise
  }
})

// ---------------------------------------------------------------------------
// 3. [R3 P1 #4] Initial backup watermark never swallows a concurrent commit during openWorkflowStorage()
// ---------------------------------------------------------------------------
test('R3 P1 #4: openWorkflowStorage samples initial backup watermark atomically so a concurrent commit during init is never skipped by backupAtBoundary()', async t => {
  const fx = makeFixture(t)
  // Initialize an empty SQLite workflow DB first, then close it
  const init = openWorkflowStorage({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  init.close()

  const writerScript = `
    import { openWorkflowStorage } from ${JSON.stringify(pathToFileURL(path.resolve(import.meta.dirname, '../workflow-io.mjs')).href)};
    const [projectRoot, storageRoot, directory, key, value] = process.argv.slice(1);
    const s = openWorkflowStorage({ projectRoot, storageRoot, directory, storageFormat: 'sqlite' });
    try { s.db.put(key, value); } finally { s.close(); }
  `

  // Inject a concurrent OS-process commit RIGHT between hasDurableRecords()'s query and changeWatermark()!
  // Because both now run inside a single SQLite read snapshot (BEGIN ... ROLLBACK), the snapshot
  // pinned BEFORE the concurrent commit keeps the pre-commit data_version, so backupAtBoundary()
  // MUST detect the concurrent commit and capture it!
  const origQ = WorkflowDatabase.prototype.q
  let injected = false
  const qSpy = t.mock.method(WorkflowDatabase.prototype, 'q', function (sql) {
    const stmt = origQ.call(this, sql)
    if (!injected && sql === 'SELECT 1 FROM files LIMIT 1') {
      injected = true
      return {
        ...stmt,
        get(...args) {
          const row = stmt.get(...args)
          // Commit from a second OS process AFTER files table was queried as empty!
          execFileSync(
            process.execPath,
            ['--input-type=module', '-e', writerScript, fx.projectRoot, fx.storageRoot, fx.directory, 'raced-init.txt', 'committed-during-open'],
            { stdio: 'pipe' },
          )
          return row
        },
      }
    }
    return stmt
  })

  let storage
  try {
    storage = openWorkflowStorage({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
    })
  } finally {
    qSpy.mock.restore()
  }

  try {
    assert.equal(injected, true)
    assert.equal(storage.db.read('raced-init.txt').toString('utf8'), 'committed-during-open')
    const captured = await storage.backupAtBoundary()
    assert.ok(captured?.generation, 'backupAtBoundary() MUST capture commit written concurrently during openWorkflowStorage()')

    const restoredDir = path.join(fx.base, 'restored-raced-init')
    fs.mkdirSync(restoredDir, { mode: 0o700 })
    restoreWorkflow(path.join(fx.directory, 'recovery'), path.join(restoredDir, 'workflow.sqlite'), captured.generation)
    const restored = new WorkflowDatabase(restoredDir, storage.binding)
    try {
      assert.equal(restored.read('raced-init.txt').toString('utf8'), 'committed-during-open')
    } finally {
      restored.close()
    }
  } finally {
    storage.close()
  }
})

// ---------------------------------------------------------------------------
// 4. [R3 P1 #8] Exclusive SQLite blob write rejects keys present as ordinary physical files or virtual dirs
// ---------------------------------------------------------------------------
test('R3 P1 #8: exclusive SQLite blob write throws EEXIST whenever the key already exists as an ordinary physical file or directory', async t => {
  const fx = makeFixture(t)
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    // Plant ordinary non-reserved physical files & directory inside workflow directory
    const physNested = path.join(fx.directory, 'legacy', 'existing.txt')
    fs.mkdirSync(path.dirname(physNested), { recursive: true, mode: 0o700 })
    fs.writeFileSync(physNested, 'physical-original-bytes', { mode: 0o600 })
    const physTop = path.join(fx.directory, 'top-physical.txt')
    fs.writeFileSync(physTop, 'top-original', { mode: 0o600 })

    // Verify blob store reports them present & readable
    assert.equal(adapter.blobs.exists('legacy/existing.txt'), true)
    assert.equal(adapter.blobs.readText('legacy/existing.txt'), 'physical-original-bytes')
    assert.equal(adapter.blobs.exists('legacy'), true)

    // 1. DshBlobStore.writeBytes({ exclusive: true }) MUST throw EEXIST and not insert into SQLite!
    assert.throws(
      () => adapter.blobs.writeBytes('legacy/existing.txt', Buffer.from('shadowed'), { exclusive: true }),
      { code: 'EEXIST' },
    )
    assert.throws(
      () => adapter.blobs.writeBytes('top-physical.txt', Buffer.from('shadowed'), { exclusive: true }),
      { code: 'EEXIST' },
    )
    assert.throws(
      () => adapter.blobs.writeBytes('legacy', Buffer.from('shadow-dir'), { exclusive: true }),
      { code: 'EEXIST' },
    )

    // 2. Direct writeStored({ exclusive: true }) and db.put({ exclusive: true }) MUST also throw EEXIST!
    assert.throws(
      () => writeStored(physNested, Buffer.from('shadowed'), { exclusive: true }),
      { code: 'EEXIST' },
    )
    assert.throws(
      () => adapter._storage.db.put('legacy/existing.txt', Buffer.from('shadowed'), { exclusive: true }),
      { code: 'EEXIST' },
    )

    // Original physical content remains authoritative and unshadowed in SQLite
    assert.equal(adapter._storage.db.info('legacy/existing.txt'), undefined)
    assert.equal(adapter.blobs.readText('legacy/existing.txt'), 'physical-original-bytes')

    // 3. Virtual directory in SQLite also blocks exclusive write at the directory key
    adapter.blobs.writeBytes('vdir/child.txt', Buffer.from('child'), { exclusive: true })
    assert.equal(adapter.blobs.exists('vdir'), true)
    assert.throws(
      () => adapter.blobs.writeBytes('vdir', Buffer.from('file-over-vdir'), { exclusive: true }),
      { code: 'EEXIST' },
    )

    // 4. Explicit { exclusive: true, replace: true } still replaces cleanly
    adapter.blobs.writeBytes('legacy/existing.txt', Buffer.from('replaced-explicitly'), { exclusive: true, replace: true })
    assert.equal(adapter.blobs.readText('legacy/existing.txt'), 'replaced-explicitly')

    // 5. Direct DshBlobStore bound to WorkflowDatabase outside workflowLocation registry also enforces EEXIST
    const fxDirect = makeFixture(t, 'dsh-astra-r3-direct-blob-')
    const directDb = new WorkflowDatabase(fxDirect.directory, 'direct-blob-binding', { create: true })
    try {
      fs.writeFileSync(path.join(fxDirect.directory, 'disk-only.txt'), 'disk-only', { mode: 0o600 })
      const directBlobs = createDshBlobStore({ directory: fxDirect.directory }, directDb)
      assert.equal(directBlobs.exists('disk-only.txt'), true)
      assert.throws(
        () => directBlobs.writeBytes('disk-only.txt', Buffer.from('nope'), { exclusive: true }),
        { code: 'EEXIST' },
      )
      assert.equal(directBlobs.readText('disk-only.txt'), 'disk-only')
    } finally {
      directDb.close()
    }
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 5. [R3 P1 #9] Backup capture() verifies every reachable physical media pin before publishing
// ---------------------------------------------------------------------------
test('R3 P1 #9: backupWorkflow() refuses to publish a generation with missing, corrupted, or symlinked reachable pins and preserves healthy prior generations', t => {
  const fx = makeFixture(t)
  const recoveryDir = path.join(fx.directory, 'recovery')
  const manifestPath = path.join(recoveryDir, 'manifest.json')
  const media = Buffer.alloc(6144, 0x71)
  const mediaSha = sha256(media)
  const source = path.join(fx.base, 'img-src.bin')
  fs.writeFileSync(source, media)
  const payload = 'data:image/png;base64,' + media.toString('base64')
  const pinPath = path.join(fx.directory, 'media-pins', mediaSha)

  const db = new WorkflowDatabase(fx.directory, 'backup-verify-pins', { create: true, mediaLookup: () => source })
  try {
    db.put('photo', payload)
    db.put('state', 'healthy-v1')
    const healthyGen = backupWorkflow(db)
    const healthyManifestBefore = fs.readFileSync(manifestPath, 'utf8')
    assert.equal(fs.existsSync(pinPath), true)

    // Case A: Delete physical pin -> TWO failed captures MUST fail with WORKFLOW_BACKUP_PIN_MISSING
    // and NEVER evict healthyGen from manifest.json!
    fs.unlinkSync(pinPath)
    db.put('state', 'broken-v2')
    assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_PIN_MISSING' })
    db.put('state', 'broken-v3')
    assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_PIN_MISSING' })
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), healthyManifestBefore, 'failed captures must never mutate manifest or evict healthy generation')

    // Case B: Corrupted pin bytes -> WORKFLOW_BACKUP_PIN_CHANGED, manifest untouched
    fs.writeFileSync(pinPath, Buffer.alloc(media.length, 0x99), { mode: 0o600 })
    assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_PIN_CHANGED' })
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), healthyManifestBefore)

    // Case C: Symlinked pin -> WORKFLOW_BACKUP_PIN_CHANGED, manifest untouched
    fs.unlinkSync(pinPath)
    fs.symlinkSync(source, pinPath)
    assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_PIN_CHANGED' })
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), healthyManifestBefore)

    // Restore valid physical pin -> healthyGen still restores cleanly!
    fs.unlinkSync(pinPath)
    fs.copyFileSync(source, pinPath)
    const restoreDir = path.join(fx.base, 'restored-healthy')
    fs.mkdirSync(path.join(restoreDir, 'media-pins'), { recursive: true, mode: 0o700 })
    fs.copyFileSync(source, path.join(restoreDir, 'media-pins', mediaSha))
    restoreWorkflow(recoveryDir, path.join(restoreDir, 'workflow.sqlite'), healthyGen.generation)
    const restored = new WorkflowDatabase(restoreDir, 'backup-verify-pins')
    try {
      assert.equal(restored.read('state').toString('utf8'), 'healthy-v1')
      assert.equal(restored.read('photo').toString('utf8'), payload)
    } finally {
      restored.close()
    }

    // Case D: Once photo is removed (leaving only an orphan row in images) and pin deleted,
    // capture prunes the orphan row and succeeds cleanly!
    db.remove('photo')
    fs.unlinkSync(pinPath)
    const cleanAfterOrphan = backupWorkflow(db)
    assert.ok(cleanAfterOrphan.generation)
  } finally {
    db.close()
  }
})

// ---------------------------------------------------------------------------
// 6. [R3 P1 #10 + Pre-R6 Pi R2 #6] Restore publishes exclusively (nlink === 1, works under linkSync ENOTSUP, never overwrites existing destination, retry-safe)
// ---------------------------------------------------------------------------
test('R3 P1 #10: restoreWorkflow publishes exclusively with nlink===1, works under linkSync ENOTSUP, and retries cleanly after crash before publish', t => {
  const fx = makeFixture(t)
  const binding = 'restore-atomic-rename'
  const recoveryDir = path.join(fx.directory, 'recovery')

  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  let genId
  try {
    db.put('doc.txt', 'restorable-payload')
    genId = backupWorkflow(db).generation
  } finally {
    db.close()
  }

  // Case A: Non-hardlink volume (linkSync throws ENOTSUP) -> restore succeeds via O_CREAT|O_EXCL & nlink === 1!
  const destDirA = path.join(fx.base, 'restore-enotsup')
  fs.mkdirSync(destDirA, { mode: 0o700 })
  const destFileA = path.join(destDirA, 'workflow.sqlite')

  const linkSpy = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
  })
  try {
    const restoredId = restoreWorkflow(recoveryDir, destFileA, genId)
    assert.equal(restoredId, genId)
  } finally {
    linkSpy.mock.restore()
  }

  assert.equal(fs.lstatSync(destFileA).nlink, 1)
  assert.deepEqual(fs.readdirSync(destDirA).filter(name => name.includes('.restore-')), [])
  const openedA = new WorkflowDatabase(destDirA, binding)
  try {
    assert.equal(openedA.read('doc.txt').toString('utf8'), 'restorable-payload')
  } finally {
    openedA.close()
  }

  // Case B: Crash during publish leaves no destination file -> retry succeeds without EEXIST!
  const destDirB = path.join(fx.base, 'restore-retry')
  fs.mkdirSync(destDirB, { mode: 0o700 })
  const destFileB = path.join(destDirB, 'workflow.sqlite')
  const origLink = fs.linkSync
  let failLinkOnce = true
  const crashLinkSpy = t.mock.method(fs, 'linkSync', (from, to) => {
    if (failLinkOnce && path.resolve(String(to)) === destFileB) {
      failLinkOnce = false
      throw Object.assign(new Error('SIMULATED_CRASH_BEFORE_PUBLISH'), { code: 'EIO' })
    }
    return origLink(from, to)
  })
  try {
    assert.throws(() => restoreWorkflow(recoveryDir, destFileB, genId), { code: 'EIO' })
    assert.equal(fs.existsSync(destFileB), false)
    // Retry succeeds cleanly
    assert.equal(restoreWorkflow(recoveryDir, destFileB, genId), genId)
    assert.equal(fs.lstatSync(destFileB).nlink, 1)
  } finally {
    crashLinkSpy.mock.restore()
  }

  // Existing destination still fails closed with EEXIST
  assert.throws(() => restoreWorkflow(recoveryDir, destFileB, genId), { code: 'EEXIST' })
})

// ---------------------------------------------------------------------------
// 7. [R3 P1 #11] Nested async WorkflowDatabase transaction rolls back work & emits zero unhandledRejection
// ---------------------------------------------------------------------------
test('R3 P1 #11: nested async WorkflowDatabase.transaction rolls back via SAVEPOINT, aborts commit, and emits zero unhandledRejection', async t => {
  const fx = makeFixture(t)
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  const media = Buffer.alloc(6144, 0x55)
  const mediaSha = sha256(media)
  const source = path.join(fx.base, 'nested-pin.bin')
  fs.writeFileSync(source, media)
  const mediaPayload = 'data:image/png;base64,' + media.toString('base64')
  const pinPath = path.join(fx.directory, 'media-pins', mediaSha)

  const db = new WorkflowDatabase(fx.directory, 'nested-async-tx', { create: true, mediaLookup: () => source })
  try {
    // Case A: Uncaught nested async transaction
    assert.throws(
      () => {
        db.transaction(() => {
          db.put('outer-a', 'v1')
          db.transaction(async () => {
            db.put('nested-a', mediaPayload)
            throw new Error('nested-a-reject')
          })
        })
      },
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )
    assert.equal(db.info('outer-a'), undefined)
    assert.equal(db.info('nested-a'), undefined)
    assert.equal(fs.existsSync(pinPath), false, 'nested pin created before async rejection must be unlinked')

    // Case B: Outer transaction catches the nested async error -> nested SAVEPOINT STILL rolled back immediately
    // AND outer transaction STILL rolls back instead of committing!
    let caughtNested = null
    let nestedVisibleInCatch = null
    assert.throws(
      () => {
        db.transaction(() => {
          db.put('outer-b', 'v1')
          try {
            db.transaction(async () => {
              db.put('nested-b', 'should-rollback')
              return Promise.reject(new Error('nested-b-reject'))
            })
          } catch (error) {
            caughtNested = error
            nestedVisibleInCatch = db.info('nested-b')
          }
        })
      },
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )
    assert.equal(caughtNested?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    assert.equal(nestedVisibleInCatch, undefined, 'nested SAVEPOINT rollback must discard rows immediately')
    assert.equal(db.info('outer-b'), undefined)
    assert.equal(db.info('nested-b'), undefined)

    // Subsequent valid synchronous nested transaction still commits normally!
    const val = db.transaction(() => db.transaction(() => {
      db.put('sync-ok', 'good')
      return 'ok'
    }))
    assert.equal(val, 'ok')
    assert.equal(db.read('sync-ok').toString('utf8'), 'good')
  } finally {
    db.close()
  }

  await new Promise(resolve => setImmediate(resolve))
  await new Promise(resolve => setTimeout(resolve, 25))
  assert.deepEqual(unhandled, [], 'nested async DB transaction must NEVER emit unhandledRejection')
})

// ---------------------------------------------------------------------------
// 8. [R3 P2 #12] Pin creation & pin repair fall back inline on ENOTSUP/EOPNOTSUPP/ENOSYS/EPERM
// ---------------------------------------------------------------------------
test('R3 P2 #12: pin creation and duplicate-document pin repair fall back cleanly to inline storage on ENOTSUP/EOPNOTSUPP/ENOSYS/EPERM', t => {
  for (const errCode of ['ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EPERM']) {
    const fx = makeFixture(t, `dsh-astra-r3-pin-${errCode.toLowerCase()}-`)
    const media = Buffer.alloc(6144, 0x33)
    const mediaSha = sha256(media)
    const source = path.join(fx.base, 'img.bin')
    fs.writeFileSync(source, media)
    const payload = 'data:image/png;base64,' + media.toString('base64')
    const pinPath = path.join(fx.directory, 'media-pins', mediaSha)

    const db = new WorkflowDatabase(fx.directory, `pin-fallback-${errCode}`, {
      create: true,
      mediaLookup: () => source,
    })
    try {
      // 1. Create a pinned document while linkSync works
      db.put('orig-pinned', payload)
      assert.equal(fs.existsSync(pinPath), true)

      // 2. Delete the physical pin and simulate hard-link unsupported volume during duplicate put (intern -> ensureDocumentPins -> linkAndVerifyPinBySha -> inline rematerialize -> linkAndVerifyPin)
      fs.unlinkSync(pinPath)
      const linkSpy = t.mock.method(fs, 'linkSync', () => {
        throw Object.assign(new Error(errCode), { code: errCode })
      })
      try {
        db.put('repaired-inline', payload)
        db.put('fresh-inline', 'fresh:' + payload)
      } finally {
        linkSpy.mock.restore()
      }

      assert.equal(fs.existsSync(pinPath), false)
      assert.equal(db.read('orig-pinned').toString('utf8'), payload, `${errCode}: original doc must read cleanly after inline rematerialization`)
      assert.equal(db.read('repaired-inline').toString('utf8'), payload, `${errCode}: duplicate doc must read cleanly`)
      assert.equal(db.read('fresh-inline').toString('utf8'), 'fresh:' + payload, `${errCode}: fresh doc must fall back inline`)
    } finally {
      db.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 9. [R3 P2 #13] Case-equivalent Windows paths hit SQLite routing consistently
// ---------------------------------------------------------------------------
test('R3 P2 #13: workflowLocation and storePathKey route case-equivalent and extended Windows paths to the same SQLite store', t => {
  const fakeDb = { tag: 'win-sqlite-db' }
  const registry = new Map()
  const registeredDir = 'C:\\Store\\Workflow'
  registry.set(storePathKey(registeredDir, 'win32'), { db: fakeDb, directory: registeredDir })

  // Isolate synthetic non-existent UNC paths (`\\server\share...`) from the host SMB redirector on Windows
  // without weakening production indeterminate-error propagation.
  const isSyntheticUnc = p => typeof p === 'string' && /^(?:\\\\|\\\\\?\\UNC\\)server\\share(?:\\|$)/i.test(p)
  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const origReaddir = fs.readdirSync
  t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (isSyntheticUnc(p)) {
      if (opts?.throwIfNoEntry === false) return undefined
      throw Object.assign(new Error(`ENOENT: synthetic UNC '${p}'`), { code: 'ENOENT' })
    }
    return origLstat(p, opts)
  })
  t.mock.method(fs, 'statSync', (p, opts) => {
    if (isSyntheticUnc(p)) {
      if (opts?.throwIfNoEntry === false) return undefined
      throw Object.assign(new Error(`ENOENT: synthetic UNC '${p}'`), { code: 'ENOENT' })
    }
    return origStat(p, opts)
  })
  t.mock.method(fs, 'readdirSync', (p, opts) => {
    if (isSyntheticUnc(p)) {
      throw Object.assign(new Error(`ENOENT: synthetic UNC '${p}'`), { code: 'ENOENT' })
    }
    return origReaddir(p, opts)
  })

  const winSpellings = [
    ['c:\\store\\workflow\\notes.txt', 'notes.txt'],
    ['C:\\STORE\\WORKFLOW\\Sub\\Item.json', 'Sub/Item.json'],
    ['c:/store/workflow/./sub/../notes.txt', 'notes.txt'],
    ['\\\\?\\c:\\store\\workflow\\notes.txt', 'notes.txt'],
    ['\\\\?\\C:\\STORE\\WORKFLOW\\Sub\\Item.json', 'Sub/Item.json'],
  ]
  for (const [input, expectedName] of winSpellings) {
    const loc = workflowLocation(input, { platform: 'win32', registry })
    assert.ok(loc, `Windows spelling must match registered store: ${input}`)
    assert.equal(loc.db, fakeDb)
    assert.equal(loc.name, expectedName)
  }

  // UNC case-equivalent & extended UNC spellings
  const uncDir = '\\\\Server\\Share\\Workflow'
  const uncDb = { tag: 'unc-db' }
  registry.set(storePathKey(uncDir, 'win32'), { db: uncDb, directory: uncDir })
  for (const uncInput of [
    '\\\\server\\share\\workflow\\a.txt',
    '\\\\?\\UNC\\SERVER\\Share\\WORKFLOW\\a.txt',
  ]) {
    const loc = workflowLocation(uncInput, { platform: 'win32', registry })
    assert.ok(loc, `UNC spelling must match registered store: ${uncInput}`)
    assert.equal(loc.db, uncDb)
    assert.equal(loc.name, 'a.txt')
  }

  // POSIX platform stays case-sensitive
  const posixReg = new Map()
  posixReg.set(storePathKey('/Store/Workflow', 'linux'), { db: fakeDb, directory: '/Store/Workflow' })
  assert.equal(workflowLocation('/store/workflow/notes.txt', { platform: 'linux', registry: posixReg }), undefined)
  assert.equal(workflowLocation('/Store/Workflow/notes.txt', { platform: 'linux', registry: posixReg })?.name, 'notes.txt')
})

// ---------------------------------------------------------------------------
// 10. [R3 P2 #15] SqliteFlowJournalStore never emits unhandledRejection after FLOW_ASYNC_TRANSACTION
// ---------------------------------------------------------------------------
test('R3 P2 #15: SqliteFlowJournalStore attaches rejection handlers before throwing FLOW_ASYNC_TRANSACTION in both hosted and standalone (outer & nested) paths', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  // Mode A: Hosted on WorkflowDatabase
  const fxHost = makeFixture(t, 'dsh-astra-r3-jhost-')
  const wdb = new WorkflowDatabase(fxHost.directory, 'jhost-async', { create: true })
  const hostedJournal = new SqliteFlowJournalStore({ workflowDatabase: wdb })
  try {
    assert.throws(
      () => hostedJournal.tx(() => {
        hostedJournal.setOwner('s-outer', 'bad', 1)
        return Promise.reject(new Error('hosted-outer-reject'))
      }),
      { code: 'FLOW_ASYNC_TRANSACTION' },
    )
    assert.equal(hostedJournal.getOwner('s-outer'), undefined)

    assert.throws(
      () => hostedJournal.tx(() => {
        hostedJournal.setOwner('s-parent', 'p', 1)
        hostedJournal.tx(() => {
          hostedJournal.setOwner('s-child', 'c', 1)
          return Promise.reject(new Error('hosted-nested-reject'))
        })
      }),
      { code: 'FLOW_ASYNC_TRANSACTION' },
    )
    assert.equal(hostedJournal.getOwner('s-parent'), undefined)
    assert.equal(hostedJournal.getOwner('s-child'), undefined)
  } finally {
    hostedJournal.close()
    wdb.close()
  }

  // Mode B: Standalone SQLite journal store
  const fxStandalone = makeFixture(t, 'dsh-astra-r3-jstandalone-')
  const standaloneJournal = new SqliteFlowJournalStore({ directory: fxStandalone.directory })
  try {
    assert.throws(
      () => standaloneJournal.tx(() => {
        standaloneJournal.setOwner('st-outer', 'bad', 1)
        return Promise.reject(new Error('standalone-outer-reject'))
      }),
      { code: 'FLOW_ASYNC_TRANSACTION' },
    )
    assert.equal(standaloneJournal.getOwner('st-outer'), undefined)

    // Nested async tx caught by outer sync tx -> nested savepoint discards st-child, outer sync st-parent succeeds
    let caughtNested = null
    standaloneJournal.tx(() => {
      standaloneJournal.setOwner('st-parent', 'good', 1)
      try {
        standaloneJournal.tx(() => {
          standaloneJournal.setOwner('st-child', 'bad', 1)
          return Promise.reject(new Error('standalone-nested-reject'))
        })
      } catch (err) {
        caughtNested = err
      }
    })
    assert.equal(caughtNested?.code, 'FLOW_ASYNC_TRANSACTION')
    assert.equal(standaloneJournal.getOwner('st-child'), undefined, 'nested async standalone tx must roll back via SAVEPOINT')
    assert.equal(standaloneJournal.getOwner('st-parent')?.owner, 'good')
  } finally {
    standaloneJournal.close()
  }

  await new Promise(resolve => setImmediate(resolve))
  await new Promise(resolve => setTimeout(resolve, 25))
  assert.deepEqual(unhandled, [], 'SqliteFlowJournalStore must NEVER emit unhandledRejection after FLOW_ASYNC_TRANSACTION')
})

// ---------------------------------------------------------------------------
// 11. [R3 P2 #16] EROFS never triggers automatic immutable=1 fallback
// ---------------------------------------------------------------------------
test('R3 P2 #16: openReadOnlySqlite never infers immutable=1 on EROFS, EACCES, or EPERM — only explicit { immutable: true } uses immutable=1', t => {
  const fx = makeFixture(t)
  const binding = 'r3-erofs-strict'
  const init = new WorkflowDatabase(fx.directory, binding, { create: true })
  init.put('key', 'val')
  init.close()
  const dbFile = path.join(fx.directory, 'workflow.sqlite')

  fs.chmodSync(dbFile, 0o400)
  fs.chmodSync(fx.directory, 0o500)
  try {
    for (const code of ['EACCES', 'EPERM', 'EROFS']) {
      const origAccess = fs.accessSync
      const spy = t.mock.method(fs, 'accessSync', (target, mode) => {
        if (path.resolve(String(target)) === fx.directory && mode === fs.constants.W_OK) {
          throw Object.assign(new Error(code), { code })
        }
        return origAccess(target, mode)
      })
      try {
        if (process.platform !== 'win32' && process.getuid?.() !== 0) {
          assert.throws(
            () => openReadOnlySqlite(dbFile),
            err => [8, 14].includes(Number.isInteger(err?.errcode) ? err.errcode & 255 : null),
            `${code}: must NOT fall back to immutable=1`,
          )
        }
      } finally {
        spy.mock.restore()
      }
    }

    // Explicit { immutable: true } succeeds for an owned isolated snapshot
    const ro = openReadOnlySqlite(dbFile, { immutable: true })
    try {
      assert.equal(ro.prepare('SELECT binding FROM instance WHERE id=1').get().binding, binding)
    } finally {
      ro.close()
    }
  } finally {
    fs.chmodSync(fx.directory, 0o700)
    fs.chmodSync(dbFile, 0o600)
  }
})

// ---------------------------------------------------------------------------
// 12. [R3 P2 #19] Concurrent storage.close() calls share one single-flight promise
// ---------------------------------------------------------------------------
test('R3 P2 #19: concurrent storage.close() calls await the same flush+close promise and agree on rejection and resolution', async t => {
  // Case A: flushBackup() rejects asynchronously with ENOSPC -> ALL concurrent close() callers wait & reject with ENOSPC!
  const fxA = makeFixture(t, 'dsh-astra-r3-close-err-')
  const adapterA = createDshStorageAdapter({
    projectRoot: fxA.projectRoot,
    storageRoot: fxA.storageRoot,
    directory: fxA.directory,
    storageFormat: 'sqlite',
  })
  const dbA = adapterA._storage.db
  const enospc = Object.assign(new Error('ENOSPC: disk full'), { code: 'ENOSPC' })
  let flushCallsA = 0
  let releaseFlushA
  adapterA._storage.flushBackup = () => {
    flushCallsA++
    return new Promise((_, reject) => {
      releaseFlushA = () => reject(enospc)
    })
  }

  let secondSettledEarly = false
  const p1 = adapterA.close()
  const p2 = adapterA.close().finally(() => { secondSettledEarly = true })
  const p3 = adapterA.close()

  await new Promise(resolve => setTimeout(resolve, 20))
  assert.equal(secondSettledEarly, false, 'second concurrent close() must wait for in-flight flushBackup()')
  assert.equal(flushCallsA, 1, 'flushBackup() must only execute once across concurrent close() calls')

  releaseFlushA()
  const resultsA = await Promise.allSettled([p1, p2, p3])
  for (const res of resultsA) {
    assert.equal(res.status, 'rejected')
    assert.equal(res.reason, enospc)
  }
  assert.throws(() => dbA.q('SELECT 1').get(), /database is not open/i)

  // Case B: flushBackup() resolves asynchronously -> all concurrent close() callers wait and resolve together!
  const fxB = makeFixture(t, 'dsh-astra-r3-close-ok-')
  const adapterB = createDshStorageAdapter({
    projectRoot: fxB.projectRoot,
    storageRoot: fxB.storageRoot,
    directory: fxB.directory,
    storageFormat: 'sqlite',
  })
  let flushCallsB = 0
  let finishFlushB
  adapterB._storage.flushBackup = () => {
    flushCallsB++
    return new Promise(resolve => {
      finishFlushB = resolve
    })
  }
  let c2Resolved = false
  const c1 = adapterB.close()
  const c2 = adapterB.close().then(() => { c2Resolved = true })
  await new Promise(resolve => setTimeout(resolve, 20))
  assert.equal(c2Resolved, false, 'concurrent close() must not resolve before flushBackup() finishes')
  assert.equal(flushCallsB, 1)
  finishFlushB()
  await Promise.all([c1, c2])
  assert.equal(c2Resolved, true)
  // Subsequent close() after clean completion resolves idempotently
  await adapterB.close()
  assert.equal(flushCallsB, 1)
})

// ---------------------------------------------------------------------------
// 13. [R3 P2 #22] SQLite journal field lookup distinguishes booleans from numbers & strings
// ---------------------------------------------------------------------------
test('R3 P2 #22: SqliteFlowJournalStore.findInvocationByField matches exact JSON types without conflating true/1 or false/0', t => {
  const fx = makeFixture(t)
  const wdb = new WorkflowDatabase(fx.directory, 'journal-types', { create: true })
  const journals = [
    ['hosted', new SqliteFlowJournalStore({ workflowDatabase: wdb })],
    ['standalone', new SqliteFlowJournalStore({ directory: path.join(fx.base, 'standalone-j') })],
  ]
  t.after(() => {
    for (const [, j] of journals) j.close()
    wdb.close()
  })

  for (const [label, journal] of journals) {
    const profile = { version: 1 }
    const bind = (id, flag, extra = {}) => journal.bindInvocation(
      { id, hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'done', flag, ...extra },
      profile,
    )

    // First verify disjoint absence: only numeric 1/0 exist -> boolean true/false MUST return undefined!
    bind('num-1-only', 1)
    bind('num-0-only', 0)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', true), undefined, `${label}: true must NOT match 1`)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', false), undefined, `${label}: false must NOT match 0`)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', '1'), undefined, `${label}: '1' must NOT match 1`)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', 1)?.id, 'num-1-only')
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', 0)?.id, 'num-0-only')

    // Now add boolean true/false, string '1'/'0', float 1.5, and null AFTER the numeric rows!
    bind('bool-true', true)
    bind('bool-false', false)
    bind('str-1', '1')
    bind('str-0', '0')
    bind('float-15', 1.5)
    bind('nil', null)

    // Even though bool-true/bool-false have HIGHER rowids, querying 1 and 0 MUST still return num-1-only and num-0-only!
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', true)?.id, 'bool-true', `${label}: true matches only true`)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', false)?.id, 'bool-false', `${label}: false matches only false`)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', 1)?.id, 'num-1-only', `${label}: 1 must NOT match later true`)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', 0)?.id, 'num-0-only', `${label}: 0 must NOT match later false`)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', '1')?.id, 'str-1', `${label}: '1' matches only '1'`)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', '0')?.id, 'str-0', `${label}: '0' matches only '0'`)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', 1.5)?.id, 'float-15', `${label}: 1.5 matches float`)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', null)?.id, 'nil', `${label}: null matches null`)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', undefined), undefined)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', Number.NaN), undefined)
    assert.equal(journal.findInvocationByField('betweenUnits', 's1', 'flag', {}), undefined)
  }
})

// ---------------------------------------------------------------------------
// 14. [R3 P2 #23] convert.mjs rejects symlinked profiles, patches, and workflow entries without clobbering or empty backups
// ---------------------------------------------------------------------------
test('R3 P2 #23: convert.mjs rejects symlinked profiles, patches, and workflow entries fail-closed without writing empty backups or replacing symlinks', t => {
  const fx = makeFixture(t)
  const backupDir = path.join(fx.base, 'convert-backups')
  const legacyProfileYaml = [
    'dsh:',
    '  profile:',
    '    bundles:',
    '      - dsh-dynamic-context',
    'plugins:',
    '  dsh-dynamic-context:',
    `    storageRoot: ${fx.storageRoot}`,
    `    directory: ${fx.directory}`,
    '',
  ].join('\n')

  // Case A: Symlinked profile.yml -> BOTH dryRun and live conversion MUST reject with WORKFLOW_STORAGE_UNSAFE_FILE
  const realProfile = path.join(fx.base, 'real-profile.yml')
  const symProfile = path.join(fx.base, 'symlink-profile.yml')
  fs.writeFileSync(realProfile, legacyProfileYaml, { mode: 0o600 })
  fs.symlinkSync(realProfile, symProfile)

  assert.throws(() => convertProfile(symProfile, { dryRun: true, backupDir }), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  assert.throws(() => convertProfile(symProfile, { dryRun: false, backupDir }), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  assert.equal(fs.lstatSync(symProfile).isSymbolicLink(), true, 'symlinked profile must NOT be replaced with a regular file')
  assert.equal(fs.readFileSync(realProfile, 'utf8'), legacyProfileYaml, 'real target profile must remain untouched')
  assert.equal(fs.existsSync(backupDir), false, 'failed symlink rejection must not record an empty backup')

  // Case B: Symlinked cordis.patch.yml
  const realPatch = path.join(fx.base, 'real-patch.yml')
  const symPatch = path.join(fx.base, 'cordis.patch.yml')
  fs.writeFileSync(realPatch, legacyProfileYaml, { mode: 0o600 })
  fs.symlinkSync(realPatch, symPatch)
  assert.throws(() => convertCordisPatch(symPatch, { dryRun: false, backupDir }), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  assert.equal(fs.lstatSync(symPatch).isSymbolicLink(), true)

  // Case C: Dangling symlink profile
  const danglingProfile = path.join(fx.base, 'dangling-profile.yml')
  fs.symlinkSync(path.join(fx.base, 'does-not-exist.yml'), danglingProfile)
  assert.throws(() => convertProfile(danglingProfile, { dryRun: false, backupDir }), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  assert.equal(fs.lstatSync(danglingProfile).isSymbolicLink(), true)

  // Case D: Symlinked workflow directory & symlinked file inside workflow directory
  const binding = storageBinding(fx.storageRoot, fx.directory)
  fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })
  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  db.put('a.txt', 'ok')
  db.close()

  const symWorkflowDir = path.join(fx.base, 'sym-workflow')
  fs.symlinkSync(fx.directory, symWorkflowDir)
  assert.throws(
    () => convertWorkflowInstance(symWorkflowDir, { projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, backupDir, dryRun: false }),
    { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
  )
  assert.equal(fs.lstatSync(symWorkflowDir).isSymbolicLink(), true)

  // Symlinked entry inside workflow directory fails in BOTH dryRun and live conversion, AND in convertAll before mutating a regular profile!
  const outsideFile = path.join(fx.base, 'outside-secret.txt')
  fs.writeFileSync(outsideFile, 'secret', { mode: 0o600 })
  const rogueLink = path.join(fx.directory, 'rogue-link.txt')
  fs.symlinkSync(outsideFile, rogueLink)

  assert.throws(
    () => convertWorkflowInstance(fx.directory, { projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, backupDir, dryRun: true }),
    { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
  )
  assert.throws(
    () => convertWorkflowInstance(fx.directory, { projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, backupDir, dryRun: false }),
    { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
  )
  assert.throws(
    () => convertAll({
      profile: realProfile,
      workflowDir: fx.directory,
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      backupDir,
      dryRun: false,
    }),
    { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
  )
  assert.equal(fs.readFileSync(realProfile, 'utf8'), legacyProfileYaml, 'convertAll must not mutate profile when workflow tree contains a symlink')
  assert.equal(fs.existsSync(backupDir) ? fs.readdirSync(backupDir).length : 0, 0, 'failed conversion must leave zero empty backup dirs')
})
