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
import { MemoryFlowJournalStore } from 'unitflow-core/engine/workflow/memory-journal-store.mjs'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createDshBlobStore } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { TrackedGraphStore } from '../graph-presence.mjs'
import { openNoFollow } from '../platform/fs.mjs'
import { WorkflowDatabase, sha256 } from '../workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../workflow-backup.mjs'
import {
  admitWorkflowRelease,
  graphView,
  openWorkflowStorage,
  storageBinding,
  storePathKey,
} from '../workflow-io.mjs'
import { FileGraphStore } from '../platform/store.mjs'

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


function makeFixture(t, prefix = 'dsh-astra-r4-storage-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const projectRoot = path.join(base, 'project')
  const storageRoot = path.join(base, 'storage')
  const directory = path.join(storageRoot, 'workflow')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  t.after(() => __ufWinSafeRm(base))
  return { base, projectRoot, storageRoot, directory }
}

function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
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

async function spawnLeaseHolder(lockPath, { holdMs = 3000, writeTargetPath = null, writeTargetBytes = null } = {}) {
  const leaseModule = pathToFileURL(path.resolve(import.meta.dirname, '../platform/lease.mjs')).href
  const script = `
    import fs from 'node:fs';
    import { acquireFileLease } from ${JSON.stringify(leaseModule)};
    const [lockPath, holdMsStr, targetPath, targetContent] = process.argv.slice(1);
    const holdMs = Number(holdMsStr);
    const lease = acquireFileLease(lockPath, { busy: 'EBUSY', invalid: 'LOCK_OWNERSHIP_CHANGED' });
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
    ['--input-type=module', '-e', script, lockPath, String(holdMs), writeTargetPath ?? '', writeTargetBytes ?? ''],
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
// 1. [R4 P1 #1] Partial read (readRange) runs inside one SQLite MVCC snapshot
// ---------------------------------------------------------------------------
test('R4 P1 #1: DshBlobStore.readRange and WorkflowDatabase.read execute info + range atomically in one SQLite snapshot even when another connection deletes A and reuses doc=1 for B', t => {
  const fx = makeFixture(t)
  const binding = 'r4-atomic-range-snapshot'
  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  const blobs = createDshBlobStore({ directory: fx.directory }, db)
  try {
    db.put('A', 'AAAA1111')
    const initialDocId = db.info('A').doc
    assert.equal(initialDocId, 1)

    // Interleave a second SQLite connection RIGHT between info('A') and range(info, 0, 2):
    // conn2 deletes A (freeing doc=1) and inserts B (SQLite reuses doc=1!).
    const origInfo = WorkflowDatabase.prototype.info
    let swapped = false
    let reusedDocId = null
    const infoSpy = t.mock.method(WorkflowDatabase.prototype, 'info', function (name) {
      const row = origInfo.call(this, name)
      if (!swapped && this === db && name === 'A' && row) {
        swapped = true
        const conn2 = new WorkflowDatabase(fx.directory, binding)
        try {
          conn2.remove('A')
          conn2.put('B', 'BBBB2222')
          reusedDocId = conn2.info('B').doc
        } finally {
          conn2.close()
        }
      }
      return row
    })
    try {
      const slice = blobs.readRange('A', 0, 2)
      assert.equal(Buffer.from(slice).toString('utf8'), 'AA', 'readRange("A", 0, 2) MUST return A bytes from its pinned snapshot, never B bytes')
    } finally {
      infoSpy.mock.restore()
    }

    assert.equal(swapped, true)
    assert.equal(reusedDocId, initialDocId, 'SQLite actually reused doc id=1 for key B on the second connection')
    assert.equal(db.info('A'), undefined)
    assert.equal(Buffer.from(blobs.readRange('B', 0, 2)).toString('utf8'), 'BB')

    // Also verify readOnly WorkflowDatabase snapshot isolation with readFileRange / read
    db.put('C', 'CCCC3333')
    const roDb = new WorkflowDatabase(fx.directory, binding, { readOnly: true })
    try {
      let roSwapped = false
      const roSpy = t.mock.method(WorkflowDatabase.prototype, 'info', function (name) {
        const row = origInfo.call(this, name)
        if (!roSwapped && this === roDb && name === 'C' && row) {
          roSwapped = true
          db.remove('C')
          db.put('D', 'DDDD4444')
        }
        return row
      })
      try {
        assert.equal(roDb.readFileRange('C', 0, 2).toString('utf8'), 'CC')
      } finally {
        roSpy.mock.restore()
      }
      assert.equal(roSwapped, true)
      assert.equal(roDb.read('D', 0, 2).toString('utf8'), 'DD')
    } finally {
      roDb.close()
    }
  } finally {
    db.close()
  }
})

// ---------------------------------------------------------------------------
// 2. [R4 P1 #2] Backup capture() verifies retained segments, self-heals corruption, and verifies before publish
// ---------------------------------------------------------------------------
test('R4 P1 #2: backupWorkflow self-heals a 1-byte corrupted retained segment instead of publishing an unrestorable generation, and rejects pre-publish tampering', t => {
  const fx = makeFixture(t)
  const binding = 'r4-backup-retained-verify'
  const recoveryDir = path.join(fx.directory, 'recovery')
  const manifestPath = path.join(recoveryDir, 'manifest.json')
  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  try {
    // Store > 96KB of pseudo-random incompressible-ish content so we get multiple groups
    const chunkA = createHash('sha256').update('seed-a').digest().toString('hex').repeat(1600)
    db.put('payload-a', chunkA)
    const gen1 = backupWorkflow(db)
    assert.ok(gen1.newGroups >= 1)

    // Corrupt 1 byte inside the retained segment referenced by manifest.json
    const manifestBefore = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content
    const firstKey = manifestBefore.generations[0].groups[0]
    const firstObj = manifestBefore.objects[firstKey]
    const partPath = path.join(recoveryDir, firstObj.part)
    const rawPart = fs.readFileSync(partPath)
    rawPart[firstObj.at + Math.floor(firstObj.n / 2)] ^= 0xff
    fs.writeFileSync(partPath, rawPart, { mode: 0o600 })

    // Subcase A: capture() MUST detect the corrupted retained block, self-heal it into a new segment
    // (newGroups >= 1, NOT 0!), and publish a restorable generation!
    const gen2 = backupWorkflow(db)
    assert.ok(gen2.newGroups >= 1, 'corrupted retained block must be rewritten instead of blindly reused with newGroups: 0')

    const destDir = path.join(fx.base, 'restored-healed')
    fs.mkdirSync(destDir, { mode: 0o700 })
    restoreWorkflow(recoveryDir, path.join(destDir, 'workflow.sqlite'), gen2.generation)
    const restored = new WorkflowDatabase(destDir, binding)
    try {
      assert.equal(restored.read('payload-a').toString('utf8'), chunkA)
    } finally {
      restored.close()
    }

    // Subcase B: If a segment is corrupted right BEFORE publish(dir, state) (simulated after db.check() / before publish),
    // wait: pre-publish verification runs right before db.check() + publish() — simulate tampering inside out.close() -> fsyncSync!
    const healthyManifestBeforeTamper = fs.readFileSync(manifestPath, 'utf8')
    db.put('payload-b', 'trigger-new-block-' + 'x'.repeat(2048))
    const origClose = fs.closeSync
    let tampered = false
    const closeSpy = t.mock.method(fs, 'closeSync', fd => {
      let targetPart = null
      if (!tampered) {
        try {
          const st = fs.fstatSync(fd, { bigint: true })
          for (const name of fs.readdirSync(recoveryDir)) {
            if (!/^part-[a-f0-9-]{36}$/.test(name)) continue
            const p = path.join(recoveryDir, name)
            const pst = fs.lstatSync(p, { bigint: true })
            if (pst.dev === st.dev && pst.ino === st.ino) {
              targetPart = p
              break
            }
          }
        } catch {}
      }
      const res = origClose(fd)
      if (targetPart && !tampered) {
        tampered = true
        const data = fs.readFileSync(targetPart)
        data[data.length - 1] ^= 0xff
        fs.writeFileSync(targetPart, data, { mode: 0o600 })
      }
      return res
    })
    try {
      assert.throws(
        () => backupWorkflow(db),
        err => ['WORKFLOW_BACKUP_BLOCK_CHANGED', 'ERR_ZSTD_INVALID_DATA', 'WORKFLOW_BACKUP_TRUNCATED'].includes(err.code) || /zstd|corrupt|decompression/i.test(String(err.message)),
        'pre-publish verification must fail closed when a written segment is corrupted before publish()',
      )
    } finally {
      closeSpy.mock.restore()
    }
    assert.equal(tampered, true)
    assert.equal(
      fs.readFileSync(manifestPath, 'utf8'),
      healthyManifestBeforeTamper,
      'failed pre-publish verification must NEVER overwrite manifest.json or evict healthy generations',
    )
  } finally {
    db.close()
  }
})

// ---------------------------------------------------------------------------
// 3. [R4 P1 #3] No-hard-link exclusive publisher serializes with ordinary writers under per-key publish lease
// ---------------------------------------------------------------------------
test('R4 P1 #3: ordinary non-exclusive POSIX blob writes share the per-key exclusive-publish lease so exclusive fallback never overwrites a committed ordinary writer', async t => {
  const fx = makeFixture(t)
  const blobs = createDshBlobStore({ directory: fx.directory })
  const dir = path.join(fx.directory, 'race')
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  const key = 'race/shared.txt'
  const fullPath = path.join(dir, 'shared.txt')
  const lockPath = path.join(dir, `.exclusive-publish-${sha256Hex(Buffer.from('shared.txt')).slice(0, 16)}.lock`)

  // Subcase A: While an exclusive fallback publisher holds the per-key publish lease (e.g. between absence
  // check and atomicRename), an ordinary non-exclusive writer MUST NOT bypass the lease!
  const holderA = await spawnLeaseHolder(lockPath, { holdMs: 10_000 })
  try {
    const realNow = Date.now
    let nowCalls = 0
    const nowSpy = t.mock.method(Date, 'now', () => {
      nowCalls++
      return nowCalls > 4 ? realNow() + 10_000 : realNow()
    })
    try {
      assert.throws(
        () => blobs.writeBytes(key, Buffer.from('ordinary-sneak')),
        { code: 'EBUSY' },
        'ordinary writer MUST serialize on the per-key publish lease and fail EBUSY if held past timeout',
      )
      assert.equal(fs.existsSync(fullPath), false, 'ordinary writer must not commit while exclusive lease is held')
    } finally {
      nowSpy.mock.restore()
    }
  } finally {
    await holderA.stop()
  }

  // Subcase B: Ordinary writer holds the lease, commits 'ordinary-winner', and releases -> waiting exclusive
  // fallback writer (under ENOTSUP) acquires the lease AFTER ordinary writer, sees file exists, throws EEXIST,
  // and NEVER overwrites 'ordinary-winner'!
  const holderB = await spawnLeaseHolder(lockPath, {
    holdMs: 70,
    writeTargetPath: fullPath,
    writeTargetBytes: 'ordinary-winner',
  })
  try {
    const linkSpy = t.mock.method(fs, 'linkSync', () => {
      throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
    })
    try {
      assert.throws(
        () => blobs.writeBytes(key, Buffer.from('exclusive-clobber'), { exclusive: true }),
        { code: 'EEXIST' },
        'exclusive fallback writer must observe ordinary winner and fail EEXIST instead of overwriting it',
      )
    } finally {
      linkSpy.mock.restore()
    }
    assert.equal(blobs.readText(key), 'ordinary-winner')
  } finally {
    await holderB.stop()
  }

  // Subcase C: Subsequent ordinary write succeeds cleanly once lease is free
  blobs.writeBytes(key, Buffer.from('ordinary-v2'))
  assert.equal(blobs.readText(key), 'ordinary-v2')
})

// ---------------------------------------------------------------------------
// 4. [R4 P2 #5] Unmarked directory with unrelated file (README.txt) + storageFormat:'sqlite' opens SQLite & reopens cleanly
// ---------------------------------------------------------------------------
test('R4 P2 #5: unmarked directory containing unrelated files (README.txt) opens in SQLite mode when storageFormat:"sqlite" and reopens cleanly after admitRelease', async t => {
  const fx = makeFixture(t)
  const readmePath = path.join(fx.directory, 'README.txt')
  fs.writeFileSync(readmePath, 'User documentation - not a workflow artifact\n', { mode: 0o600 })

  const release = { pluginVersion: '2.0.0', compatibilityEpoch: 1 }

  // 1. First open with storageFormat: 'sqlite' MUST initialize SQLite (NOT files mode!)
  const adapter1 = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    assert.ok(adapter1._storage, 'unrelated README.txt must NOT force files mode')
    assert.equal(JSON.parse(adapter1.identity()).storageFormat, 'sqlite')
    assert.equal(fs.existsSync(path.join(fx.directory, 'workflow.sqlite')), true)
    adapter1.admitRelease(release)
    assert.equal(adapter1.hasFrozenRelease(), true)
    adapter1.blobs.writeBytes('state.txt', Buffer.from('sqlite-persisted'))
  } finally {
    await adapter1.close()
  }

  // 2. Reopen with storageFormat: 'sqlite' MUST succeed cleanly (no WORKFLOW_STORAGE_FORMAT_CONFLICT!)
  const adapter2 = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    assert.ok(adapter2._storage)
    assert.equal(JSON.parse(adapter2.identity()).storageFormat, 'sqlite')
    assert.equal(adapter2.blobs.readText('state.txt'), 'sqlite-persisted')
    assert.equal(fs.readFileSync(readmePath, 'utf8'), 'User documentation - not a workflow artifact\n')
  } finally {
    await adapter2.close()
  }

  // 3. Genuine legacy workflow artifacts STILL keep files-mode selection under 'auto' and fail fast under 'sqlite'
  const legacyCases = [
    ['graph.json', 'file'],
    ['lifecycle.json', 'file'],
    ['ledger.json', 'file'],
    ['dynamic-context.json', 'file'],
    ['attempts', 'dir'],
    ['plans', 'dir'],
    ['revisions', 'dir'],
    ['runs', 'dir'],
    ['attempt_alpha', 'dir'],
    ['.transaction-graph.lock', 'file'],
    ['.direct-execution.lock', 'file'],
    ['.private-empty', 'file'],
  ]
  for (const [entryName, kind] of legacyCases) {
    const dir = path.join(fx.storageRoot, 'legacy-' + entryName.replace(/[^a-z0-9]/gi, '_'))
    fs.mkdirSync(dir, { mode: 0o700 })
    if (kind === 'dir') fs.mkdirSync(path.join(dir, entryName), { mode: 0o700 })
    else fs.writeFileSync(path.join(dir, entryName), '{}', { mode: 0o600 })

    // auto -> files mode (null)
    assert.equal(
      openWorkflowStorage({ projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, directory: dir, storageFormat: 'auto' }),
      null,
      `auto mode must preserve files mode for legacy artifact ${entryName}`,
    )
    // explicit sqlite -> WORKFLOW_STORAGE_FORMAT_CONFLICT immediately (never silently opens files mode and breaks reopen)
    assert.throws(
      () => openWorkflowStorage({ projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, directory: dir, storageFormat: 'sqlite' }),
      { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
      `explicit sqlite mode must reject unmarked legacy directory containing ${entryName}`,
    )
  }

  // Verify admitWorkflowRelease works on clean files mode too
  const filesDir = path.join(fx.storageRoot, 'pure-files')
  fs.mkdirSync(filesDir, { mode: 0o700 })
  assert.equal(
    openWorkflowStorage({ projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, directory: filesDir, storageFormat: 'files' }),
    null,
  )
  admitWorkflowRelease({ projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, directory: filesDir }, null, release)
  assert.throws(
    () => openWorkflowStorage({ projectRoot: fx.projectRoot, storageRoot: fx.storageRoot, directory: filesDir, storageFormat: 'sqlite' }),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )
})

// ---------------------------------------------------------------------------
// 5. [R4 P2 #6] Healthy concurrent graph commit never triggers GRAPH_RECOVERY_REQUIRED
// ---------------------------------------------------------------------------
test('R4 P2 #6: TrackedGraphStore.inspect/read retries cleanly on concurrent graph commit while still failing closed on genuine witness conflict', t => {
  const { validate, validateUpdate } = makeSimpleValidators()

  // Subcase A: Files mode — concurrent rev 1 -> rev 2 commit happens between witness read and graph read
  const fxA = makeFixture(t, 'dsh-astra-r4-graph-a-')
  const storeOptsA = {
    projectRoot: fxA.storageRoot,
    directory: fxA.directory,
    fileName: 'dynamic-context.json',
    validator: validate,
    updateValidator: validateUpdate,
  }
  const readerA = new TrackedGraphStore(storeOptsA)
  const writerA = new TrackedGraphStore(storeOptsA)
  writerA.compareAndSwap(0, () => sealGraphDoc(1, 'rev-one'))

  const origRawRead = readerA.raw.read.bind(readerA.raw)
  let raced = false
  readerA.raw.read = () => {
    if (!raced) {
      raced = true
      // Commit rev 2 AFTER readerA already read rev-1 witness and BEFORE readerA reads graph!
      writerA.compareAndSwap(1, () => sealGraphDoc(2, 'rev-two'))
    }
    return origRawRead()
  }

  const state = readerA.read()
  assert.equal(raced, true)
  assert.equal(state.revision, 2)
  assert.equal(state.value, 'rev-two')
  assert.equal(readerA.inspect().presence.state, 'READY')

  // Subcase B: Files mode — concurrent initial commit (null witness -> rev 1) between witness read and graph read
  const fxB = makeFixture(t, 'dsh-astra-r4-graph-b-')
  const storeOptsB = {
    projectRoot: fxB.storageRoot,
    directory: fxB.directory,
    fileName: 'dynamic-context.json',
    validator: validate,
    updateValidator: validateUpdate,
  }
  const readerB = new TrackedGraphStore(storeOptsB)
  const writerB = new TrackedGraphStore(storeOptsB)
  const origRawReadB = readerB.raw.read.bind(readerB.raw)
  let racedInit = false
  readerB.raw.read = () => {
    if (!racedInit) {
      racedInit = true
      writerB.compareAndSwap(0, () => sealGraphDoc(1, 'first-commit'))
    }
    return origRawReadB()
  }
  const stateB = readerB.read()
  assert.equal(racedInit, true)
  assert.equal(stateB.revision, 1)
  assert.equal(stateB.value, 'first-commit')

  // Subcase C: Genuine stable conflict (graph replaced with mismatched doc while witness is unchanged)
  // MUST STILL fail closed with GRAPH_WITNESS_CONFLICT / GRAPH_RECOVERY_REQUIRED!
  const fakeRev1 = sealGraphDoc(1, 'stale-corrupted')
  fs.writeFileSync(readerA.file, JSON.stringify(fakeRev1) + '\n', { mode: 0o600 })
  const conflicted = readerA.inspect()
  assert.equal(conflicted.presence.state, 'GRAPH_WITNESS_CONFLICT')
  assert.throws(() => readerA.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })

  // Subcase D: SQLite mode — concurrent commit from second connection between witness read and graph read
  const fxS = makeFixture(t, 'dsh-astra-r4-graph-sqlite-')
  const db1 = new WorkflowDatabase(fxS.directory, 'graph-sqlite-race', { create: true })
  const db2 = new WorkflowDatabase(fxS.directory, 'graph-sqlite-race')
  try {
    const mkStore = db => new TrackedGraphStore(
      {
        projectRoot: fxS.storageRoot,
        directory: fxS.directory,
        fileName: 'dynamic-context.json',
        validator: validate,
        updateValidator: validateUpdate,
      },
      fields => graphView(new FileGraphStore(fields), fields, db),
    )
    const s1 = mkStore(db1)
    const s2 = mkStore(db2)
    s2.compareAndSwap(0, () => sealGraphDoc(1, 'sqlite-v1'))
    const origRawReadS = s1.raw.read.bind(s1.raw)
    let racedSql = false
    s1.raw.read = () => {
      if (!racedSql) {
        racedSql = true
        s2.compareAndSwap(1, () => sealGraphDoc(2, 'sqlite-v2'))
      }
      return origRawReadS()
    }
    const readSql = s1.read()
    assert.equal(racedSql, true)
    assert.equal(readSql.revision, 1, 'SQLite snapshot pins witness + graph to one consistent revision (1)')
    assert.equal(s1.read().revision, 2, 'next read observes committed revision 2 cleanly')
  } finally {
    db1.close()
    db2.close()
  }
})

// ---------------------------------------------------------------------------
// 6. [R4 P2 #7] Deleting a replaced physical blob in SQLite mode never resurrects old physical contents
// ---------------------------------------------------------------------------
test('R4 P2 #7: replacing and deleting a pre-existing physical blob in SQLite mode never resurrects old physical bytes and fails closed on symlinks', async t => {
  const fx = makeFixture(t)
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    // Subcase A: Physical file replaced via blobs.writeBytes -> then deleted
    const physA = path.join(fx.directory, 'notes.txt')
    fs.writeFileSync(physA, 'old-physical-v1', { mode: 0o600 })
    assert.equal(adapter.blobs.readText('notes.txt'), 'old-physical-v1')

    adapter.blobs.writeBytes('notes.txt', Buffer.from('new-sqlite-v2'))
    assert.equal(adapter.blobs.readText('notes.txt'), 'new-sqlite-v2')

    adapter.blobs.delete('notes.txt')
    assert.equal(adapter.blobs.exists('notes.txt'), false, 'deleted replaced blob must NOT report exists() === true')
    assert.throws(() => adapter.blobs.readText('notes.txt'), { code: 'ENOENT' }, 'deleted replaced blob must NEVER resurrect old physical bytes')
    assert.equal(adapter.blobs.list('').includes('notes.txt'), false)
    assert.equal(fs.existsSync(physA), false)

    // Subcase B: Physical file shadowed directly via db.put (leaving physical file on disk), then deleted via blobs.delete()
    const physB = path.join(fx.directory, 'nested', 'shadowed.txt')
    fs.mkdirSync(path.dirname(physB), { recursive: true, mode: 0o700 })
    fs.writeFileSync(physB, 'stale-disk-bytes', { mode: 0o600 })
    adapter._storage.db.put('nested/shadowed.txt', Buffer.from('sqlite-override'))
    assert.equal(fs.existsSync(physB), true)
    assert.equal(adapter.blobs.readText('nested/shadowed.txt'), 'sqlite-override')

    adapter.blobs.delete('nested/shadowed.txt')
    assert.equal(adapter.blobs.exists('nested/shadowed.txt'), false)
    assert.throws(() => adapter.blobs.readText('nested/shadowed.txt'), { code: 'ENOENT' })
    assert.equal(fs.existsSync(physB), false)

    // Subcase C: Rolled-back outer transaction replacing a physical file does NOT destroy the physical file
    const physC = path.join(fx.directory, 'keep-on-rollback.txt')
    fs.writeFileSync(physC, 'must-survive-rollback', { mode: 0o600 })
    assert.throws(
      () => adapter.blobs.tx(() => {
        adapter.blobs.writeBytes('keep-on-rollback.txt', Buffer.from('uncommitted'))
        throw new Error('abort-tx')
      }),
      /abort-tx/,
    )
    assert.equal(fs.existsSync(physC), true)
    assert.equal(adapter.blobs.readText('keep-on-rollback.txt'), 'must-survive-rollback')

    // Subcase D: Symlink at physical path fails closed with WORKFLOW_STORAGE_UNSAFE_FILE without unlinking target
    const outsideTarget = path.join(fx.base, 'outside-secret.txt')
    fs.writeFileSync(outsideTarget, 'do-not-delete', { mode: 0o600 })
    adapter._storage.db.put('sym-key.txt', Buffer.from('sqlite-row'))
    fs.symlinkSync(outsideTarget, path.join(fx.directory, 'sym-key.txt'))
    assert.throws(() => adapter.blobs.delete('sym-key.txt'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    assert.equal(fs.readFileSync(outsideTarget, 'utf8'), 'do-not-delete')
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 7. [R4 P2 #8] Losing restorer never removes directories required by winning restorer
// ---------------------------------------------------------------------------
test('R4 P2 #8: losing concurrent restorer fails EEXIST inside .workflow-open.lock before creating or removing record directories used by the winner', t => {
  const fx = makeFixture(t)
  const binding = 'r4-restore-dir-race'

  // Create two independent backup directories (separate .backup.lock) with the same managed record directory
  const srcA = path.join(fx.base, 'src-a')
  const srcB = path.join(fx.base, 'src-b')
  fs.mkdirSync(srcA, { mode: 0o700 })
  fs.mkdirSync(srcB, { mode: 0o700 })

  const dbA = new WorkflowDatabase(srcA, binding, { create: true })
  const dbB = new WorkflowDatabase(srcB, binding, { create: true })
  let genA, genB
  try {
    dbA.put('attempt_alpha/continuation/state.json', JSON.stringify({ from: 'A' }))
    genA = backupWorkflow(dbA).generation
    dbB.put('attempt_alpha/continuation/state.json', JSON.stringify({ from: 'B' }))
    genB = backupWorkflow(dbB).generation
  } finally {
    dbA.close()
    dbB.close()
  }

  const destDir = path.join(fx.base, 'shared-dest')
  fs.mkdirSync(destDir, { mode: 0o700 })
  const destFile = path.join(destDir, 'workflow.sqlite')

  // Simulate Winner B completing its entire restore RIGHT after Loser A stages its temp file
  // and right BEFORE Loser A acquires .workflow-open.lock!
  const origFsync = fs.fsyncSync
  let winnerRan = false
  const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
    const res = origFsync(fd)
    if (!winnerRan) {
      // Trigger on Loser A's .restore-* temp file fsync before .workflow-open.lock
      const hasRestoreTemp = fs.readdirSync(destDir).some(n => n.startsWith('.restore-'))
      if (hasRestoreTemp && !fs.existsSync(destFile)) {
        winnerRan = true
        restoreWorkflow(path.join(srcB, 'recovery'), destFile, genB)
      }
    }
    return res
  })

  try {
    assert.throws(
      () => restoreWorkflow(path.join(srcA, 'recovery'), destFile, genA),
      { code: 'EEXIST' },
      'losing restorer A must fail with EEXIST',
    )
  } finally {
    fsyncSpy.mock.restore()
  }

  assert.equal(winnerRan, true)
  assert.equal(fs.existsSync(destFile), true, 'winning restored DB must exist')
  assert.equal(
    fs.existsSync(path.join(destDir, 'attempt_alpha', 'continuation')),
    true,
    'losing restorer MUST NEVER delete attempt_alpha/continuation required by winner B!',
  )
  const opened = new WorkflowDatabase(destDir, binding)
  try {
    assert.deepEqual(JSON.parse(opened.read('attempt_alpha/continuation/state.json').toString('utf8')), { from: 'B' })
  } finally {
    opened.close()
  }
})

// ---------------------------------------------------------------------------
// 8. [R4 P2 #9] Restore rejects invalid destination sidecars before publishing
// ---------------------------------------------------------------------------
test('R4 P2 #9: restoreWorkflow rejects invalid destination sidecars (-wal, -shm, -journal, .lock) with WORKFLOW_STORAGE_UNSAFE_FILE before publishing or creating directories', t => {
  const fx = makeFixture(t)
  const binding = 'r4-restore-sidecar-guard'
  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  let genId
  try {
    db.put('attempt_beta/continuation/state.json', '{"ok":true}')
    genId = backupWorkflow(db).generation
  } finally {
    db.close()
  }
  const recoveryDir = path.join(fx.directory, 'recovery')

  const cases = [
    ['dir-wal', '-wal', 'dir'],
    ['dir-shm', '-shm', 'dir'],
    ['dir-journal', '-journal', 'dir'],
    ['dir-lock', '.lock', 'dir'],
    ['sym-wal', '-wal', 'symlink'],
    ['sym-lock', '.lock', 'symlink'],
    ['stale-wal-file', '-wal', 'file'],
  ]
  const decoy = path.join(fx.base, 'decoy.txt')
  fs.writeFileSync(decoy, 'decoy', { mode: 0o600 })

  for (const [label, suffix, kind] of cases) {
    const destDir = path.join(fx.base, 'sidecar-' + label)
    fs.mkdirSync(destDir, { mode: 0o700 })
    const destFile = path.join(destDir, 'workflow.sqlite')
    const sidecarPath = destFile + suffix
    if (kind === 'dir') fs.mkdirSync(sidecarPath, { mode: 0o700 })
    else if (kind === 'symlink') fs.symlinkSync(decoy, sidecarPath)
    else fs.writeFileSync(sidecarPath, 'stale-sidecar', { mode: 0o600 })

    assert.throws(
      () => restoreWorkflow(recoveryDir, destFile, genId),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
      `${label}: restore MUST fail closed with WORKFLOW_STORAGE_UNSAFE_FILE`,
    )
    assert.equal(fs.existsSync(destFile), false, `${label}: failed restore must NOT publish workflow.sqlite`)
    assert.equal(fs.existsSync(path.join(destDir, 'attempt_beta')), false, `${label}: failed restore must NOT leak managed record directories`)
  }
})

// ---------------------------------------------------------------------------
// 9. [R4 P2 #10] Malformed FIFO physical pin fails fast without hanging during backup, restore, or openNoFollow
// ---------------------------------------------------------------------------
test('R4 P2 #10: FIFO physical media pin fails immediately with WORKFLOW_STORAGE_UNSAFE_FILE instead of blocking during backup, restore, or openNoFollow', { skip: process.platform === 'win32' }, t => {
  const fx = makeFixture(t)
  const binding = 'r4-fifo-pin'
  const media = Buffer.alloc(6144, 0x42)
  const mediaSha = sha256(media)
  const source = path.join(fx.base, 'media-src.bin')
  fs.writeFileSync(source, media)
  const payload = 'data:image/png;base64,' + media.toString('base64')
  const pinPath = path.join(fx.directory, 'media-pins', mediaSha)
  const recoveryDir = path.join(fx.directory, 'recovery')
  const manifestPath = path.join(recoveryDir, 'manifest.json')

  const db = new WorkflowDatabase(fx.directory, binding, { create: true, mediaLookup: () => source })
  let healthyGen
  let healthyManifest
  try {
    db.put('photo', payload)
    healthyGen = backupWorkflow(db)
    healthyManifest = fs.readFileSync(manifestPath, 'utf8')
    assert.equal(fs.existsSync(pinPath), true)

    // Replace physical pin with a real POSIX FIFO (no writer!)
    fs.unlinkSync(pinPath)
    execFileSync('mkfifo', ['-m', '0600', pinPath])
    assert.equal(fs.lstatSync(pinPath).isFIFO(), true)

    // 1. Direct openNoFollow(fifo, O_RDONLY) MUST fail immediately without blocking
    const t0 = Date.now()
    assert.throws(() => openNoFollow(pinPath, fs.constants.O_RDONLY), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    assert.ok(Date.now() - t0 < 1000, 'openNoFollow on FIFO must return immediately')

    // 2. TOCTOU simulation: even if lstatSync reports a regular file and file is swapped to FIFO before openSync,
    // O_NONBLOCK + fstatSync().isFile() MUST still reject immediately without blocking!
    const regularFile = path.join(fx.base, 'regular-for-toctou.bin')
    fs.writeFileSync(regularFile, 'ok', { mode: 0o600 })
    const origLstat = fs.lstatSync
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (path.resolve(String(p)) === pinPath) return origLstat(regularFile, opts)
      return origLstat(p, opts)
    })
    try {
      const tToctou = Date.now()
      assert.throws(() => openNoFollow(pinPath, fs.constants.O_RDONLY), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
      assert.ok(Date.now() - tToctou < 1000, 'TOCTOU FIFO open must never block thanks to O_NONBLOCK')
    } finally {
      lstatSpy.mock.restore()
    }

    // 3. backupWorkflow(db) MUST reject FIFO pin immediately without blocking or mutating manifest.json
    const t1 = Date.now()
    assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    assert.ok(Date.now() - t1 < 1000, 'backupWorkflow on FIFO pin must not hang')
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), healthyManifest)

    // 4. restoreWorkflow() where destination media-pins/<sha> is a FIFO MUST reject immediately without blocking
    const destDir = path.join(fx.base, 'restore-fifo-dest')
    fs.mkdirSync(path.join(destDir, 'media-pins'), { recursive: true, mode: 0o700 })
    const destPin = path.join(destDir, 'media-pins', mediaSha)
    execFileSync('mkfifo', ['-m', '0600', destPin])
    const destFile = path.join(destDir, 'workflow.sqlite')
    const t2 = Date.now()
    assert.throws(
      () => restoreWorkflow(recoveryDir, destFile, healthyGen.generation),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
    assert.ok(Date.now() - t2 < 1000, 'restoreWorkflow on FIFO pin must not hang')
    assert.equal(fs.existsSync(destFile), false)
  } finally {
    db.close()
  }
})

// ---------------------------------------------------------------------------
// 10. [R4 P2 #11] Rejected async transaction NEVER commits writes before or after await
// ---------------------------------------------------------------------------
test('R4 P2 #11: WorkflowDatabase.transaction and SqliteFlowJournalStore.tx reject async functions upfront and fence tx-scoped callbacks after await with zero unhandledRejection', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  // Part A: WorkflowDatabase.transaction
  const fxA = makeFixture(t, 'dsh-astra-r4-async-db-')
  const db = new WorkflowDatabase(fxA.directory, 'r4-async-tx', { create: true })
  try {
    let beforeRan = false
    let afterRan = false
    assert.throws(
      () => db.transaction(async () => {
        beforeRan = true
        db.put('before-await', '1')
        await Promise.resolve()
        afterRan = true
        db.put('after-await', '2')
      }),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )
    // AsyncGeneratorFunction also rejected upfront
    assert.throws(
      () => db.transaction(async function* () {
        db.put('gen-before', '1')
        yield 1
      }),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )

    // Non-async callback returning a Promise that writes via the tx-scoped facade after await
    let afterTxError = null
    assert.throws(
      () => db.transaction(tx => {
        tx.put('promise-before', '1')
        return Promise.resolve().then(() => {
          try {
            tx.put('promise-after', '2')
          } catch (err) {
            afterTxError = err
            throw err
          }
        })
      }),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )

    await new Promise(resolve => setImmediate(resolve))
    await new Promise(resolve => setTimeout(resolve, 25))

    assert.equal(beforeRan, false, 'async () => body must never execute even before first await')
    assert.equal(afterRan, false, 'async () => body must never resume after await')
    assert.equal(db.info('before-await'), undefined)
    assert.equal(db.info('after-await'), undefined)
    assert.equal(db.info('gen-before'), undefined)
    assert.equal(db.info('promise-before'), undefined, 'writes before returning thenable must roll back')
    assert.equal(db.info('promise-after'), undefined, 'tx-scoped writes in thenable continuation must be blocked')
    assert.equal(afterTxError?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')

    // Subsequent valid sync transaction using tx facade succeeds cleanly
    db.transaction(tx => {
      tx.put('sync-after', 'clean')
    })
    assert.equal(db.read('sync-after').toString('utf8'), 'clean')
  } finally {
    db.close()
  }

  // Part B: SqliteFlowJournalStore.tx (BOTH hosted AND standalone)
  for (const mode of ['hosted', 'standalone']) {
    const fxJ = makeFixture(t, `dsh-astra-r4-async-journal-${mode}-`)
    const hostDb = mode === 'hosted' ? new WorkflowDatabase(fxJ.directory, 'r4-async-jhost', { create: true }) : null
    const journal = mode === 'hosted'
      ? new SqliteFlowJournalStore({ workflowDatabase: hostDb })
      : new SqliteFlowJournalStore({ directory: fxJ.directory })
    try {
      let jBefore = false
      let jAfter = false
      assert.throws(
        () => journal.tx(async () => {
          jBefore = true
          journal.setOwner('scope-async', 'before', 1)
          await Promise.resolve()
          jAfter = true
          journal.setOwner('scope-async', 'after', 2)
        }),
        { code: 'FLOW_ASYNC_TRANSACTION' },
      )

      let txContError = null
      assert.throws(
        () => journal.tx(tx => {
          tx.setOwner('scope-then', 'before', 1)
          return Promise.resolve().then(() => {
            try {
              tx.setOwner('scope-then', 'after', 2)
            } catch (err) {
              txContError = err
              throw err
            }
          })
        }),
        { code: 'FLOW_ASYNC_TRANSACTION' },
      )

      await new Promise(resolve => setImmediate(resolve))
      await new Promise(resolve => setTimeout(resolve, 25))

      assert.equal(jBefore, false, `${mode}: async () => journal tx must not execute before await`)
      assert.equal(jAfter, false, `${mode}: async () => journal tx must not resume after await`)
      assert.equal(journal.getOwner('scope-async'), undefined, `${mode}: async journal tx must commit nothing`)
      assert.equal(journal.getOwner('scope-then'), undefined, `${mode}: thenable journal tx must block continuation writes`)
      assert.equal(txContError?.code, 'FLOW_ASYNC_TRANSACTION')

      // Subsequent sync tx still succeeds
      journal.tx(tx => tx.setOwner('scope-ok', 'sync-owner', 1))
      assert.equal(journal.getOwner('scope-ok')?.owner, 'sync-owner')
    } finally {
      journal.close()
      hostDb?.close()
    }
  }

  assert.deepEqual(unhandled, [], 'no unhandledRejection may be emitted by rejected async transactions')
})

// ---------------------------------------------------------------------------
// 11. [R4 P2 #12] Windows path aliases produce identical storageBinding hashes
// ---------------------------------------------------------------------------
test('R4 P2 #12: storageBinding normalizes Windows case, separator, and \\\\?\\ aliases consistently with storePathKey while preserving Linux case sensitivity', t => {
  const canonicalWin = storageBinding('C:\\Store', 'C:\\Store\\Flow', 'win32')
  const winAliases = [
    ['c:\\store', 'c:\\store\\flow'],
    ['C:/Store', 'C:/Store/Flow'],
    ['\\\\?\\C:\\Store', '\\\\?\\c:\\store\\flow'],
    ['C:\\Store\\.', 'C:\\Store\\sub\\..\\Flow'],
    ['C:\\STORE\\', 'c:\\STORE\\FLOW\\'],
  ]
  for (const [rootAlias, dirAlias] of winAliases) {
    assert.equal(
      storageBinding(rootAlias, dirAlias, 'win32'),
      canonicalWin,
      `Windows alias (${rootAlias}, ${dirAlias}) must produce identical storageBinding`,
    )
    assert.equal(
      storePathKey(dirAlias, 'win32'),
      storePathKey('C:\\Store\\Flow', 'win32'),
      `Windows alias ${dirAlias} must produce identical storePathKey`,
    )
  }

  // UNC case and extended-prefix aliases (stub synthetic UNC probes on Windows so SMB doesn't stall)
  const origLstatForUnc = fs.lstatSync
  const uncLstatSpy = process.platform === 'win32'
    ? t.mock.method(fs, 'lstatSync', (p, opts) => {
        if (typeof p === 'string' && /^\\\\/i.test(p)) {
          if (opts?.throwIfNoEntry === false) return undefined
          throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
        }
        return origLstatForUnc(p, opts)
      })
    : null
  try {
    const uncCanonical = storageBinding('\\\\Server\\Share', '\\\\Server\\Share\\Flow', 'win32')
    assert.equal(
      storageBinding('\\\\?\\UNC\\server\\share', '\\\\?\\UNC\\SERVER\\SHARE\\flow', 'win32'),
      uncCanonical,
    )
  } finally {
    uncLstatSpy?.mock.restore()
  }

  // Linux preserves exact POSIX casing
  assert.notEqual(
    storageBinding('/Store', '/Store/Flow', 'linux'),
    storageBinding('/store', '/store/flow', 'linux'),
    'Linux storageBinding must remain case-sensitive',
  )
})

// ---------------------------------------------------------------------------
// 12. [R4 P2 #21] SqliteFlowJournalStore.findInvocationByField matches Core MemoryFlowJournalStore for missing fields
// ---------------------------------------------------------------------------
test('R4 P2 #21: SqliteFlowJournalStore.findInvocationByField matches MemoryFlowJournalStore for undefined (missing fields) vs explicit JSON null', t => {
  const fx = makeFixture(t)
  const wdb = new WorkflowDatabase(fx.directory, 'r4-journal-missing-field', { create: true })
  const standaloneDir = path.join(fx.base, 'standalone-journal')
  fs.mkdirSync(standaloneDir, { mode: 0o700 })

  const memory = new MemoryFlowJournalStore()
  const hosted = new SqliteFlowJournalStore({ workflowDatabase: wdb })
  const standalone = new SqliteFlowJournalStore({ directory: standaloneDir })
  const stores = [
    ['memory', memory],
    ['sqlite-hosted', hosted],
    ['sqlite-standalone', standalone],
  ]

  try {
    const profile = { version: 1 }
    const rows = [
      { id: 'inv-present-true', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'running', optionalFlag: true },
      { id: 'inv-missing-1', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'running' },
      { id: 'inv-explicit-null', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'running', optionalFlag: null },
      { id: 'inv-missing-nested', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'running', nested: {} },
      { id: 'inv-all-present', hook: 'onBlockage', scope: 's2', profile: 'p1', status: 'running', optionalFlag: null },
    ]
    for (const [, store] of stores) {
      for (const row of rows) {
        store.bindInvocation(row, profile)
      }
    }

    const queries = [
      ['betweenUnits', 's1', 'optionalFlag', undefined, 'inv-missing-nested'],
      ['betweenUnits', 's1', 'optionalFlag', null, 'inv-explicit-null'],
      ['betweenUnits', 's1', 'optionalFlag', true, 'inv-present-true'],
      ['betweenUnits', 's1', 'nested.missing', undefined, 'inv-missing-nested'],
      ['onBlockage', 's2', 'optionalFlag', undefined, undefined],
      ['onBlockage', 's2', 'optionalFlag', null, 'inv-all-present'],
    ]

    for (const [hook, scope, field, value, expectedId] of queries) {
      const memResult = memory.findInvocationByField(hook, scope, field, value)
      assert.equal(memResult?.id, expectedId, `Memory reference check for (${hook}, ${scope}, ${field}, ${String(value)})`)
      for (const [name, store] of stores.slice(1)) {
        const res = store.findInvocationByField(hook, scope, field, value)
        assert.deepEqual(
          res,
          memResult,
          `${name}: findInvocationByField(${hook}, ${scope}, ${field}, ${String(value)}) must match MemoryFlowJournalStore exactly`,
        )
      }
    }
  } finally {
    hosted.close()
    standalone.close()
    wdb.close()
  }
})
