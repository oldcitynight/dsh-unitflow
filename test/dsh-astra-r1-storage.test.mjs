// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { crc32 } from 'node:zlib'
import { DatabaseSync } from 'node:sqlite'
import { digest } from 'unitflow-core/graph'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createDshBlobStore } from '../adapter/blob-store.mjs'
import { TrackedGraphStore } from '../graph-presence.mjs'
import { WorkflowDatabase, sha256 } from '../workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../workflow-backup.mjs'
import {
  hasStored,
  isReservedPhysicalStorageKey,
  namesStored,
  openWorkflowStorage,
  readStored,
  statStored,
  unlinkStored,
  writeStored,
  storageBinding,
} from '../workflow-io.mjs'
import { convertWorkflowInstance } from '../scripts/convert.mjs'
import { zipInventoryBuffer, zipInventoryFile } from '../zip-stream.mjs'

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


function makeFixture(t, prefix = 'dsh-astra-r1-storage-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const projectRoot = path.join(base, 'project')
  const storageRoot = path.join(base, 'storage')
  const directory = path.join(storageRoot, 'workflow')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  t.after(() => __ufWinSafeRm(base))
  return { base, projectRoot, storageRoot, directory }
}

function buildZip(entries) {
  const localParts = []
  const centralParts = []
  let offset = 0
  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.name, 'utf8')
    const data = entry.data ? (Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, 'utf8')) : Buffer.alloc(0)
    const crc = crc32(data) >>> 0
    const flags = 2048 // UTF-8
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(flags, 6)
    local.writeUInt16LE(0, 8) // method: store
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(data.length, 18)
    local.writeUInt32LE(data.length, 22)
    local.writeUInt16LE(nameBytes.length, 26)
    local.writeUInt16LE(0, 28)
    localParts.push(local, nameBytes, data)

    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(flags, 8)
    central.writeUInt16LE(0, 10)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(data.length, 20)
    central.writeUInt32LE(data.length, 24)
    central.writeUInt16LE(nameBytes.length, 28)
    central.writeUInt16LE(0, 30)
    central.writeUInt16LE(0, 32)
    central.writeUInt16LE(0, 34)
    central.writeUInt32LE(((entry.name.endsWith('/') ? 0o040755 : 0o100644) << 16) >>> 0, 38)
    central.writeUInt32LE(offset, 42)
    centralParts.push(central, nameBytes)

    offset += local.length + nameBytes.length + data.length
  }
  const centralBuf = Buffer.concat(centralParts)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(0, 4)
  eocd.writeUInt16LE(0, 6)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(centralBuf.length, 12)
  eocd.writeUInt32LE(offset, 16)
  eocd.writeUInt16LE(0, 20)
  return Buffer.concat([...localParts, centralBuf, eocd])
}

// ---------------------------------------------------------------------------
// Finding #1 [P1 #1]: Logical blob API & ledger evidence never expose SQLite physical files
// ---------------------------------------------------------------------------
test('P1 #1: logical blob API, workflow-io, and ledger evidence reject/exclude SQLite & physical storage files without raw opens or unlinks', async t => {
  const fx = makeFixture(t)
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  const lease = await adapter.acquireLease('workflow')
  try {
    // Populate realistic physical storage artifacts inside workflow directory
    await adapter.backupAtBoundary('test')
    fs.mkdirSync(path.join(fx.directory, 'media-pins'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(fx.directory, 'media-pins', 'a'.repeat(64)), 'pin-data')
    fs.mkdirSync(path.join(fx.directory, 'backups'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(fx.directory, 'backups', 'snap.bin'), 'backup-data')
    fs.writeFileSync(path.join(fx.directory, '.workflow-backup-1'), 'bkp')
    fs.writeFileSync(path.join(fx.directory, '.private-empty'), '')
    fs.writeFileSync(path.join(fx.directory, 'workflow.sqlite.lock'), '')

    // Empty logical namespace MUST list [] and report 0 usage bytes
    assert.deepEqual(adapter.blobs.list(''), [])
    assert.equal(adapter.blobs.usageBytes(''), 0)

    // Write a real logical blob and confirm only logical entries appear
    const payload = Buffer.from('logical-blob-content')
    adapter.blobs.writeBytes('records/hello.txt', payload)
    assert.deepEqual(adapter.blobs.list(''), ['records'])
    assert.deepEqual(adapter.blobs.list('records'), ['hello.txt'])
    assert.equal(adapter.blobs.usageBytes(''), payload.byteLength)

    const reservedKeys = [
      'workflow.sqlite',
      'workflow.sqlite-wal',
      'workflow.sqlite-shm',
      'workflow.sqlite-journal',
      'workflow.sqlite.lock',
      'workflow.sqlite.lock-journal',
      'flow-journal.sqlite',
      'flow-journal.sqlite-wal',
      'nested/other.sqlite',
      'WORKFLOW.SQLITE',
      '.workflow-storage-v1',
      '.workflow-open.lock',
      '.workflow-open.lock-journal',
      '.direct-execution.lock',
      '.direct-execution.lock.owner',
      '.direct-execution.lock.gate',
      '.transaction-graph.lock',
      '.workflow.lease',
      '.workflow-custom.lease.owner',
      'media-pins',
      'media-pins/' + 'a'.repeat(64),
      'recovery',
      'recovery/manifest.json',
      'recovery/.backup.lock',
      'backups',
      'backups/snap.bin',
      '.workflow-backup-1',
      '.private-empty',
      '.private-empty.1',
      '.unitflow-probe-abc',
    ]

    const sqlitePath = path.join(fx.directory, 'workflow.sqlite')
    const open = fs.openSync
    const unlink = fs.unlinkSync
    const openedReserved = []
    const unlinkedReserved = []
    const openSpy = t.mock.method(fs, 'openSync', (target, ...args) => {
      const abs = path.resolve(String(target))
      const rel = path.relative(fx.directory, abs)
      if (!rel.startsWith('..') && !path.isAbsolute(rel) && isReservedPhysicalStorageKey(rel)) {
        openedReserved.push(rel)
      }
      return open(target, ...args)
    })
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', target => {
      const abs = path.resolve(String(target))
      const rel = path.relative(fx.directory, abs)
      if (!rel.startsWith('..') && !path.isAbsolute(rel) && isReservedPhysicalStorageKey(rel)) {
        unlinkedReserved.push(rel)
      }
      return unlink(target)
    })

    try {
      const fakeSha = sha256(Buffer.from('x'))
      for (const key of reservedKeys) {
        assert.equal(isReservedPhysicalStorageKey(key), true, `expected reserved: ${key}`)
        assert.throws(() => adapter.blobs.exists(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.stat(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.readBytes(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.readRange(key, 0, 16), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.writeBytes(key, Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.writeBytes(key, Buffer.from('x'), { exclusive: true }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.delete(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.list(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.refFor(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.equal(adapter.blobs.keyFromRef(key), null)
        assert.equal(adapter.blobs.keyFromRef(path.join(fx.directory, key)), null)

        const abs = path.join(fx.directory, ...key.split('/'))
        assert.throws(() => readStored(abs), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => hasStored(abs), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => statStored(abs), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => unlinkStored(abs), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => writeStored(abs, Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

        // Ledger evidence API (relative, absolute, and wrapped object refs)
        for (const candidate of [key, abs, { kind: 'artifact', ref: key, sha256: fakeSha }, { kind: 'artifact', ref: abs, sha256: fakeSha }]) {
          assert.equal(adapter.evidence.same('ledger', candidate, candidate), false)
          assert.throws(() => adapter.evidence.readText('ledger', candidate), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
          assert.throws(() => adapter.evidence.verify('ledger', { kind: 'artifact', ref: candidate.ref ?? candidate, sha256: fakeSha }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
          assert.throws(() => adapter.evidence.current('ledger', { kind: 'artifact', ref: candidate.ref ?? candidate, sha256: fakeSha }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        }
      }

      assert.throws(() => namesStored(path.join(fx.directory, 'recovery')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => namesStored(path.join(fx.directory, 'media-pins')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.deepEqual(namesStored(fx.directory), ['records'])
      assert.deepEqual(openedReserved, [], 'must NEVER raw-open reserved physical files')
      assert.deepEqual(unlinkedReserved, [], 'must NEVER unlink reserved physical files')
      assert.equal(fs.existsSync(sqlitePath), true, 'workflow.sqlite must still exist intact')
    } finally {
      openSpy.mock.restore()
      unlinkSpy.mock.restore()
    }
  } finally {
    lease.release()
    await adapter.close()
  }

  // Also verify files mode blocks flow-journal.sqlite and leases
  const fxFiles = makeFixture(t, 'dsh-astra-r1-files-')
  const filesAdapter = createDshStorageAdapter({
    projectRoot: fxFiles.projectRoot,
    storageRoot: fxFiles.storageRoot,
    directory: fxFiles.directory,
    storageFormat: 'files',
  })
  const journal = filesAdapter.openJournal()
  const filesLease = await filesAdapter.acquireLease('workflow')
  try {
    assert.deepEqual(filesAdapter.blobs.list(''), [])
    assert.throws(() => filesAdapter.blobs.readBytes('flow-journal.sqlite'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => filesAdapter.evidence.readText('ledger', 'flow-journal.sqlite'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.equal(filesAdapter.evidence.same('ledger', 'flow-journal.sqlite', 'flow-journal.sqlite'), false)
  } finally {
    filesLease.release()
    journal.close()
    await filesAdapter.close()
  }
})

// ---------------------------------------------------------------------------
// Finding #2 [P1 #2]: Rolled-back writer cleans up newPins BEFORE ROLLBACK under SQLite write lock
// ---------------------------------------------------------------------------
test('P1 #2: rolled-back writer unlinks freshly created media pins BEFORE ROLLBACK while still holding BEGIN IMMEDIATE lock', t => {
  const fx = makeFixture(t)
  const media = Buffer.alloc(6144, 0x42)
  const mediaSha = sha256(media)
  const source = path.join(fx.base, 'img.bin')
  fs.writeFileSync(source, media)
  const payload = 'data:image/png;base64,' + media.toString('base64')
  const pinPath = path.join(fx.directory, 'media-pins', mediaSha)

  const binding = 'pin-rollback-race'
  const writer1 = new WorkflowDatabase(fx.directory, binding, { create: true, mediaLookup: () => source })
  const writer2 = new WorkflowDatabase(fx.directory, binding, { mediaLookup: () => source })
  t.after(() => { try { writer1.close() } catch {}; try { writer2.close() } catch {} })

  const origRm = fs.rmSync
  let sawPinUnlink = false
  const rmSpy = t.mock.method(fs, 'rmSync', (target, opts) => {
    if (target === pinPath) {
      sawPinUnlink = true
      // Writer 1 MUST STILL hold the SQLite transaction & exclusive write lock during unlink!
      assert.equal(writer1.db.isTransaction, true, 'writer1 must still be in BEGIN IMMEDIATE transaction while unlinking newPins')
      writer2.db.exec('PRAGMA busy_timeout=0')
      assert.throws(
        () => writer2.db.exec('BEGIN IMMEDIATE'),
        err => (err.errcode & 255) === 5, // SQLITE_BUSY
        'second writer MUST be blocked by SQLite write lock until after newPins unlink completes',
      )
    }
    return origRm(target, opts)
  })

  try {
    assert.throws(() => {
      writer1.transaction(() => {
        writer1.put('aborted-doc', payload)
        assert.equal(fs.existsSync(pinPath), true)
        throw Object.assign(new Error('SIMULATED_TX_ABORT'), { code: 'SIMULATED_TX_ABORT' })
      })
    }, { code: 'SIMULATED_TX_ABORT' })
  } finally {
    rmSpy.mock.restore()
  }

  assert.equal(sawPinUnlink, true, 'rollback must unlink newly created pin under write lock')
  assert.equal(fs.existsSync(pinPath), false, 'rolled-back pin must be removed before writer2 enters')

  // Now writer2 enters, creates its own pin, commits, and reads cleanly
  writer2.db.exec('PRAGMA busy_timeout=1500')
  writer2.put('committed-doc', payload)
  assert.equal(fs.existsSync(pinPath), true)
  assert.equal(writer2.read('committed-doc').toString('utf8'), payload)

  // A subsequent rolled-back transaction reusing the ALREADY-COMMITTED pin must NOT unlink it!
  assert.throws(() => {
    writer1.transaction(() => {
      writer1.put('second-aborted', payload)
      throw Object.assign(new Error('SECOND_ABORT'), { code: 'SECOND_ABORT' })
    })
  }, { code: 'SECOND_ABORT' })
  assert.equal(fs.existsSync(pinPath), true, 'pre-existing committed pin must remain intact after rollback')
  assert.equal(writer2.read('committed-doc').toString('utf8'), payload)
})

// ---------------------------------------------------------------------------
// Finding #3 [P1 #3]: Backup prunes orphan image rows & verifies manifest; pin() verifies/re-pins on reuse
// ---------------------------------------------------------------------------
test('P1 #3: retained backup never restores reclaimed orphan image rows, rejects mismatched manifests, and pin() verifies/repairs missing pins on reuse', t => {
  const fx = makeFixture(t)
  const recovery = path.join(fx.directory, 'recovery')
  const media = Buffer.alloc(6144, 0x43)
  const mediaSha = sha256(media)
  const source = path.join(fx.base, 'photo.bin')
  fs.writeFileSync(source, media)
  const payload = 'data:image/png;base64,' + media.toString('base64')
  const pinPath = path.join(fx.directory, 'media-pins', mediaSha)

  const db = new WorkflowDatabase(fx.directory, 'backup-orphan-fixture', { create: true, mediaLookup: () => source })
  try {
    // Gen 1: references media image
    db.put('media', payload)
    db.put('state', 'v1')
    const gen1 = backupWorkflow(db)
    assert.equal(fs.existsSync(pinPath), true)

    // Remove media doc -> live `images` table now contains an orphan row BEFORE Gen 2 capture!
    db.remove('media')
    assert.equal(db.q('SELECT count(*) AS n FROM images').get().n, 1, 'live DB has orphan row before backup')
    db.put('state', 'v2')
    const gen2 = backupWorkflow(db)
    // Gen 1 is still retained (max 2 generations), so pin still exists until Gen 3 pushes Gen 1 out
    assert.equal(fs.existsSync(pinPath), true)

    // Gen 3 pushes Gen 1 out -> reclaimPins deletes physical pin
    db.put('state', 'v3')
    backupWorkflow(db)
    assert.equal(fs.existsSync(pinPath), false, 'pin must be reclaimed once Gen 1 rolls off')

    // Restore Gen 2 into a clean dir with NO media-pins/<sha>
    const restoredDir = path.join(fx.base, 'restored-gen2')
    fs.mkdirSync(restoredDir, { mode: 0o700 })
    restoreWorkflow(recovery, path.join(restoredDir, 'workflow.sqlite'), gen2.generation)

    // Verify restored Gen 2 snapshot contains ZERO orphan `images` rows!
    const restored = new WorkflowDatabase(restoredDir, 'backup-orphan-fixture', { mediaLookup: () => source })
    try {
      assert.equal(restored.q('SELECT count(*) AS n FROM images').get().n, 0, 'restored backup must not carry orphan image rows')
      assert.equal(restored.read('state').toString('utf8'), 'v2')
      // Writing the same media again re-pins cleanly and reads back without ENOENT
      restored.put('media-again', payload)
      assert.equal(restored.read('media-again').toString('utf8'), payload)
    } finally {
      restored.close()
    }

    // Also test restoreWorkflow rejects a generation whose manifest pins disagree with snapshot images rows
    const gen1ManifestTestDir = path.join(fx.base, 'tampered-recovery')
    fs.cpSync(recovery, gen1ManifestTestDir, { recursive: true })
    // Create a fresh DB with an image and capture a backup, then tamper manifest.json pins to []
    const db2Dir = path.join(fx.base, 'db2')
    fs.mkdirSync(db2Dir, { mode: 0o700 })
    const db2 = new WorkflowDatabase(db2Dir, 'tamper-manifest', { create: true, mediaLookup: () => source })
    try {
      db2.put('img', payload)
      const g = backupWorkflow(db2)
      const mPath = path.join(db2Dir, 'recovery', 'manifest.json')
      const mRaw = JSON.parse(fs.readFileSync(mPath, 'utf8'))
      mRaw.content.generations[0].pins = []
      mRaw.checksum = sha256(JSON.stringify(mRaw.content))
      fs.writeFileSync(mPath, JSON.stringify(mRaw))
      const badRestoreDir = path.join(fx.base, 'bad-restore')
      fs.mkdirSync(badRestoreDir, { mode: 0o700 })
      const destFile = path.join(badRestoreDir, 'workflow.sqlite')
      assert.throws(
        () => restoreWorkflow(path.join(db2Dir, 'recovery'), destFile, g.generation),
        { code: 'WORKFLOW_BACKUP_MANIFEST_INVALID' },
      )
      assert.equal(fs.existsSync(destFile), false, 'failed restore must not publish destination DB')
    } finally {
      db2.close()
    }
    assert.ok(gen1.generation)
  } finally {
    db.close()
  }

  // Side B: WorkflowDatabase.pin() row reuse path when physical pin is missing or corrupted
  const sideBDir = path.join(fx.base, 'side-b')
  fs.mkdirSync(sideBDir, { mode: 0o700 })
  let lookupSource = source
  const dbB = new WorkflowDatabase(sideBDir, 'side-b', { create: true, mediaLookup: () => lookupSource })
  try {
    dbB.put('initial', payload)
    dbB.remove('initial')
    // Orphan row still exists in images table; delete physical pin to simulate reclaimed/missing pin!
    const pinB = path.join(sideBDir, 'media-pins', mediaSha)
    fs.unlinkSync(pinB)
    assert.equal(fs.existsSync(pinB), false)

    // Case 1: mediaLookup cannot find source -> refuse stale orphan reuse, fall back to inline chunks cleanly
    lookupSource = null
    const payload1 = 'case1:' + payload
    dbB.put('fallback-inline', payload1)
    assert.equal(dbB.read('fallback-inline').toString('utf8'), payload1)
    assert.equal(fs.existsSync(pinB), false)

    // Case 2: mediaLookup finds source -> re-pin safely and reuse row cleanly
    lookupSource = source
    const payload2 = 'case2:' + payload
    dbB.put('repinned', payload2)
    assert.equal(fs.existsSync(pinB), true)
    assert.equal(dbB.read('repinned').toString('utf8'), payload2)

    // Case 3: physical pin exists but has corrupted bytes -> fail closed!
    fs.writeFileSync(pinB, Buffer.alloc(6144, 0x58))
    assert.throws(() => dbB.put('corrupted-reuse', 'case3:' + payload), { code: 'WORKFLOW_STORAGE_PIN_CONTENT_CHANGED' })
  } finally {
    dbB.close()
  }
})

// ---------------------------------------------------------------------------
// Finding #4 [P1 #4]: Converter pre-migration backup snapshots SQLite via VACUUM INTO & excludes sidecars
// ---------------------------------------------------------------------------
test('P1 #4: convert.mjs pre-migration backup uses SQLite VACUUM INTO, excludes -wal/-shm/-journal, and preserves uncheckpointed WAL rows', t => {
  const fx = makeFixture(t)
  const binding = storageBinding(fx.storageRoot, fx.directory)
  fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })

  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  const reader = new DatabaseSync(db.file)
  try {
    db.put('base.txt', 'before-wal')
    // Hold an open reader transaction so the subsequent write stays uncheckpointed in -wal!
    reader.exec('BEGIN')
    reader.prepare('SELECT * FROM files').all()
    db.put('wal-only.txt', 'committed-in-wal-only')
    const walPath = db.file + '-wal'
    assert.equal(fs.existsSync(walPath), true)
    assert.ok(fs.statSync(walPath).size > 0, 'committed write must be in WAL')

    const backupDir = path.join(fx.base, 'convert-backups')
    const origReadFile = fs.readFileSync
    const rawSqliteReads = []
    const readSpy = t.mock.method(fs, 'readFileSync', (target, ...args) => {
      if (typeof target === 'string' && path.resolve(target) === db.file) {
        rawSqliteReads.push(target)
      }
      return origReadFile(target, ...args)
    })

    let res
    try {
      res = convertWorkflowInstance(fx.directory, {
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        backupDir,
        dryRun: false,
      })
    } finally {
      readSpy.mock.restore()
    }

    assert.equal(res.ok, true)
    assert.equal(res.changed, true)
    assert.ok(res.backup?.backupPath)
    assert.deepEqual(rawSqliteReads, [], 'convert backup MUST NOT raw readFileSync live workflow.sqlite')

    const backedUpDir = path.join(res.backup.backupPath, path.basename(fx.directory))
    const backedUpEntries = fs.readdirSync(backedUpDir)
    assert.equal(backedUpEntries.includes('workflow.sqlite'), true)
    assert.equal(backedUpEntries.some(name => /\.sqlite(?:-wal|-shm|-journal)$/i.test(name)), false, 'backup must exclude -wal/-shm/-journal sidecars')

    // Verify backup-manifest.json hash matches the VACUUM INTO snapshot bytes
    const manifestDoc = JSON.parse(fs.readFileSync(path.join(res.backup.backupPath, 'backup-manifest.json'), 'utf8'))
    const sqliteEntry = manifestDoc.entries.find(e => e.backupRelativePath.endsWith('/workflow.sqlite'))
    assert.ok(sqliteEntry)
    const snapBytes = fs.readFileSync(path.join(res.backup.backupPath, sqliteEntry.backupRelativePath))
    assert.equal(snapBytes.length, sqliteEntry.bytes)
    assert.equal(sha256(snapBytes), sqliteEntry.sha256)

    // Open backed-up snapshot standalone (no sidecars) and confirm integrity + WAL-only row present!
    const snapDb = new WorkflowDatabase(backedUpDir, binding, { readOnly: true, immutable: true })
    try {
      assert.equal(snapDb.q('PRAGMA integrity_check').get().integrity_check, 'ok')
      assert.equal(snapDb.read('base.txt').toString('utf8'), 'before-wal')
      assert.equal(snapDb.read('wal-only.txt').toString('utf8'), 'committed-in-wal-only')
    } finally {
      snapDb.close()
    }
  } finally {
    reader.close()
    db.close()
  }
})

// ---------------------------------------------------------------------------
// Finding #5 [P1 #5]: Failed exclusive blob write never publishes partial content at final key
// ---------------------------------------------------------------------------
test('P1 #5: failed exclusive POSIX blob write (ENOSPC mid-write, both linkSync and fallback) never publishes partial file at final key', t => {
  const fx = makeFixture(t)
  const blobs = createDshBlobStore({ directory: fx.directory })
  const payload = Buffer.from(JSON.stringify({ step: 1, payload: 'complete-content-value' }) + '\n')

  // Case A: Normal temp + linkSync path fails mid-write with ENOSPC
  const origWriteFile = fs.writeFileSync
  let failOnce = true
  const writeSpy = t.mock.method(fs, 'writeFileSync', (fdOrPath, data, ...rest) => {
    if (failOnce && typeof fdOrPath === 'number' && Buffer.isBuffer(data)) {
      failOnce = false
      // Simulate partial write before ENOSPC on the staged blob temp file (not outer .blobs-tx.lock metadata)
      origWriteFile(fdOrPath, Buffer.from(data).subarray(0, 5), ...rest)
      throw Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })
    }
    return origWriteFile(fdOrPath, data, ...rest)
  })
  try {
    assert.throws(
      () => blobs.writeBytes('proposals/p1.json', payload, { exclusive: true }),
      { code: 'ENOSPC' },
    )
  } finally {
    writeSpy.mock.restore()
  }
  assert.equal(blobs.exists('proposals/p1.json'), false, 'partial file MUST NOT exist at final key')
  assert.deepEqual(fs.readdirSync(path.join(fx.directory, 'proposals')), [], 'temp file MUST be cleaned up')

  // Retry succeeds cleanly with full bytes and nlink === 1
  blobs.writeBytes('proposals/p1.json', payload, { exclusive: true })
  assert.equal(Buffer.from(blobs.readBytes('proposals/p1.json')).equals(payload), true)
  assert.equal(fs.lstatSync(path.join(fx.directory, 'proposals', 'p1.json')).nlink, 1)
  // Second exclusive write properly fails with EEXIST without mutating existing content
  assert.throws(
    () => blobs.writeBytes('proposals/p1.json', Buffer.from('different'), { exclusive: true }),
    { code: 'EEXIST' },
  )
  assert.equal(Buffer.from(blobs.readBytes('proposals/p1.json')).equals(payload), true)

  // Case B: linkSync unsupported (ENOTSUP) fallback fails mid-write with ENOSPC -> unlinks partial target
  const origLink = fs.linkSync
  let writeCount = 0
  const linkSpy = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
  })
  const writeSpy2 = t.mock.method(fs, 'writeFileSync', (fdOrPath, data, ...rest) => {
    if (typeof fdOrPath === 'number') {
      writeCount++
      if (writeCount === 2) {
        // 1st write is temp file; 2nd write is direct fallback target
        origWriteFile(fdOrPath, Buffer.from(data).subarray(0, 4), ...rest)
        throw Object.assign(new Error('ENOSPC'), { code: 'ENOSPC' })
      }
    }
    return origWriteFile(fdOrPath, data, ...rest)
  })
  try {
    assert.throws(
      () => blobs.writeBytes('proposals/p2.json', payload, { exclusive: true }),
      { code: 'ENOSPC' },
    )
  } finally {
    linkSpy.mock.restore()
    writeSpy2.mock.restore()
  }
  assert.equal(blobs.exists('proposals/p2.json'), false, 'fallback ENOSPC must NOT leave partial file at final key')
  assert.deepEqual(
    fs.readdirSync(path.join(fx.directory, 'proposals')).filter(n => n.startsWith('.tmp-')),
    [],
    'fallback failure must clean up temp file',
  )
  blobs.writeBytes('proposals/p2.json', payload, { exclusive: true })
  assert.equal(Buffer.from(blobs.readBytes('proposals/p2.json')).equals(payload), true)
})

// ---------------------------------------------------------------------------
// Finding #6 [P1 #6]: Ledger compareAndSwapPrepared runs prepare ONLY after validation & rejects thenables
// ---------------------------------------------------------------------------
test('P1 #6: ledger compareAndSwapPrepared runs prepare strictly after validation and rejects async thenables in both files and sqlite modes', async t => {
  for (const mode of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-astra-r1-ledger-${mode}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: mode,
    })

    const order = []
    const sealDoc = (revision, value) => {
      const body = { revision, value }
      return { ...body, checksum: digest(body) }
    }
    const ledger = adapter.openLedger({
      validate(doc) {
        order.push('validate')
        if (!doc || typeof doc.value !== 'string' || doc.value === 'INVALID_DOC') {
          throw Object.assign(new Error('INVALID_DOC'), { code: 'INVALID_DOC' })
        }
        const { checksum, ...body } = doc
        if (checksum !== digest(body)) throw Object.assign(new Error('BAD_CHECKSUM'), { code: 'BAD_CHECKSUM' })
      },
      validateUpdate(before, after) {
        order.push('validateUpdate')
        if (after.revision !== (before?.revision ?? 0) + 1) {
          throw Object.assign(new Error('BAD_REV'), { code: 'BAD_REV' })
        }
        if (after.value === 'INVALID_TRANSITION') {
          throw Object.assign(new Error('INVALID_TRANSITION'), { code: 'INVALID_TRANSITION' })
        }
      },
    })
    try {
      // 1. Candidate failing `validate` MUST NOT invoke `prepare`
      let prepareCalls = 0
      assert.throws(
        () => ledger.compareAndSwapPrepared(0, () => sealDoc(1, 'INVALID_DOC'), () => { prepareCalls++ }),
        { code: 'INVALID_DOC' },
      )
      assert.equal(prepareCalls, 0, `${mode}: prepare must not run when validate fails`)
      assert.equal(ledger.read(), null)

      // 2. Candidate failing `validateUpdate` MUST NOT invoke `prepare`
      assert.throws(
        () => ledger.compareAndSwapPrepared(0, () => sealDoc(1, 'INVALID_TRANSITION'), () => { prepareCalls++ }),
        { code: 'INVALID_TRANSITION' },
      )
      assert.equal(prepareCalls, 0, `${mode}: prepare must not run when validateUpdate fails`)
      assert.equal(ledger.read(), null)

      // 3. `prepare` returning a Promise / thenable MUST fail with ASYNC_STORE_COMMIT_PREPARATION and not commit or leave PREPARED witness!
      assert.throws(
        () => ledger.compareAndSwapPrepared(0, () => sealDoc(1, 'async-attempt'), () => Promise.resolve('nope')),
        { code: 'ASYNC_STORE_COMMIT_PREPARATION' },
      )
      assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED', `${mode}: rejected async prepare must not leave PREPARED witness`)
      assert.equal(ledger.read(), null)

      // Also custom thenable object (not instanceof Promise)
      assert.throws(
        () => ledger.compareAndSwapPrepared(0, () => sealDoc(1, 'thenable-attempt'), () => ({ then() {} })),
        { code: 'ASYNC_STORE_COMMIT_PREPARATION' },
      )
      assert.equal(ledger.read(), null)

      // 4. Valid synchronous `prepare` runs strictly AFTER validate and validateUpdate, receives isolated copies
      order.length = 0
      const committed = ledger.compareAndSwapPrepared(
        0,
        () => {
          order.push('update')
          return sealDoc(1, 'good-v1')
        },
        (prev, next) => {
          order.push('prepare')
          assert.equal(prev, null)
          assert.equal(next.value, 'good-v1')
          // Mutating prepare's copy must NOT affect committed document
          next.value = 'mutated-in-prepare'
        },
      )
      assert.deepEqual(order, ['update', 'validate', 'validateUpdate', 'prepare'], `${mode}: exact call order`)
      assert.equal(committed.value, 'good-v1')
      assert.equal(ledger.read().value, 'good-v1')
      assert.equal(ledger.inspect().presence.state, 'READY')

      // 5. Stale expectedRevision MUST NOT invoke `prepare`
      let stalePrepareCalls = 0
      assert.throws(
        () => ledger.compareAndSwapPrepared(0, () => sealDoc(2, 'stale'), () => { stalePrepareCalls++ }),
        { code: 'CAS_CONFLICT' },
      )
      assert.equal(stalePrepareCalls, 0)
    } finally {
      ledger.close()
      await adapter.close()
    }
  }

  // Also test TrackedGraphStore directly when raw lacks compareAndSwapPrepared
  const fxDirect = makeFixture(t, 'dsh-astra-r1-tracked-')
  const store = new TrackedGraphStore({
    projectRoot: fxDirect.storageRoot,
    directory: fxDirect.directory,
    fileName: 'dynamic-context.json',
    validator(doc) {
      if (doc.value === 'BAD') throw Object.assign(new Error('BAD'), { code: 'BAD' })
    },
    updateValidator(before, after) {
      if (after.revision !== (before?.revision ?? 0) + 1) throw Object.assign(new Error('REV'), { code: 'REV' })
    },
  })
  let directPrepare = 0
  const mk = (revision, value) => {
    const body = { revision, value }
    return { ...body, checksum: digest(body) }
  }
  assert.throws(() => store.compareAndSwapPrepared(0, () => mk(1, 'BAD'), () => { directPrepare++ }), { code: 'BAD' })
  assert.equal(directPrepare, 0)
  assert.throws(
    () => store.compareAndSwapPrepared(0, () => mk(1, 'OK'), () => Promise.resolve()),
    { code: 'ASYNC_STORE_COMMIT_PREPARATION' },
  )
  assert.equal(store.inspect().presence.state, 'NEVER_CREATED')
})

// ---------------------------------------------------------------------------
// Finding #7 [P2 #12]: Read-only inspection does NOT infer immutable=1 from absent sidecars
// ---------------------------------------------------------------------------
test('P2 #12: read-only WorkflowDatabase keeps SQLite locking/change detection when sidecars are absent and uses immutable=1 only on explicit opt-in', t => {
  const fx = makeFixture(t)
  const binding = 'ro-live-locking'

  // Create WAL-mode DB and close cleanly so NO -wal/-shm/-journal exist
  const init = new WorkflowDatabase(fx.directory, binding, { create: true })
  init.put('k1', 'v1')
  init.close()
  assert.equal(fs.existsSync(path.join(fx.directory, 'workflow.sqlite-wal')), false)
  assert.equal(fs.existsSync(path.join(fx.directory, 'workflow.sqlite-shm')), false)

  // Open read-only while NO sidecars exist
  const ro = new WorkflowDatabase(fx.directory, binding, { readOnly: true })
  try {
    assert.equal(ro.read('k1').toString('utf8'), 'v1')

    // Start a concurrent writer AFTER ro opened and commit a new key!
    // If ro had wrongly used immutable=1, ro would disable change detection and NEVER see k2!
    const rw = new WorkflowDatabase(fx.directory, binding)
    try {
      rw.put('k2', 'v2-live-visible')
      assert.equal(ro.read('k2').toString('utf8'), 'v2-live-visible', 'read-only handle must observe live WAL commits')
    } finally {
      rw.close()
    }
  } finally {
    ro.close()
  }

  // Verify EACCES, EPERM, and EROFS NEVER infer immutable=1 automatically;
  // only explicit { immutable: true } opts into immutable=1 on owned frozen snapshots.
  const roDir = path.join(fx.base, 'ro-media')
  fs.mkdirSync(roDir, { mode: 0o700 })
  const initRo = new WorkflowDatabase(roDir, 'ro-media-binding', { create: true })
  initRo.put('frozen', 'readonly-value')
  initRo.close()
  assert.equal(fs.existsSync(path.join(roDir, 'workflow.sqlite-wal')), false)

  const roFile = path.join(roDir, 'workflow.sqlite')
  fs.chmodSync(roFile, 0o400)
  fs.chmodSync(roDir, 0o500)
  try {
    // EACCES alone must NOT fall back to immutable=1 because another user/process could still write.
    if (process.platform !== 'win32' && process.getuid?.() !== 0) {
      assert.throws(
        () => new WorkflowDatabase(roDir, 'ro-media-binding', { readOnly: true }),
        err => [8, 14].includes(Number.isInteger(err?.errcode) ? err.errcode & 255 : null),
        'EACCES must NOT silently fall back to immutable=1',
      )
    }

    // EROFS also must NOT fall back to immutable=1 (a read-only bind mount can still have a writable peer).
    const origAccessSync = fs.accessSync
    const accessSpy = t.mock.method(fs, 'accessSync', (target, mode) => {
      if (path.resolve(String(target)) === roDir && mode === fs.constants.W_OK) {
        throw Object.assign(new Error('EROFS: read-only file system'), { code: 'EROFS' })
      }
      return origAccessSync(target, mode)
    })
    try {
      if (process.platform !== 'win32' && process.getuid?.() !== 0) {
        assert.throws(
          () => new WorkflowDatabase(roDir, 'ro-media-binding', { readOnly: true }),
          err => [8, 14].includes(Number.isInteger(err?.errcode) ? err.errcode & 255 : null),
          'EROFS must NOT silently fall back to immutable=1',
        )
      }
    } finally {
      accessSpy.mock.restore()
    }

    // Explicit immutable: true continues to work on owned frozen snapshots.
    const explicitImm = new WorkflowDatabase(roDir, 'ro-media-binding', { readOnly: true, immutable: true })
    try {
      assert.equal(explicitImm.read('frozen').toString('utf8'), 'readonly-value')
    } finally {
      explicitImm.close()
    }
  } finally {
    fs.chmodSync(roDir, 0o700)
    fs.chmodSync(roFile, 0o600)
  }
})

// ---------------------------------------------------------------------------
// Finding #8 [P2 #23]: ZIP verification rejects incompatible file/dir prefix collisions
// ---------------------------------------------------------------------------
test('P2 #23: zipInventoryBuffer and zipInventoryFile reject file/directory prefix collisions in every order', async t => {
  const fx = makeFixture(t)

  const collidingArchives = [
    ['file then child file', [{ name: 'docs', data: 'file' }, { name: 'docs/index.txt', data: 'nested' }]],
    ['child file then file', [{ name: 'docs/index.txt', data: 'nested' }, { name: 'docs', data: 'file' }]],
    ['file then dir', [{ name: 'docs', data: 'file' }, { name: 'docs/' }]],
    ['dir then file', [{ name: 'docs/' }, { name: 'docs', data: 'file' }]],
    ['nested file then deeper child', [{ name: 'a/b', data: 'f' }, { name: 'a/b/c/d.txt', data: 'g' }]],
    ['deeper dir then ancestor file', [{ name: 'a/b/c/' }, { name: 'a/b', data: 'f' }]],
    ['unnormalized double slash', [{ name: 'docs//index.txt', data: 'x' }]],
  ]

  for (const [label, specs] of collidingArchives) {
    const zip = buildZip(specs)
    await assert.rejects(
      zipInventoryBuffer(zip),
      err => err.code === 'DELIVERY_EVIDENCE_INVALID',
      `zipInventoryBuffer must reject: ${label}`,
    )
    const zipPath = path.join(fx.base, `${label.replace(/[^a-z0-9]/gi, '_')}.zip`)
    fs.writeFileSync(zipPath, zip)
    const fd = fs.openSync(zipPath, 'r')
    try {
      await assert.rejects(
        zipInventoryFile(fd, zip.length),
        err => err.code === 'DELIVERY_EVIDENCE_INVALID',
        `zipInventoryFile must reject: ${label}`,
      )
    } finally {
      fs.closeSync(fd)
    }
  }

  // Valid non-colliding hierarchies MUST still succeed in both orders
  const validArchives = [
    [{ name: 'docs/' }, { name: 'docs/index.txt', data: 'ok' }],
    [{ name: 'docs/index.txt', data: 'ok' }, { name: 'docs/' }],
    [{ name: 'a/b', data: 'f' }, { name: 'a/b-other/c.txt', data: 'g' }],
  ]
  for (let i = 0; i < validArchives.length; i++) {
    const zip = buildZip(validArchives[i])
    const bufEntries = await zipInventoryBuffer(zip)
    assert.equal(bufEntries.length, validArchives[i].length)
    const zipPath = path.join(fx.base, `valid-${i}.zip`)
    fs.writeFileSync(zipPath, zip)
    const fd = fs.openSync(zipPath, 'r')
    try {
      const fileEntries = await zipInventoryFile(fd, zip.length)
      assert.deepEqual(fileEntries, bufEntries)
    } finally {
      fs.closeSync(fd)
    }
  }
})

// ---------------------------------------------------------------------------
// Finding #9 [P2 #24]: SQLite blob-store.readRange starting at/beyond EOF returns empty Uint8Array
// ---------------------------------------------------------------------------
test('P2 #24: blob-store.readRange returns empty Uint8Array at or beyond EOF in both sqlite and files modes', async t => {
  for (const mode of ['sqlite', 'files']) {
    const fx = makeFixture(t, `dsh-astra-r1-range-${mode}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: mode,
    })
    try {
      adapter.blobs.writeBytes('sample.txt', Buffer.from('hello'))
      adapter.blobs.writeBytes('empty.txt', Buffer.alloc(0))

      for (const [key, start, end] of [
        ['sample.txt', 5, undefined],
        ['sample.txt', 5, 10],
        ['sample.txt', 10, undefined],
        ['sample.txt', 100, 200],
        ['sample.txt', 2, 2],
        ['sample.txt', 4, 1],
        ['sample.txt', Infinity, undefined],
        ['empty.txt', 0, undefined],
        ['empty.txt', 5, 10],
      ]) {
        const out = adapter.blobs.readRange(key, start, end)
        assert.equal(out instanceof Uint8Array, true, `${mode}: must return Uint8Array`)
        assert.equal(out.byteLength, 0, `${mode}: ${key}[${start}..${end}] must be empty`)
      }

      assert.equal(Buffer.from(adapter.blobs.readRange('sample.txt', 1, 4)).toString('utf8'), 'ell')
      assert.equal(Buffer.from(adapter.blobs.readRange('sample.txt', 0, 999)).toString('utf8'), 'hello')
      assert.throws(() => adapter.blobs.readRange('missing.txt', 10), { code: 'ENOENT' })
    } finally {
      await adapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// Finding #10 [P2 #25]: Rejecting a directory as a blob never double-closes the fd
// ---------------------------------------------------------------------------
test('P2 #25: rejecting a directory as a blob closes the opened file descriptor exactly once (no double-close / EBADF)', t => {
  const fx = makeFixture(t)
  const blobs = createDshBlobStore({ directory: fx.directory })
  const dirKey = 'nested-dir'
  const dirPath = path.join(fx.directory, dirKey)
  fs.mkdirSync(dirPath, { mode: 0o700 })

  const origOpen = fs.openSync
  const origClose = fs.closeSync
  const openRecords = []
  const activeByFd = new Map()

  const openSpy = t.mock.method(fs, 'openSync', (target, ...args) => {
    const fd = origOpen(target, ...args)
    if (typeof target === 'string' && path.resolve(target) === dirPath) {
      const rec = { fd, closes: 0 }
      openRecords.push(rec)
      activeByFd.set(fd, rec)
    }
    return fd
  })
  const closeSpy = t.mock.method(fs, 'closeSync', fd => {
    const rec = activeByFd.get(fd)
    if (rec) {
      rec.closes++
      assert.equal(rec.closes, 1, `fd ${fd} must never be closed more than once`)
    }
    return origClose(fd)
  })

  try {
    assert.throws(() => blobs.readBytes(dirKey), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    assert.throws(() => blobs.readRange(dirKey, 0, 8), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  } finally {
    openSpy.mock.restore()
    closeSpy.mock.restore()
  }

  if (process.platform !== 'win32') assert.equal(openRecords.length, 2, 'both readBytes and readRange opened the directory fd')
  for (const rec of openRecords) {
    assert.equal(rec.closes, 1, `fd ${rec.fd} must be closed exactly once, saw ${rec.closes}`)
  }
})

// ---------------------------------------------------------------------------
// Finding #11 [P2 #26]: Valid blob names starting with `..` (e.g. `..notes`) pass containment
// ---------------------------------------------------------------------------
test('P2 #26: valid blob names starting with two dots (..notes, ..notes/child.txt) succeed while true traversal still fails', async t => {
  for (const mode of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-astra-r1-dotdot-${mode}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: mode,
    })
    try {
      const blobs = adapter.blobs
      const b1 = Buffer.from('two-dot-file')
      const b2 = Buffer.from('inside-two-dot-dir')

      const ref1 = blobs.writeBytes('..notes', b1)
      assert.equal(blobs.exists('..notes'), true)
      assert.equal(blobs.stat('..notes')?.size, b1.length)
      assert.equal(blobs.readText('..notes'), 'two-dot-file')
      assert.equal(Buffer.from(blobs.readRange('..notes', 4, 7)).toString('utf8'), 'dot')
      assert.equal(blobs.refFor('..notes'), path.join(fx.directory, '..notes'))
      assert.equal(blobs.keyFromRef(ref1.ref), '..notes')
      assert.equal(blobs.keyFromRef('..notes'), '..notes')
      assert.ok(blobs.list('').includes('..notes'))
      assert.equal(blobs.usageBytes('..notes'), b1.length)
      blobs.delete('..notes')
      assert.equal(blobs.exists('..notes'), false)

      // Directory component starting with `..`
      const ref2 = blobs.writeBytes('..notes-dir/item.txt', b2)
      assert.equal(blobs.exists('..notes-dir'), true)
      assert.equal(blobs.exists('..notes-dir/item.txt'), true)
      assert.equal(blobs.readText('..notes-dir/item.txt'), 'inside-two-dot-dir')
      assert.equal(blobs.keyFromRef(ref2.ref), '..notes-dir/item.txt')
      assert.deepEqual(blobs.list('..notes-dir'), ['item.txt'])
      assert.equal(blobs.usageBytes('..notes-dir'), b2.length)

      // True parent directory traversal MUST STILL fail closed!
      for (const bad of ['..', '../escape.txt', 'a/../../escape.txt']) {
        assert.throws(() => blobs.writeBytes(bad, b1), { code: 'BLOB_KEY_ESCAPE' })
        assert.throws(() => blobs.readBytes(bad), { code: 'BLOB_KEY_ESCAPE' })
        assert.equal(blobs.keyFromRef(bad), null)
      }
      assert.equal(blobs.keyFromRef(path.join(fx.directory, '..', 'outside.txt')), null)
    } finally {
      await adapter.close()
    }
  }
})
