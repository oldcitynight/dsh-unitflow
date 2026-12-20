// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { crc32 } from 'node:zlib'
import { DatabaseSync } from 'node:sqlite'
import { digest } from 'unitflow-core/graph'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createDshBlobStore } from '../adapter/blob-store.mjs'
import { TrackedGraphStore } from '../graph-presence.mjs'
import { FileGraphStore } from '../platform/store.mjs'
import { WorkflowDatabase, openReadOnlySqlite, sha256 } from '../workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../workflow-backup.mjs'
import {
  hasStored,
  isReservedPhysicalStorageKey,
  namesStored,
  openWorkflowStorage,
  readStored,
  statStored,
  storedEntry,
  unlinkStored,
  workflowLocation,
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


function makeFixture(t, prefix = 'dsh-astra-r2-storage-') {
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
    local.writeUInt16LE(0, 8)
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

function packageRawSnapshotAsLegacyV1Backup(recoveryDir, sqliteFile, declaredPins) {
  fs.mkdirSync(recoveryDir, { recursive: true, mode: 0o700 })
  const raw = fs.readFileSync(sqliteFile)
  const partName = 'part-' + randomUUID()
  const partPath = path.join(recoveryDir, partName)
  const groupBytes = 64 * 1024
  const objects = {}
  const groups = []
  let offset = 0
  const fd = fs.openSync(partPath, 'wx', 0o600)
  try {
    for (let pos = 0; pos < raw.length; pos += groupBytes) {
      const slice = raw.subarray(pos, Math.min(raw.length, pos + groupBytes))
      const key = sha256(slice)
      groups.push(key)
      if (!objects[key]) {
        fs.writeFileSync(fd, slice)
        objects[key] = { part: partName, at: offset, n: slice.length, codec: 0 }
        offset += slice.length
      }
    }
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  const genId = randomUUID()
  const content = {
    version: 1,
    generations: [{ id: genId, sha: sha256(raw), bytes: raw.length, groups, pins: declaredPins }],
    objects,
  }
  fs.writeFileSync(
    path.join(recoveryDir, 'manifest.json'),
    JSON.stringify({ content, checksum: sha256(JSON.stringify(content)) }),
    { mode: 0o600 },
  )
  return genId
}

// ---------------------------------------------------------------------------
// 1. [R2 P1 #2] Exclusive blob write fallback when hard links unavailable
// ---------------------------------------------------------------------------
test('R2 P1 #2: exclusive blob write under linkSync ENOTSUP/EXDEV/EPERM never opens final key for direct write and never exposes partial bytes', t => {
  const fx = makeFixture(t)
  const blobs = createDshBlobStore({ directory: fx.directory })
  const payload = Buffer.from('partial-write-test')

  for (const errCode of ['ENOTSUP', 'EXDEV', 'EPERM']) {
    const key = `atomic/${errCode.toLowerCase()}.txt`
    const fullPath = path.join(fx.directory, 'atomic', `${errCode.toLowerCase()}.txt`)
    const origOpen = fs.openSync
    const origWrite = fs.writeFileSync
    const observations = []
    let openedTargetForWrite = false
    let replacedTargetViaRenameSync = false

    const origLink = fs.linkSync
    const linkSpy = t.mock.method(fs, 'linkSync', (src, dst) => {
      if (errCode !== 'EXDEV' || path.resolve(String(dst)) === fullPath) {
        throw Object.assign(new Error(errCode), { code: errCode })
      }
      return origLink(src, dst)
    })
    const openSpy = t.mock.method(fs, 'openSync', (target, flags, ...rest) => {
      if (typeof target === 'string' && path.resolve(target) === fullPath) {
        const numericFlags = typeof flags === 'number' ? flags : 0
        const isWriteFlag = (typeof flags === 'string' && /[wa+]/.test(flags))
          || Boolean(numericFlags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT))
        if (isWriteFlag) openedTargetForWrite = true
      }
      return origOpen(target, flags, ...rest)
    })
    const writeSpy = t.mock.method(fs, 'writeFileSync', (fdOrPath, data, ...rest) => {
      // Simulate an intervening reader inspecting fullPath right in the middle of writes
      try {
        observations.push(fs.readFileSync(fullPath, 'utf8'))
      } catch (err) {
        observations.push(err.code)
      }
      return origWrite(fdOrPath, data, ...rest)
    })
    const origRename = fs.renameSync
    const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
      if (path.resolve(String(to)) === fullPath) replacedTargetViaRenameSync = true
      return origRename(from, to)
    })

    try {
      blobs.writeBytes(key, payload, { exclusive: true })
      observations.push(fs.readFileSync(fullPath, 'utf8'))
    } finally {
      linkSpy.mock.restore()
      openSpy.mock.restore()
      writeSpy.mock.restore()
      renameSpy.mock.restore()
    }

    assert.equal(openedTargetForWrite, false, `${errCode}: must NEVER open fullPath directly for writing`)
    assert.equal(replacedTargetViaRenameSync, false, `${errCode}: exclusive write must NEVER use replace-existing fs.renameSync`)
    assert.ok(observations.length >= 2)
    // Every observation before kernel-atomic publish MUST be ENOENT; after publish MUST be full complete payload!
    for (const seen of observations) {
      assert.ok(seen === 'ENOENT' || seen === 'partial-write-test', `${errCode}: reader must NEVER see partial bytes, got ${JSON.stringify(seen)}`)
    }
    assert.equal(observations.at(-1), 'partial-write-test')
    assert.equal(blobs.readText(key), 'partial-write-test')

    // Second exclusive write under ENOTSUP must still reject with EEXIST without modifying content
    const origLink2 = fs.linkSync
    const linkSpy2 = t.mock.method(fs, 'linkSync', (src, dst) => {
      if (errCode !== 'EXDEV' || path.resolve(String(dst)) === fullPath) {
        throw Object.assign(new Error(errCode), { code: errCode })
      }
      return origLink2(src, dst)
    })
    try {
      assert.throws(
        () => blobs.writeBytes(key, Buffer.from('overwrite-attempt'), { exclusive: true }),
        { code: 'EEXIST' },
      )
    } finally {
      linkSpy2.mock.restore()
    }
    assert.equal(blobs.readText(key), 'partial-write-test')
  }

  // No leftover temp or active lease owner sentinel files remain; persistent zero-byte
  // flock guard files are reserved and hidden from logical listing.
  const left = fs.readdirSync(path.join(fx.directory, 'atomic'))
  assert.equal(left.some(n => n.startsWith('.tmp-') || n.includes('.owner')), false)
  for (const name of left.filter(n => n.startsWith('.exclusive-publish'))) {
    assert.equal(fs.lstatSync(path.join(fx.directory, 'atomic', name)).size, 0)
  }
  assert.deepEqual(blobs.list('atomic'), ['enotsup.txt', 'eperm.txt', 'exdev.txt'])
  assert.equal(isReservedPhysicalStorageKey('.exclusive-publish-deadbeef.lock'), true)
  assert.equal(isReservedPhysicalStorageKey('sub/.exclusive-publish.lock'), true)
})

// ---------------------------------------------------------------------------
// 2. [R2 P1 #3] Duplicate document write verifies/repairs missing media pin or re-materializes inline
// ---------------------------------------------------------------------------
test('R2 P1 #3: duplicate document write verifies/repairs missing pin via mediaLookup, falls back inline when source absent, and rejects corrupted pins', t => {
  const fx = makeFixture(t)
  const pngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
  const media = Buffer.concat([pngHeader, Buffer.alloc(6136, 0x51)])
  const mediaSha = sha256(media)
  const source = path.join(fx.base, 'source-image.bin')
  fs.writeFileSync(source, media)
  const payload = 'data:image/png;base64,' + media.toString('base64')
  const pinPath = path.join(fx.directory, 'media-pins', mediaSha)

  let lookupSource = source
  const db = new WorkflowDatabase(fx.directory, 'dup-pin-repair', {
    create: true,
    mediaLookup: () => lookupSource,
  })
  try {
    // Case A: Pin removed while source media still available -> duplicate put repairs pin!
    db.put('orig-key', payload)
    assert.equal(fs.existsSync(pinPath), true)
    fs.unlinkSync(pinPath)
    assert.equal(fs.existsSync(pinPath), false)

    db.put('dup-key', payload)
    assert.equal(fs.existsSync(pinPath), true, 'duplicate put must repair missing pin when source media exists')
    assert.equal(db.read('dup-key').toString('utf8'), payload)
    assert.equal(db.read('orig-key').toString('utf8'), payload)

    // Rollback after pin repair must clean up the freshly repaired pin under write lock
    fs.unlinkSync(pinPath)
    assert.throws(() => {
      db.transaction(() => {
        db.put('aborted-dup', payload)
        assert.equal(fs.existsSync(pinPath), true)
        throw Object.assign(new Error('ABORT_REPAIR'), { code: 'ABORT_REPAIR' })
      })
    }, { code: 'ABORT_REPAIR' })
    assert.equal(fs.existsSync(pinPath), false, 'aborted pin repair must be unlinked on rollback')

    // Case B: Pin removed AND source media is ALSO unavailable -> duplicate put re-materializes inline!
    lookupSource = null
    db.put('inline-dup-key', payload)
    assert.equal(fs.existsSync(pinPath), false)
    assert.equal(db.read('inline-dup-key').toString('utf8'), payload)
    assert.equal(db.read('orig-key').toString('utf8'), payload)

    // Case C: Nested child document (`request-*.json` -> `payload.messages[0]`) with missing pin -> duplicate put repairs/re-materializes cleanly!
    lookupSource = source
    const nestedDoc = JSON.stringify({
      payload: {
        messages: [
          {
            role: 'user',
            content: [
              { type: 'text', text: 'x'.repeat(200) },
              { type: 'image', source: { type: 'base64', media_type: 'image/png', data: media.toString('base64') } },
            ],
          },
        ],
      },
    })
    db.put('requests/request-1.json', nestedDoc)
    assert.ok(db.q('SELECT count(*) AS n FROM nested').get().n > 0, 'request doc must create a nested child document')
    assert.equal(fs.existsSync(pinPath), true)
    fs.unlinkSync(pinPath)
    lookupSource = null
    db.put('requests/request-2.json', nestedDoc)
    assert.equal(db.read('requests/request-2.json').toString('utf8'), nestedDoc)
    assert.equal(db.read('requests/request-1.json').toString('utf8'), nestedDoc)

    // Case D: Physical pin exists but bytes are corrupted -> duplicate put fails closed!
    lookupSource = source
    const payloadD = 'corrupt-case:' + payload
    db.put('corrupt-orig', payloadD)
    assert.equal(fs.existsSync(pinPath), true)
    fs.writeFileSync(pinPath, Buffer.alloc(media.length, 0x99))
    assert.throws(() => db.put('corrupt-dup', payloadD), { code: 'WORKFLOW_STORAGE_PIN_CONTENT_CHANGED' })
  } finally {
    db.close()
  }
})

// ---------------------------------------------------------------------------
// 3. [R2 P1 #4] Restore recoverable older v1 snapshot containing unreachable orphan images row
// ---------------------------------------------------------------------------
test('R2 P1 #4: restoreWorkflow recovers legacy v1 snapshots with unreachable orphan images rows and prunes them before publication', t => {
  const fx = makeFixture(t)
  const binding = 'legacy-orphan-restore'

  // Case A: Legacy v1 snapshot with ONLY unreachable orphan `images` row (layout_images empty, manifest pins=[])
  const legacySrcDir = path.join(fx.base, 'legacy-src')
  fs.mkdirSync(legacySrcDir, { mode: 0o700 })
  const media = Buffer.alloc(6144, 0x61)
  const mediaSha = sha256(media)
  const mediaSource = path.join(fx.base, 'legacy-img.bin')
  fs.writeFileSync(mediaSource, media)
  const payload = 'data:image/png;base64,' + media.toString('base64')

  const legacyDb = new WorkflowDatabase(legacySrcDir, binding, { create: true, mediaLookup: () => mediaSource })
  const snapFile = path.join(fx.base, 'legacy-v1-snapshot.sqlite')
  try {
    legacyDb.put('temp-img', payload)
    legacyDb.put('keep.txt', 'preserved-legacy-record')
    legacyDb.remove('temp-img')
    // Live DB now has 1 unreachable orphan row in `images` and 0 rows in `layout_images`!
    assert.equal(legacyDb.q('SELECT count(*) AS n FROM images').get().n, 1)
    assert.equal(legacyDb.q('SELECT count(*) AS n FROM layout_images').get().n, 0)
    legacyDb.q('VACUUM INTO ?').run(snapFile)
  } finally {
    legacyDb.close()
  }

  const recoveryDir = path.join(fx.base, 'legacy-recovery')
  const genId = packageRawSnapshotAsLegacyV1Backup(recoveryDir, snapFile, [])

  const destDir = path.join(fx.base, 'restored-legacy')
  fs.mkdirSync(destDir, { mode: 0o700 })
  const destDbFile = path.join(destDir, 'workflow.sqlite')

  // Must SUCCEED without media-pins/<mediaSha> present, and prune the orphan row!
  const restoredGen = restoreWorkflow(recoveryDir, destDbFile, genId)
  assert.equal(restoredGen, genId)
  assert.equal(fs.existsSync(destDbFile + '-wal'), false)
  assert.equal(fs.existsSync(destDbFile + '-shm'), false)
  assert.equal(fs.existsSync(destDbFile + '-journal'), false)

  const opened = new WorkflowDatabase(destDir, binding)
  try {
    assert.equal(opened.q('PRAGMA integrity_check').get().integrity_check, 'ok')
    assert.deepEqual(opened.q('PRAGMA foreign_key_check').all(), [])
    assert.equal(opened.q('SELECT count(*) AS n FROM images').get().n, 0, 'orphan images row must be pruned')
    assert.equal(opened.read('keep.txt').toString('utf8'), 'preserved-legacy-record')
  } finally {
    opened.close()
  }

  // Case B: Mixed legacy v1 snapshot (1 reachable image + 1 unreachable orphan image)
  const mixedSrcDir = path.join(fx.base, 'mixed-src')
  fs.mkdirSync(mixedSrcDir, { mode: 0o700 })
  const media2 = Buffer.alloc(6144, 0x62)
  const media2Sha = sha256(media2)
  const media2Source = path.join(fx.base, 'legacy-img-2.bin')
  fs.writeFileSync(media2Source, media2)
  const payload2 = 'data:image/png;base64,' + media2.toString('base64')

  const mixedDb = new WorkflowDatabase(mixedSrcDir, binding, {
    create: true,
    mediaLookup: sha => (sha === mediaSha ? mediaSource : sha === media2Sha ? media2Source : null),
  })
  const mixedSnapFile = path.join(fx.base, 'mixed-v1-snapshot.sqlite')
  try {
    mixedDb.put('orphan-doc', payload)
    mixedDb.put('live-img-doc', payload2)
    mixedDb.remove('orphan-doc')
    assert.equal(mixedDb.q('SELECT count(*) AS n FROM images').get().n, 2)
    assert.equal(mixedDb.q('SELECT count(*) AS n FROM layout_images').get().n, 1)
    mixedDb.q('VACUUM INTO ?').run(mixedSnapFile)
  } finally {
    mixedDb.close()
  }

  const mixedRecovery = path.join(fx.base, 'mixed-recovery')
  const mixedGenId = packageRawSnapshotAsLegacyV1Backup(mixedRecovery, mixedSnapFile, [media2Sha])
  const mixedDestDir = path.join(fx.base, 'restored-mixed')
  fs.mkdirSync(path.join(mixedDestDir, 'media-pins'), { recursive: true, mode: 0o700 })
  // Only the reachable pin exists in destination media-pins/
  fs.copyFileSync(media2Source, path.join(mixedDestDir, 'media-pins', media2Sha))

  restoreWorkflow(mixedRecovery, path.join(mixedDestDir, 'workflow.sqlite'), mixedGenId)
  const openedMixed = new WorkflowDatabase(mixedDestDir, binding)
  try {
    assert.equal(openedMixed.q('SELECT count(*) AS n FROM images').get().n, 1)
    assert.equal(openedMixed.q('SELECT sha FROM images').get().sha, media2Sha)
    assert.equal(openedMixed.read('live-img-doc').toString('utf8'), payload2)
  } finally {
    openedMixed.close()
  }

  // Case C: Tampered manifest omitting a REACHABLE image must still fail closed!
  const tamperedRecovery = path.join(fx.base, 'tampered-recovery')
  const tamperedGenId = packageRawSnapshotAsLegacyV1Backup(tamperedRecovery, mixedSnapFile, [])
  const tamperedDestDir = path.join(fx.base, 'tampered-dest')
  fs.mkdirSync(tamperedDestDir, { mode: 0o700 })
  const tamperedDestFile = path.join(tamperedDestDir, 'workflow.sqlite')
  assert.throws(
    () => restoreWorkflow(tamperedRecovery, tamperedDestFile, tamperedGenId),
    { code: 'WORKFLOW_BACKUP_MANIFEST_INVALID' },
  )
  assert.equal(fs.existsSync(tamperedDestFile), false)
})

// ---------------------------------------------------------------------------
// 4. [R2 P1 #5] Files-mode graph CAS stays atomic with witness finalization and idempotent against concurrent inspect()
// ---------------------------------------------------------------------------
test('R2 P1 #5: files-mode TrackedGraphStore holds graph lease through witness finalization and does not throw CAS_CONFLICT when inspect() reconciles PREPARED witness', t => {
  const fx = makeFixture(t)
  const { validate, validateUpdate } = makeSimpleValidators()
  const store = new TrackedGraphStore({
    projectRoot: fx.storageRoot,
    directory: fx.directory,
    fileName: 'dynamic-context.json',
    validator: validate,
    updateValidator: validateUpdate,
  })
  const competingRaw = new FileGraphStore({
    projectRoot: fx.storageRoot,
    directory: fx.directory,
    fileName: 'dynamic-context.json',
    validator: validate,
    updateValidator: validateUpdate,
  })

  const origRename = fs.renameSync
  let inspectedDuringCommit = false
  let inspectedState = null
  let competingBlocked = false

  const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (!inspectedDuringCommit && path.resolve(String(to)) === store.file) {
      inspectedDuringCommit = true
      // 1. Graph lease MUST STILL be held right after graph file rename (blocking competing writers!)
      assert.throws(
        () => competingRaw.compareAndSwap(1, () => sealGraphDoc(2, 'competing')),
        err => err.code === 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
        'graph lease must remain held through witness finalization',
      )
      competingBlocked = true
      // 2. Concurrent reader calling inspect() reconciles PREPARED -> COMMITTED (READY)
      const obs = store.inspect()
      inspectedState = obs.presence.state
    }
    return res
  })

  let committed
  try {
    committed = store.compareAndSwap(0, () => sealGraphDoc(1, 'rev-1'))
  } finally {
    renameSpy.mock.restore()
  }

  assert.equal(inspectedDuringCommit, true)
  assert.equal(competingBlocked, true)
  assert.equal(inspectedState, 'READY')
  assert.equal(committed.revision, 1)
  assert.equal(committed.value, 'rev-1')
  assert.equal(store.inspect().presence.state, 'READY')
  assert.equal(store.read().value, 'rev-1')

  // Subsequent CAS continues cleanly to revision 2
  const rev2 = store.compareAndSwap(1, () => sealGraphDoc(2, 'rev-2'))
  assert.equal(rev2.revision, 2)
  assert.equal(store.read().value, 'rev-2')
})

// ---------------------------------------------------------------------------
// 5. [R2 P1 #6] backupAtBoundary() captures commits written by another process
// ---------------------------------------------------------------------------
test('R2 P1 #6: backupAtBoundary() detects and captures commits made by another OS process even when local generation is unchanged', async t => {
  const fx = makeFixture(t)
  const storageA = openWorkflowStorage({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    assert.equal(storageA.db.generation, 0)
    // Empty DB -> no-op
    assert.equal(await storageA.backupAtBoundary(), undefined)

    const writerScript = `
      import { openWorkflowStorage } from ${JSON.stringify(pathToFileURL(path.resolve(import.meta.dirname, '../workflow-io.mjs')).href)};
      const [projectRoot, storageRoot, directory, key, value] = process.argv.slice(1);
      const s = openWorkflowStorage({ projectRoot, storageRoot, directory, storageFormat: 'sqlite' });
      try { s.db.put(key, value); } finally { s.close(); }
    `

    // Process B commits key #1
    execFileSync(
      process.execPath,
      ['--input-type=module', '-e', writerScript, fx.projectRoot, fx.storageRoot, fx.directory, 'from-proc-b.txt', 'hello-from-b'],
      { stdio: 'pipe' },
    )

    // Process A reads B's commit; A's local in-memory generation is still 0!
    assert.equal(storageA.db.read('from-proc-b.txt').toString('utf8'), 'hello-from-b')
    assert.equal(storageA.db.generation, 0)

    // Process A's backupAtBoundary() MUST capture B's commit!
    const backup1 = await storageA.backupAtBoundary()
    assert.ok(backup1?.generation, 'backupAtBoundary() must run capture for cross-process commit')

    const restore1Dir = path.join(fx.base, 'restore-cross-proc-1')
    fs.mkdirSync(restore1Dir, { mode: 0o700 })
    restoreWorkflow(path.join(fx.directory, 'recovery'), path.join(restore1Dir, 'workflow.sqlite'), backup1.generation)
    const r1 = new WorkflowDatabase(restore1Dir, storageA.binding)
    try {
      assert.equal(r1.read('from-proc-b.txt').toString('utf8'), 'hello-from-b')
    } finally {
      r1.close()
    }

    // Calling backupAtBoundary() again with no new commits is a no-op
    assert.equal(await storageA.backupAtBoundary(), undefined)

    // Process B commits key #2 (and Process A does NOT even read before calling backupAtBoundary!)
    execFileSync(
      process.execPath,
      ['--input-type=module', '-e', writerScript, fx.projectRoot, fx.storageRoot, fx.directory, 'from-proc-b-2.txt', 'second-from-b'],
      { stdio: 'pipe' },
    )
    const backup2 = await storageA.backupAtBoundary()
    assert.ok(backup2?.generation && backup2.generation !== backup1.generation)

    const restore2Dir = path.join(fx.base, 'restore-cross-proc-2')
    fs.mkdirSync(restore2Dir, { mode: 0o700 })
    restoreWorkflow(path.join(fx.directory, 'recovery'), path.join(restore2Dir, 'workflow.sqlite'), backup2.generation)
    const r2 = new WorkflowDatabase(restore2Dir, storageA.binding)
    try {
      assert.equal(r2.read('from-proc-b-2.txt').toString('utf8'), 'second-from-b')
    } finally {
      r2.close()
    }
  } finally {
    storageA.close()
  }
})

// ---------------------------------------------------------------------------
// 6. [R2 P1 #7] Windows launcher cache dirs & .unitflow-windows-grants descendants reserved
// ---------------------------------------------------------------------------
test('R2 P1 #7: Windows launcher cache directories and .unitflow-windows-grants (+ descendants) are excluded and rejected in sqlite and files modes', async t => {
  for (const mode of ['sqlite', 'files']) {
    const fx = makeFixture(t, `dsh-astra-r2-win-reserved-${mode}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: mode,
    })
    try {
      const physicalFiles = [
        '.unitflow-launcher-cache/deadbeef.exe',
        '.unitflow-launcher-cache-S-1-5-21-1000-2000/deadbeef.dll',
        '.unitflow-windows-launcher/helper.exe',
        '.unitflow-windows-grants/UnitFlow.abc.acl',
        '.unitflow-windows-grants/nested/UnitFlow.abc.acl.pending',
      ]
      for (const rel of physicalFiles) {
        const full = path.join(fx.directory, ...rel.split('/'))
        fs.mkdirSync(path.dirname(full), { recursive: true, mode: 0o700 })
        fs.writeFileSync(full, 'internal-windows-runtime-state', { mode: 0o600 })
      }

      assert.deepEqual(adapter.blobs.list(''), [], `${mode}: reserved Windows runtime dirs must be excluded from list`)
      assert.equal(adapter.blobs.usageBytes(''), 0, `${mode}: reserved Windows runtime dirs must not count toward usageBytes`)

      const reservedKeys = [
        '.unitflow-launcher-cache',
        '.unitflow-launcher-cache/deadbeef.exe',
        '.unitflow-launcher-cache-S-1-5-21-1000-2000',
        '.unitflow-launcher-cache-S-1-5-21-1000-2000/deadbeef.dll',
        '.unitflow-windows-launcher',
        '.unitflow-windows-launcher/helper.exe',
        '.unitflow-windows-grants',
        '.unitflow-windows-grants/UnitFlow.abc.acl',
        '.unitflow-windows-grants/nested/UnitFlow.abc.acl.pending',
        '.UNITFLOW-WINDOWS-GRANTS/UnitFlow.abc.acl',
        '.UNITFLOW-LAUNCHER-CACHE-S-1-5-21/a.dll',
      ]

      const fakeSha = sha256(Buffer.from('x'))
      for (const key of reservedKeys) {
        assert.equal(isReservedPhysicalStorageKey(key), true, `expected reserved: ${key}`)
        assert.throws(() => adapter.blobs.exists(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.stat(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.readBytes(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.readRange(key, 0, 8), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.writeBytes(key, Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.delete(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.list(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => adapter.blobs.refFor(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.equal(adapter.blobs.keyFromRef(key), null)
        assert.equal(adapter.blobs.keyFromRef(path.join(fx.directory, ...key.split('/'))), null)
        assert.equal(adapter.evidence.same('ledger', key, key), false)
        assert.throws(() => adapter.evidence.readText('ledger', key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(
          () => adapter.evidence.verify('ledger', { kind: 'artifact', ref: key, sha256: fakeSha }),
          { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
        )

        if (mode === 'sqlite') {
          const abs = path.join(fx.directory, ...key.split('/'))
          assert.throws(() => hasStored(abs), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
          assert.throws(() => readStored(abs), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
          assert.throws(() => statStored(abs), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
          assert.throws(() => unlinkStored(abs), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
          assert.throws(() => writeStored(abs, Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        }
      }

      if (mode === 'sqlite') {
        assert.deepEqual(namesStored(fx.directory), [])
        assert.throws(() => namesStored(path.join(fx.directory, '.unitflow-windows-grants')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        assert.throws(() => namesStored(path.join(fx.directory, '.unitflow-launcher-cache')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      }
      // Verify physical files were NEVER deleted by the rejected delete/unlink attempts
      for (const rel of physicalFiles) {
        assert.equal(fs.existsSync(path.join(fx.directory, ...rel.split('/'))), true)
      }
    } finally {
      await adapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 7. [R2 P1 #11] Equivalent absolute path spellings hit SQLite & reservation checks safely
// ---------------------------------------------------------------------------
test('R2 P1 #11: equivalent absolute path spellings (/store/./notes.txt, //, sub/..) use SQLite, enforce reservations, and reject symlink escapes', t => {
  const fx = makeFixture(t)
  const storage = openWorkflowStorage({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    storage.db.put('notes.txt', 'from-sqlite-notes')
    storage.db.put('sub/item.txt', 'from-sqlite-nested')

    const equivalentNotes = [
      `${fx.directory}/./notes.txt`,
      `${fx.directory}//notes.txt`,
      `${fx.directory}/sub/../notes.txt`,
    ]
    for (const spelling of equivalentNotes) {
      assert.ok(workflowLocation(spelling), `workflowLocation must resolve: ${spelling}`)
      assert.equal(hasStored(spelling), true, `hasStored must find SQLite record via ${spelling}`)
      assert.equal(readStored(spelling, 'utf8'), 'from-sqlite-notes')
      assert.equal(statStored(spelling).size, 'from-sqlite-notes'.length)
      assert.equal(storedEntry(spelling)?.name, 'notes.txt')
    }

    // writeStored and unlinkStored via equivalent spellings must also operate on SQLite
    const dotWrite = `${fx.directory}/./written-via-dot.txt`
    const written = writeStored(dotWrite, Buffer.from('dot-written'))
    assert.equal(written.ref, path.join(fx.directory, 'written-via-dot.txt'))
    assert.equal(storage.db.read('written-via-dot.txt').toString('utf8'), 'dot-written')
    unlinkStored(`${fx.directory}/sub/../written-via-dot.txt`)
    assert.equal(storage.db.info('written-via-dot.txt'), undefined)

    // Equivalent spellings targeting reserved physical files MUST fail closed!
    const reservedSpellings = [
      `${fx.directory}/./workflow.sqlite`,
      `${fx.directory}//workflow.sqlite`,
      `${fx.directory}/sub/../workflow.sqlite`,
      `${fx.directory}/./.workflow-storage-v1`,
      `${fx.directory}/./recovery/manifest.json`,
      `${fx.directory}/./.unitflow-windows-grants/foo.acl`,
    ]
    for (const bad of reservedSpellings) {
      assert.throws(() => hasStored(bad), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => readStored(bad), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => statStored(bad), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => unlinkStored(bad), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => writeStored(bad, Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    }
    assert.throws(() => namesStored(`${fx.directory}/./recovery`), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.equal(fs.existsSync(path.join(fx.directory, 'workflow.sqlite')), true)

    // Symlink escape via intermediate symlink + `..` MUST still be rejected!
    const outside = path.join(fx.base, 'outside-dir')
    fs.mkdirSync(outside, { mode: 0o700 })
    fs.writeFileSync(path.join(outside, 'secret.txt'), 'secret')
    const symDir = path.join(fx.directory, 'sym')
    fs.symlinkSync(outside, symDir)
    assert.throws(() => readStored(`${fx.directory}/sym/secret.txt`), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    assert.throws(() => readStored(`${fx.directory}/sym/../notes.txt`), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    assert.throws(() => hasStored(`${fx.directory}/sym/../notes.txt`), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    assert.throws(() => namesStored(`${fx.directory}/sym/../recovery`), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  } finally {
    storage.close()
  }
})

// ---------------------------------------------------------------------------
// 8. [R2 P2 #13] Rejecting async CAS prepare/update never emits unhandledRejection
// ---------------------------------------------------------------------------
test('R2 P2 #13: rejecting async prepare/update callbacks in FileGraphStore, TrackedGraphStore, graphView, and WorkflowDatabase never emit unhandledRejection', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  const { validate, validateUpdate } = makeSimpleValidators()

  // 1. Direct FileGraphStore
  const fxRaw = makeFixture(t, 'dsh-astra-r2-async-raw-')
  const rawStore = new FileGraphStore({
    projectRoot: fxRaw.storageRoot,
    directory: fxRaw.directory,
    fileName: 'dynamic-context.json',
    validator: validate,
    updateValidator: validateUpdate,
  })
  assert.throws(
    () => rawStore.compareAndSwapPrepared(0, () => sealGraphDoc(1, 'v1'), () => Promise.reject(new Error('raw-prep-reject'))),
    { code: 'ASYNC_STORE_COMMIT_PREPARATION' },
  )
  assert.throws(
    () => rawStore.compareAndSwap(0, () => Promise.reject(new Error('raw-upd-reject'))),
    { code: 'ASYNC_STORE_UPDATE_FORBIDDEN' },
  )

  // 2. TrackedGraphStore (both files and sqlite modes via storage adapter)
  for (const mode of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-astra-r2-async-${mode}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: mode,
    })
    const ledger = adapter.openLedger({ validate, validateUpdate })
    try {
      assert.throws(
        () => ledger.compareAndSwapPrepared(0, () => sealGraphDoc(1, 'v1'), () => Promise.reject(new Error(`${mode}-prep-reject`))),
        { code: 'ASYNC_STORE_COMMIT_PREPARATION' },
      )
      assert.throws(
        () => ledger.compareAndSwap(0, () => Promise.reject(new Error(`${mode}-upd-reject`))),
        { code: 'ASYNC_STORE_UPDATE_FORBIDDEN' },
      )
      assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED')

      if (mode === 'sqlite') {
        assert.throws(
          () => adapter._storage.db.transaction(() => Promise.reject(new Error('tx-reject'))),
          { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
        )
      }
    } finally {
      ledger.close()
      await adapter.close()
    }
  }

  // 3. TrackedGraphStore with fallback raw store (no compareAndSwapPrepared)
  const fxFallback = makeFixture(t, 'dsh-astra-r2-async-fb-')
  const baseRaw = new FileGraphStore({
    projectRoot: fxFallback.storageRoot,
    directory: fxFallback.directory,
    fileName: 'dynamic-context.json',
    validator: validate,
    updateValidator: validateUpdate,
  })
  const trackedFallback = new TrackedGraphStore(
    {
      projectRoot: fxFallback.storageRoot,
      directory: fxFallback.directory,
      fileName: 'dynamic-context.json',
      validator: validate,
      updateValidator: validateUpdate,
    },
    cfg => (cfg.fileName === 'witness.json'
      ? new FileGraphStore(cfg)
      : {
          file: baseRaw.file,
          directory: baseRaw.directory,
          projectRoot: baseRaw.projectRoot,
          read: () => baseRaw.read(),
          compareAndSwap: (rev, upd) => baseRaw.compareAndSwap(rev, upd),
        }),
  )
  assert.throws(
    () => trackedFallback.compareAndSwapPrepared(0, () => sealGraphDoc(1, 'v1'), () => Promise.reject(new Error('fb-prep-reject'))),
    { code: 'ASYNC_STORE_COMMIT_PREPARATION' },
  )
  assert.throws(
    () => trackedFallback.compareAndSwap(0, () => Promise.reject(new Error('fb-upd-reject'))),
    { code: 'ASYNC_STORE_UPDATE_FORBIDDEN' },
  )

  // Flush microtasks + timers so any unobserved rejection would definitely fire
  await new Promise(resolve => setImmediate(resolve))
  await new Promise(resolve => setTimeout(resolve, 25))
  assert.deepEqual(unhandled, [], 'rejected async prepare/update must NEVER emit unhandledRejection')
})

// ---------------------------------------------------------------------------
// 9. [R2 P2 #14 / R3 P2 #16] Read-only SQLite never infers immutable=1 on EACCES, EPERM, or EROFS
// ---------------------------------------------------------------------------
test('R2 P2 #14 / R3 P2 #16: openReadOnlySqlite stays on mode=ro for EACCES, EPERM, and EROFS, using immutable=1 only on explicit opt-in', t => {
  const fx = makeFixture(t)
  const binding = 'ro-erofs-only'
  const init = new WorkflowDatabase(fx.directory, binding, { create: true })
  init.put('k', 'v')
  init.close()
  const dbFile = path.join(fx.directory, 'workflow.sqlite')

  fs.chmodSync(dbFile, 0o400)
  fs.chmodSync(fx.directory, 0o500)
  try {
    // 1. EACCES must NOT select immutable=1
    if (process.platform !== 'win32' && process.getuid?.() !== 0) {
      assert.throws(
        () => openReadOnlySqlite(dbFile),
        err => [8, 14].includes(Number.isInteger(err?.errcode) ? err.errcode & 255 : null),
        'EACCES must NOT fall back to immutable=1',
      )
    }

    // 2. EPERM must NOT select immutable=1
    const origAccess = fs.accessSync
    const epermSpy = t.mock.method(fs, 'accessSync', (target, mode) => {
      if (path.resolve(String(target)) === fx.directory && mode === fs.constants.W_OK) {
        throw Object.assign(new Error('EPERM: operation not permitted'), { code: 'EPERM' })
      }
      return origAccess(target, mode)
    })
    try {
      if (process.platform !== 'win32' && process.getuid?.() !== 0) {
        assert.throws(
          () => openReadOnlySqlite(dbFile),
          err => [8, 14].includes(Number.isInteger(err?.errcode) ? err.errcode & 255 : null),
          'EPERM must NOT fall back to immutable=1',
        )
      }
    } finally {
      epermSpy.mock.restore()
    }

    // 3. EROFS (even without sidecars) must NOT select immutable=1 automatically
    const erofsSpy = t.mock.method(fs, 'accessSync', (target, mode) => {
      if (path.resolve(String(target)) === fx.directory && mode === fs.constants.W_OK) {
        throw Object.assign(new Error('EROFS: read-only file system'), { code: 'EROFS' })
      }
      return origAccess(target, mode)
    })
    try {
      if (process.platform !== 'win32' && process.getuid?.() !== 0) {
        assert.throws(
          () => new WorkflowDatabase(fx.directory, binding, { readOnly: true }),
          err => [8, 14].includes(Number.isInteger(err?.errcode) ? err.errcode & 255 : null),
          'EROFS must NOT fall back to immutable=1',
        )
      }
    } finally {
      erofsSpy.mock.restore()
    }

    // 4. EROFS WITH a -wal sidecar present also stays on mode=ro
    fs.chmodSync(fx.directory, 0o700)
    fs.writeFileSync(dbFile + '-wal', Buffer.alloc(0))
    fs.chmodSync(fx.directory, 0o500)
    const erofsWalSpy = t.mock.method(fs, 'accessSync', (target, mode) => {
      if (path.resolve(String(target)) === fx.directory && mode === fs.constants.W_OK) {
        throw Object.assign(new Error('EROFS: read-only file system'), { code: 'EROFS' })
      }
      return origAccess(target, mode)
    })
    try {
      if (process.platform !== 'win32' && process.getuid?.() !== 0) {
        assert.throws(
          () => openReadOnlySqlite(dbFile),
          err => [8, 14].includes(Number.isInteger(err?.errcode) ? err.errcode & 255 : null),
          'EROFS with -wal sidecar must NOT fall back to immutable=1',
        )
      }
    } finally {
      erofsWalSpy.mock.restore()
    }

    // 5. Explicit { immutable: true } works for owned isolated snapshots
    fs.chmodSync(fx.directory, 0o700)
    fs.rmSync(dbFile + '-wal', { force: true })
    fs.chmodSync(fx.directory, 0o500)
    const explicit = new WorkflowDatabase(fx.directory, binding, { readOnly: true, immutable: true })
    try {
      assert.equal(explicit.read('k').toString('utf8'), 'v')
    } finally {
      explicit.close()
    }
  } finally {
    fs.chmodSync(fx.directory, 0o700)
    fs.chmodSync(dbFile, 0o600)
    try { fs.rmSync(dbFile + '-wal', { force: true }) } catch {}
  }
})

// ---------------------------------------------------------------------------
// 10 & 12. [R2 P2 #15 & #22] Conversion backup keeps .convert-notes.json & fsyncs files and directories
// ---------------------------------------------------------------------------
test('R2 P2 #15 & #22: convert.mjs backup includes .convert-notes.json, excludes .convert-*.tmp, and fsyncs every ordinary copied file and backup directory', t => {
  const fx = makeFixture(t)
  const binding = storageBinding(fx.storageRoot, fx.directory)
  fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })
  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  db.put('record.txt', 'ok')
  db.close()

  // Populate valid `.convert-notes.json`, an excluded `.convert-*.tmp`, and a nested ordinary file
  fs.writeFileSync(path.join(fx.directory, '.convert-notes.json'), '{"keep":true}\n', { mode: 0o600 })
  fs.writeFileSync(path.join(fx.directory, '.convert-temp-1234.tmp'), 'transient-temp\n', { mode: 0o600 })
  fs.mkdirSync(path.join(fx.directory, 'custom', 'nested'), { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(fx.directory, 'custom', 'nested', 'user-note.txt'), 'durable-note\n', { mode: 0o600 })

  const backupDir = path.join(fx.base, 'convert-backups')
  const origOpen = fs.openSync
  const origFsync = fs.fsyncSync
  const fdToPath = new Map()
  const syncedPaths = new Set()

  const openSpy = t.mock.method(fs, 'openSync', (target, ...args) => {
    const fd = origOpen(target, ...args)
    if (typeof target === 'string') fdToPath.set(fd, path.resolve(target))
    return fd
  })
  const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
    const p = fdToPath.get(fd)
    if (p) syncedPaths.add(p)
    return origFsync(fd)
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
    openSpy.mock.restore()
    fsyncSpy.mock.restore()
  }

  assert.equal(res.ok, true)
  const snapDir = res.backup.backupPath
  const backedWorkflowDir = path.join(snapDir, path.basename(fx.directory))

  // Finding #15: `.convert-notes.json` MUST be backed up & manifested; `.convert-*.tmp` MUST be omitted!
  const copiedConvertNotes = path.join(backedWorkflowDir, '.convert-notes.json')
  const copiedConvertTmp = path.join(backedWorkflowDir, '.convert-temp-1234.tmp')
  const copiedNestedNote = path.join(backedWorkflowDir, 'custom', 'nested', 'user-note.txt')

  assert.equal(fs.existsSync(copiedConvertNotes), true, '.convert-notes.json must be preserved in conversion backup')
  assert.equal(fs.readFileSync(copiedConvertNotes, 'utf8'), '{"keep":true}\n')
  assert.equal(fs.existsSync(copiedConvertTmp), false, '.convert-*.tmp must remain excluded from conversion backup')
  assert.equal(fs.existsSync(copiedNestedNote), true)

  const manifestDoc = JSON.parse(fs.readFileSync(path.join(snapDir, 'backup-manifest.json'), 'utf8'))
  assert.ok(manifestDoc.entries.some(e => e.backupRelativePath.endsWith('/.convert-notes.json')))
  assert.equal(manifestDoc.entries.some(e => e.backupRelativePath.endsWith('/.convert-temp-1234.tmp')), false)

  // Finding #22: EVERY ordinary copied file and (on POSIX) EVERY created backup directory MUST be fsync'd!
  assert.equal(syncedPaths.has(path.resolve(copiedConvertNotes)), true, 'ordinary copied .convert-notes.json must be fsynced')
  assert.equal(syncedPaths.has(path.resolve(copiedNestedNote)), true, 'ordinary copied nested file must be fsynced')
  if (process.platform !== 'win32') {
    assert.equal(syncedPaths.has(path.resolve(backupDir)), true, 'backup root dir must be synced')
    assert.equal(syncedPaths.has(path.resolve(snapDir)), true, 'snapshot dir must be synced')
    assert.equal(syncedPaths.has(path.resolve(backedWorkflowDir)), true, 'backed-up workflow dir must be synced')
    assert.equal(syncedPaths.has(path.resolve(path.join(backedWorkflowDir, 'custom'))), true, 'created subdir must be synced')
    assert.equal(syncedPaths.has(path.resolve(path.join(backedWorkflowDir, 'custom', 'nested'))), true, 'deepest created subdir must be synced')
  }
})

// ---------------------------------------------------------------------------
// 11. [R2 P2 #20] ZIP inspection preserves leading UTF-8 BOM \uFEFF in member names
// ---------------------------------------------------------------------------
test('R2 P2 #20: zipInventoryBuffer and zipInventoryFile preserve leading UTF-8 BOM \\uFEFF in member names', async t => {
  const fx = makeFixture(t)
  const zip = buildZip([
    { name: '\uFEFFnotes.txt', data: 'bom-prefixed-content' },
    { name: 'notes.txt', data: 'plain-content' },
  ])

  const bufEntries = await zipInventoryBuffer(zip)
  assert.equal(bufEntries.length, 2)
  assert.deepEqual(
    bufEntries.map(e => e.path),
    ['\uFEFFnotes.txt', 'notes.txt'],
    'zipInventoryBuffer must preserve leading \\uFEFF without stripping or colliding',
  )
  assert.equal(bufEntries[0].sha256, sha256(Buffer.from('bom-prefixed-content')))
  assert.equal(bufEntries[1].sha256, sha256(Buffer.from('plain-content')))

  const zipPath = path.join(fx.base, 'bom-names.zip')
  fs.writeFileSync(zipPath, zip)
  const fd = fs.openSync(zipPath, 'r')
  try {
    const fileEntries = await zipInventoryFile(fd, zip.length)
    assert.deepEqual(fileEntries, bufEntries, 'zipInventoryFile must match zipInventoryBuffer and preserve \\uFEFF')
  } finally {
    fs.closeSync(fd)
  }
})

// ---------------------------------------------------------------------------
// 13. [R2 P2 #24] storage.close() propagates flushBackup() failure and still closes underlying handles
// ---------------------------------------------------------------------------
test('R2 P2 #24: storage.close() propagates flushBackup() failure while still closing underlying storage and journals', async t => {
  // Case A: flushBackup() fails (e.g. ENOSPC) -> close() rejects with that error AND closes underlying DB!
  const fxA = makeFixture(t, 'dsh-astra-r2-close-a-')
  const adapterA = createDshStorageAdapter({
    projectRoot: fxA.projectRoot,
    storageRoot: fxA.storageRoot,
    directory: fxA.directory,
    storageFormat: 'sqlite',
  })
  const dbRefA = adapterA._storage.db
  adapterA.blobs.writeBytes('data.txt', Buffer.from('needs-backup'))

  const origFlush = adapterA._storage.flushBackup
  const enospc = Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })
  adapterA._storage.flushBackup = async () => { throw enospc }

  await assert.rejects(() => adapterA.close(), err => err === enospc && err.code === 'ENOSPC')
  // Underlying storage MUST still have been closed and deregistered from workflowLocation!
  assert.equal(workflowLocation(path.join(fxA.directory, 'data.txt')), undefined)
  assert.throws(() => dbRefA.q('SELECT 1').get(), /database is not open/i)
  assert.equal(typeof origFlush, 'function')

  // Case B: Real worker failure on flushBackup() (recovery path sabotaged with a regular file) -> propagates error & closes DB!
  const fxB = makeFixture(t, 'dsh-astra-r2-close-b-')
  const adapterB = createDshStorageAdapter({
    projectRoot: fxB.projectRoot,
    storageRoot: fxB.storageRoot,
    directory: fxB.directory,
    storageFormat: 'sqlite',
  })
  adapterB.blobs.writeBytes('real.txt', Buffer.from('must-flush'))
  // Sabotage `recovery` with a regular file so backup fails cleanly in worker
  fs.writeFileSync(path.join(fxB.directory, 'recovery'), 'not-a-directory')
  await assert.rejects(() => adapterB.close(), err => Boolean(err && err.code))
  assert.equal(workflowLocation(path.join(fxB.directory, 'real.txt')), undefined)

  // Case C: Both flushBackup() AND storage.close() throw -> AggregateError preserves both errors!
  const fxC = makeFixture(t, 'dsh-astra-r2-close-c-')
  const adapterC = createDshStorageAdapter({
    projectRoot: fxC.projectRoot,
    storageRoot: fxC.storageRoot,
    directory: fxC.directory,
    storageFormat: 'sqlite',
  })
  const realClose = adapterC._storage.close.bind(adapterC._storage)
  const flushErr = Object.assign(new Error('FLUSH_FAIL'), { code: 'ENOSPC' })
  const closeErr = Object.assign(new Error('CLOSE_FAIL'), { code: 'EIO' })
  adapterC._storage.flushBackup = async () => { throw flushErr }
  adapterC._storage.close = () => {
    realClose()
    throw closeErr
  }
  await assert.rejects(
    () => adapterC.close(),
    err => err instanceof AggregateError
      && err.errors.length === 2
      && err.errors[0] === flushErr
      && err.errors[1] === closeErr,
  )
})
