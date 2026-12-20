// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { digest } from 'unitflow-core/graph'
import { acquireFileLease } from '../platform/lease.mjs'
import { createDshBlobStore } from '../adapter/blob-store.mjs'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { WorkflowDatabase, sha256 } from '../workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../workflow-backup.mjs'
import { TrackedGraphStore, documentChecksum } from '../graph-presence.mjs'
import { sandboxLaunch, windowsLaunchSpec } from '../platform/sandbox.mjs'
import {
  isStagedOuterPayloadPath,
  readWindowsOuterPayload,
} from '../platform/native/windows.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'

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


const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))

function makeFixture(t, prefix = 'dsh-astra-r4-cross-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const projectRoot = path.join(base, 'project')
  const storageRoot = path.join(base, 'storage')
  const directory = path.join(storageRoot, 'workflow')
  const state = path.join(base, 'state')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  fs.mkdirSync(state, { recursive: true, mode: 0o700 })
  t.after(() => __ufWinSafeRm(base))
  return { base, projectRoot, storageRoot, directory, state }
}

function packageRawSnapshotAsLegacyBackup(recoveryDir, snapshotPath, pinsOption) {
  fs.mkdirSync(recoveryDir, { recursive: true, mode: 0o700 })
  const raw = fs.readFileSync(snapshotPath)
  const partName = 'part-' + randomUUID()
  const partPath = path.join(recoveryDir, partName)
  const objects = {}
  const groups = []
  const chunks = []
  let offset = 0
  const groupBytes = 64 * 1024
  for (let i = 0; i < raw.length; i += groupBytes) {
    const slice = raw.subarray(i, Math.min(i + groupBytes, raw.length))
    const key = sha256(slice)
    groups.push(key)
    if (!objects[key]) {
      objects[key] = { part: partName, at: offset, n: slice.length, codec: 0 }
      chunks.push(slice)
      offset += slice.length
    }
  }
  fs.writeFileSync(partPath, Buffer.concat(chunks), { mode: 0o600 })
  const generationId = randomUUID()
  const gen = { id: generationId, sha: sha256(raw), bytes: raw.length, groups }
  if (pinsOption !== undefined) gen.pins = pinsOption
  const content = { version: 1, generations: [gen], objects }
  const manifest = { content, checksum: sha256(JSON.stringify(content)) }
  fs.writeFileSync(path.join(recoveryDir, 'manifest.json'), JSON.stringify(manifest), { mode: 0o600 })
  return generationId
}

// ---------------------------------------------------------------------------
// 1. platform/lease.mjs: consistent EXDEV on linkSync falls back to wx cleanly
//    (including end-to-end DshBlobStore exclusive/ordinary publish leases)
// ---------------------------------------------------------------------------
test('Cross #1: acquireFileLease and DshBlobStore fall back cleanly to wx when linkSync consistently throws EXDEV', t => {
  const fx = makeFixture(t, 'dsh-cross-exdev-')
  let exdevCount = 0
  const linkSpy = t.mock.method(fs, 'linkSync', () => {
    exdevCount++
    throw Object.assign(new Error('EXDEV: cross-device link not permitted'), { code: 'EXDEV' })
  })
  try {
    // Subcase A: Direct acquireFileLease under consistent EXDEV
    const lockFile = path.join(fx.directory, '.exdev.lock')
    const lease1 = acquireFileLease(lockFile, { nativeLock: false })
    try {
      lease1.check()
      assert.throws(
        () => acquireFileLease(lockFile, { nativeLock: false }),
        { code: 'DIRECT_EXECUTION_LEASE_HELD' },
        'second acquisition while EXDEV wx lease is held must fail busy',
      )
    } finally {
      lease1.release()
    }
    const lease2 = acquireFileLease(lockFile, { nativeLock: false })
    lease2.check()
    lease2.release()

    // Subcase B: End-to-end DshBlobStore (files mode) exclusive & ordinary writes under consistent EXDEV
    const blobs = createDshBlobStore({ directory: fx.directory })
    const key = 'exdev/record.json'
    blobs.writeBytes(key, Buffer.from('{"v":1}'), { exclusive: true })
    assert.equal(blobs.readText(key), '{"v":1}')

    // Second exclusive write must fail EEXIST without modifying v1
    assert.throws(
      () => blobs.writeBytes(key, Buffer.from('{"v":2}'), { exclusive: true }),
      { code: 'EEXIST' },
    )
    assert.equal(blobs.readText(key), '{"v":1}')

    // Ordinary replacement write shares the per-key exclusive-publish lease under EXDEV
    blobs.writeBytes(key, Buffer.from('{"v":3}'))
    assert.equal(blobs.readText(key), '{"v":3}')

    assert.ok(exdevCount >= 5, `expected multiple EXDEV linkSync fallbacks, got ${exdevCount}`)
  } finally {
    linkSpy.mock.restore()
  }
})

// ---------------------------------------------------------------------------
// 2. workflow-backup.mjs: legacy restore missing `pins` array derives required
//    reachable pins from verified staged DB and verifies every physical pin
// ---------------------------------------------------------------------------
test('Cross #2: restoreWorkflow derives and verifies physical media pins from staged DB when legacy manifest lacks pins array', t => {
  const fx = makeFixture(t, 'dsh-cross-legacy-pins-')
  const binding = 'cross-legacy-missing-pins'
  const mediaLive = Buffer.alloc(6144, 0x51)
  const mediaLiveSha = sha256(mediaLive)
  const liveSource = path.join(fx.base, 'live-media.bin')
  fs.writeFileSync(liveSource, mediaLive, { mode: 0o600 })
  const payloadLive = 'data:image/png;base64,' + mediaLive.toString('base64')

  const mediaOrphan = Buffer.alloc(6144, 0x52)
  const mediaOrphanSha = sha256(mediaOrphan)
  const orphanSource = path.join(fx.base, 'orphan-media.bin')
  fs.writeFileSync(orphanSource, mediaOrphan, { mode: 0o600 })
  const payloadOrphan = 'data:image/png;base64,' + mediaOrphan.toString('base64')

  // Build a legacy snapshot containing 1 reachable image + 1 unreachable orphan image + managed record dir
  const srcDir = path.join(fx.base, 'src')
  fs.mkdirSync(srcDir, { mode: 0o700 })
  const snapFile = path.join(fx.base, 'legacy-snap.sqlite')
  const db = new WorkflowDatabase(srcDir, binding, {
    create: true,
    mediaLookup: sha => (sha === mediaLiveSha ? liveSource : sha === mediaOrphanSha ? orphanSource : null),
  })
  try {
    db.put('orphan-doc', payloadOrphan)
    db.put('live-img', payloadLive)
    db.put('attempt_legacy/continuation/state.json', '{"legacy":true}')
    db.remove('orphan-doc')
    assert.equal(db.q('SELECT count(*) AS n FROM images').get().n, 2)
    assert.equal(db.q('SELECT count(*) AS n FROM layout_images').get().n, 1)
    db.q('VACUUM INTO ?').run(snapFile)
  } finally {
    db.close()
  }

  // Legacy manifest with NO `pins` key (`pins === undefined`)
  const recoveryUndefined = path.join(fx.base, 'rec-undefined')
  const genUndefined = packageRawSnapshotAsLegacyBackup(recoveryUndefined, snapFile, undefined)

  // Legacy manifest with `pins: null`
  const recoveryNull = path.join(fx.base, 'rec-null')
  const genNull = packageRawSnapshotAsLegacyBackup(recoveryNull, snapFile, null)

  // Case A: Missing media-pins/<sha> -> MUST FAIL closed without publishing DB or creating managed dirs
  const missingDir = path.join(fx.base, 'dest-missing')
  fs.mkdirSync(missingDir, { mode: 0o700 })
  const missingDest = path.join(missingDir, 'workflow.sqlite')
  assert.throws(() => restoreWorkflow(recoveryUndefined, missingDest, genUndefined), { code: 'ENOENT' })
  assert.equal(fs.existsSync(missingDest), false)
  assert.equal(fs.existsSync(path.join(missingDir, 'attempt_legacy')), false)

  // Case B: Corrupted pin bytes (same length, wrong SHA-256) -> WORKFLOW_STORAGE_PIN_CONTENT_CHANGED
  const badHashDir = path.join(fx.base, 'dest-bad-hash')
  fs.mkdirSync(path.join(badHashDir, 'media-pins'), { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(badHashDir, 'media-pins', mediaLiveSha), Buffer.alloc(mediaLive.length, 0x99), { mode: 0o600 })
  const badHashDest = path.join(badHashDir, 'workflow.sqlite')
  assert.throws(
    () => restoreWorkflow(recoveryUndefined, badHashDest, genUndefined),
    { code: 'WORKFLOW_STORAGE_PIN_CONTENT_CHANGED' },
  )
  assert.equal(fs.existsSync(badHashDest), false)

  // Case C: Wrong pin size (truncated) -> WORKFLOW_STORAGE_PIN_CONTENT_CHANGED
  const badSizeDir = path.join(fx.base, 'dest-bad-size')
  fs.mkdirSync(path.join(badSizeDir, 'media-pins'), { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(badSizeDir, 'media-pins', mediaLiveSha), mediaLive.subarray(0, 128), { mode: 0o600 })
  const badSizeDest = path.join(badSizeDir, 'workflow.sqlite')
  assert.throws(
    () => restoreWorkflow(recoveryUndefined, badSizeDest, genUndefined),
    { code: 'WORKFLOW_STORAGE_PIN_CONTENT_CHANGED' },
  )
  assert.equal(fs.existsSync(badSizeDest), false)

  // Case D & E (POSIX): Symlinked pin, symlinked media-pins dir, and FIFO pin all fail closed without blocking
  if (process.platform !== 'win32') {
    const symPinDir = path.join(fx.base, 'dest-sym-pin')
    fs.mkdirSync(path.join(symPinDir, 'media-pins'), { recursive: true, mode: 0o700 })
    fs.symlinkSync(liveSource, path.join(symPinDir, 'media-pins', mediaLiveSha))
    const symPinDest = path.join(symPinDir, 'workflow.sqlite')
    assert.throws(
      () => restoreWorkflow(recoveryUndefined, symPinDest, genUndefined),
      err => ['ELOOP', 'WORKFLOW_STORAGE_PIN_CONTENT_CHANGED'].includes(err.code),
    )
    assert.equal(fs.existsSync(symPinDest), false)

    const externalPins = path.join(fx.base, 'external-pins')
    fs.mkdirSync(externalPins, { mode: 0o700 })
    fs.copyFileSync(liveSource, path.join(externalPins, mediaLiveSha))
    const symDirDestRoot = path.join(fx.base, 'dest-sym-dir')
    fs.mkdirSync(symDirDestRoot, { mode: 0o700 })
    fs.symlinkSync(externalPins, path.join(symDirDestRoot, 'media-pins'))
    const symDirDest = path.join(symDirDestRoot, 'workflow.sqlite')
    assert.throws(
      () => restoreWorkflow(recoveryUndefined, symDirDest, genUndefined),
      { code: 'WORKFLOW_STORAGE_PIN_CONTENT_CHANGED' },
    )
    assert.equal(fs.existsSync(symDirDest), false)

    const fifoDir = path.join(fx.base, 'dest-fifo')
    fs.mkdirSync(path.join(fifoDir, 'media-pins'), { recursive: true, mode: 0o700 })
    execFileSync('mkfifo', ['-m', '0600', path.join(fifoDir, 'media-pins', mediaLiveSha)])
    const fifoDest = path.join(fifoDir, 'workflow.sqlite')
    const t0 = Date.now()
    assert.throws(
      () => restoreWorkflow(recoveryUndefined, fifoDest, genUndefined),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
    assert.ok(Date.now() - t0 < 1000, 'FIFO pin on legacy restore must fail immediately without hanging')
    assert.equal(fs.existsSync(fifoDest), false)
  }

  // Case F: Malformed non-array `pins: "bogus"` fails with WORKFLOW_BACKUP_MANIFEST_INVALID
  const recoveryBogus = path.join(fx.base, 'rec-bogus')
  const genBogus = packageRawSnapshotAsLegacyBackup(recoveryBogus, snapFile, 'bogus')
  const bogusDir = path.join(fx.base, 'dest-bogus')
  fs.mkdirSync(path.join(bogusDir, 'media-pins'), { recursive: true, mode: 0o700 })
  fs.copyFileSync(liveSource, path.join(bogusDir, 'media-pins', mediaLiveSha))
  assert.throws(
    () => restoreWorkflow(recoveryBogus, path.join(bogusDir, 'workflow.sqlite'), genBogus),
    { code: 'WORKFLOW_BACKUP_MANIFEST_INVALID' },
  )

  // Case G: Valid physical reachable pin present (orphan pin NOT required!) -> succeeds for both undefined & null `pins`
  for (const [label, recDir, genId] of [
    ['omitted-pins', recoveryUndefined, genUndefined],
    ['null-pins', recoveryNull, genNull],
  ]) {
    const okDir = path.join(fx.base, 'dest-ok-' + label)
    fs.mkdirSync(path.join(okDir, 'media-pins'), { recursive: true, mode: 0o700 })
    fs.copyFileSync(liveSource, path.join(okDir, 'media-pins', mediaLiveSha))
    const okDest = path.join(okDir, 'workflow.sqlite')
    assert.equal(restoreWorkflow(recDir, okDest, genId), genId)
    assert.equal(fs.existsSync(path.join(okDir, 'attempt_legacy', 'continuation')), true)
    const opened = new WorkflowDatabase(okDir, binding)
    try {
      assert.equal(opened.q('PRAGMA integrity_check').get().integrity_check, 'ok')
      assert.deepEqual(opened.q('PRAGMA foreign_key_check').all(), [])
      assert.equal(opened.q('SELECT count(*) AS n FROM images').get().n, 1, 'unreachable orphan image must be pruned')
      assert.equal(opened.q('SELECT sha FROM images').get().sha, mediaLiveSha)
      assert.equal(opened.read('live-img').toString('utf8'), payloadLive)
    } finally {
      opened.close()
    }
  }

  // Case H: Real backupWorkflow() generation with `pins` stripped afterward also derives & verifies pins cleanly
  const realDir = path.join(fx.base, 'real-backup')
  fs.mkdirSync(realDir, { mode: 0o700 })
  const realDb = new WorkflowDatabase(realDir, 'real-legacy-strip', { create: true, mediaLookup: () => liveSource })
  try {
    realDb.put('photo', payloadLive)
    const cap = backupWorkflow(realDb)
    const mPath = path.join(realDir, 'recovery', 'manifest.json')
    const parsed = JSON.parse(fs.readFileSync(mPath, 'utf8'))
    delete parsed.content.generations[0].pins
    parsed.checksum = sha256(JSON.stringify(parsed.content))
    fs.writeFileSync(mPath, JSON.stringify(parsed), { mode: 0o600 })

    const noPinDest = path.join(fx.base, 'real-no-pin')
    fs.mkdirSync(noPinDest, { mode: 0o700 })
    assert.throws(() => restoreWorkflow(path.join(realDir, 'recovery'), path.join(noPinDest, 'workflow.sqlite'), cap.generation), { code: 'ENOENT' })

    const withPinDest = path.join(fx.base, 'real-with-pin')
    fs.mkdirSync(path.join(withPinDest, 'media-pins'), { recursive: true, mode: 0o700 })
    fs.copyFileSync(liveSource, path.join(withPinDest, 'media-pins', mediaLiveSha))
    restoreWorkflow(path.join(realDir, 'recovery'), path.join(withPinDest, 'workflow.sqlite'), cap.generation)
    const verified = new WorkflowDatabase(withPinDest, 'real-legacy-strip')
    try {
      assert.equal(verified.read('photo').toString('utf8'), payloadLive)
    } finally {
      verified.close()
    }
  } finally {
    realDb.close()
  }
})

// ---------------------------------------------------------------------------
// 3. workflow-database.mjs: BOTH file/directory prefix collision directions
//    rejected on ALL SQLite put() writes (not just exclusive: true)
// ---------------------------------------------------------------------------
test('Cross #3: WorkflowDatabase.put rejects both descendant (EISDIR) and ancestor (ENOTDIR) prefix collisions on all writes while allowing clean siblings and overwrites', async t => {
  const fx = makeFixture(t, 'dsh-cross-path-conflict-')
  const db = new WorkflowDatabase(fx.directory, 'cross-path-conflict', { create: true })
  try {
    // Direction 1: Descendant exists -> non-exclusive put on ancestor rejects EISDIR; exclusive rejects EEXIST
    db.put('adapter/child', 'child-bytes')
    db.put('a/b/c', 'deep-bytes')

    assert.throws(() => db.put('adapter', 'file-bytes'), { code: 'EISDIR' })
    assert.throws(() => db.put('a', 'file-bytes'), { code: 'EISDIR' })
    assert.throws(() => db.put('a/b', 'file-bytes'), { code: 'EISDIR' })
    assert.throws(() => db.put('adapter', 'file-bytes', { exclusive: true }), { code: 'EEXIST' })
    assert.equal(db.info('adapter'), undefined)
    assert.equal(db.read('adapter/child').toString('utf8'), 'child-bytes')

    // Direction 2: Regular file exists -> BOTH ordinary and exclusive put on any descendant rejects ENOTDIR
    db.put('leaf', 'regular-file')
    db.put('x/y', 'nested-file')

    assert.throws(() => db.put('leaf/child', 'nope'), { code: 'ENOTDIR' })
    assert.throws(() => db.put('leaf/sub/deep', 'nope'), { code: 'ENOTDIR' })
    assert.throws(() => db.put('leaf/child', 'nope', { exclusive: true }), { code: 'ENOTDIR' })
    assert.throws(() => db.put('leaf\\child', 'nope'), { code: 'ENOTDIR' })
    assert.throws(() => db.put('x/y/z', 'nope'), { code: 'ENOTDIR' })
    assert.throws(() => db.put('x/y/z/w', 'nope'), { code: 'ENOTDIR' })
    assert.equal(db.info('leaf/child'), undefined)
    assert.equal(db.read('leaf').toString('utf8'), 'regular-file')

    // Non-colliding boundary siblings and regular file overwrites STILL succeed cleanly
    db.put('leaf', 'regular-file-v2')
    assert.equal(db.read('leaf').toString('utf8'), 'regular-file-v2')
    db.put('leaf0', 'boundary-zero')
    db.put('leaf-extra', 'boundary-dash')
    db.put('adapter0', 'dir-boundary-zero')
    db.put('adapter-other/file', 'sibling-dir-file')
    db.put('a/b0', 'nested-boundary-zero')
    assert.equal(db.read('leaf0').toString('utf8'), 'boundary-zero')
    assert.equal(db.read('adapter-other/file').toString('utf8'), 'sibling-dir-file')

    // Removing blocking entries restores clean availability in both directions
    db.remove('adapter/child')
    db.put('adapter', 'now-regular-file')
    assert.equal(db.read('adapter').toString('utf8'), 'now-regular-file')

    db.remove('leaf')
    db.put('leaf/child', 'now-inside-dir')
    assert.equal(db.read('leaf/child').toString('utf8'), 'now-inside-dir')
  } finally {
    db.close()
  }

  // Also verify via DshStorageAdapter / DshBlobStore in SQLite mode
  const adapterDir = path.join(fx.storageRoot, 'blob-conflict')
  fs.mkdirSync(adapterDir, { mode: 0o700 })
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: adapterDir,
    storageFormat: 'sqlite',
  })
  try {
    adapter.blobs.writeBytes('vdir/item.txt', Buffer.from('item'))
    assert.throws(() => adapter.blobs.writeBytes('vdir', Buffer.from('collide')), { code: 'EISDIR' })
    adapter.blobs.writeBytes('plain', Buffer.from('file'))
    assert.throws(() => adapter.blobs.writeBytes('plain/child', Buffer.from('collide')), { code: 'ENOTDIR' })
  } finally {
    await adapter.close()
  }
})

// ---------------------------------------------------------------------------
// 4. graph-presence.mjs: read({}) / recoveryPlan({}) + documentChecksum()
//    never blindly trusts an arbitrary 64-hex checksum on non-graph documents
// ---------------------------------------------------------------------------
test('Cross #4: TrackedGraphStore handles read({}) / recoveryPlan({}) cleanly and documentChecksum never trusts arbitrary 64-hex checksums on non-graph documents', async t => {
  // Unit checks on documentChecksum() directly
  const fakeHex = 'a'.repeat(64)
  const genericWithFakeChecksum = { revision: 1, checksum: fakeHex, payload: 'original' }
  const genericTamperedSameChecksum = { revision: 1, checksum: fakeHex, payload: 'TAMPERED' }
  assert.equal(documentChecksum(genericWithFakeChecksum), digest(genericWithFakeChecksum))
  assert.notEqual(documentChecksum(genericWithFakeChecksum), fakeHex)
  assert.notEqual(documentChecksum(genericWithFakeChecksum), documentChecksum(genericTamperedSameChecksum))

  // Even a non-graph doc whose checksum equals digest(body) still uses canonical digest(doc)
  const genericBody = { revision: 1, note: 'hello' }
  const genericSelfSealed = { ...genericBody, checksum: digest(genericBody) }
  assert.equal(documentChecksum(genericSelfSealed), digest(genericSelfSealed))
  assert.notEqual(documentChecksum(genericSelfSealed), genericSelfSealed.checksum)

  // Genuine verified UnitFlow graph document returns Core's verified graph checksum
  const realGraphBody = {
    schema: 1,
    revision: 1,
    graph: { state: { active: null }, events: [], checksum: '1'.repeat(64) },
    contexts: { version: '2'.repeat(64), nodes: [], bindings: [] },
    reports: [],
  }
  const realGraphDoc = { ...realGraphBody, checksum: digest(realGraphBody) }
  assert.equal(documentChecksum(realGraphDoc), realGraphDoc.checksum)

  // If a real graph document is tampered without updating checksum, documentChecksum does NOT trust stale checksum
  const tamperedGraphDoc = { ...realGraphDoc, reports: [{ taskId: 'injected' }] }
  assert.equal(documentChecksum(tamperedGraphDoc), digest(tamperedGraphDoc))
  assert.notEqual(documentChecksum(tamperedGraphDoc), realGraphDoc.checksum)

  // End-to-end generic ledger tests across BOTH files mode and SQLite mode
  const genericValidate = doc => {
    if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
      throw Object.assign(new Error('INVALID_GENERIC_DOC'), { code: 'INVALID_GENERIC_DOC' })
    }
  }
  const genericUpdateValidate = (before, after) => {
    if (after.revision !== (before?.revision ?? 0) + 1) {
      throw Object.assign(new Error('BAD_REV'), { code: 'BAD_REV' })
    }
  }

  for (const mode of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-cross-graph-${mode}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: mode,
    })
    try {
      const ledger = adapter.openLedger({
        codec: null,
        fileName: 'generic-ledger.json',
        validate: genericValidate,
        validateUpdate: genericUpdateValidate,
      })

      // read({}) and recoveryPlan({}) on empty ledger must NEVER mistake {} for an inspection result!
      assert.equal(ledger.read({}), null)
      assert.equal(ledger.read({ reconcilePrepared: false }), null)
      assert.equal(ledger.recoveryPlan({}).state, 'NEVER_CREATED')
      assert.equal(ledger.recoveryPlan({}).recoveryRequired, false)

      // Commit a generic doc with an arbitrary 64-hex `checksum` field
      const committed = ledger.compareAndSwap(0, () => ({
        revision: 1,
        checksum: fakeHex,
        payload: 'authentic-v1',
      }))
      assert.equal(committed.payload, 'authentic-v1')
      assert.deepEqual(ledger.read({}), committed)
      assert.deepEqual(ledger.read({ reconcilePrepared: false }), committed)
      assert.deepEqual(ledger.read(ledger.inspect()), committed)
      const readyPlan = ledger.recoveryPlan({})
      assert.equal(readyPlan.state, 'READY')
      assert.equal(readyPlan.activeAttemptPreserved, false)

      // Tamper stored document in-place while KEEPING the exact same 64-hex `checksum` field!
      const tamperedDoc = { revision: 1, checksum: fakeHex, payload: 'EVIL-TAMPERED' }
      if (mode === 'files') {
        fs.writeFileSync(path.join(fx.directory, 'generic-ledger.json'), JSON.stringify(tamperedDoc) + '\n', { mode: 0o600 })
      } else {
        adapter._storage.db.put('graph/state', JSON.stringify(tamperedDoc) + '\n')
      }

      // Witness MUST detect GRAPH_WITNESS_CONFLICT — NEVER blindly trust `fakeHex`!
      const conflict = ledger.inspect()
      assert.equal(conflict.presence.state, 'GRAPH_WITNESS_CONFLICT', `${mode}: tampered generic doc with same 64-hex checksum must be detected`)
      assert.throws(() => ledger.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })
      assert.throws(() => ledger.read({}), { code: 'GRAPH_RECOVERY_REQUIRED' })

      // Restore must recover the authentic generic document cleanly without crashing on missing `.graph`
      const plan = ledger.recoveryPlan({})
      assert.equal(plan.canRestore, true)
      assert.equal(plan.activeAttemptPreserved, false)
      const restored = ledger.restore(plan.expectedWitnessChecksum)
      assert.equal(restored.restored, true)
      assert.equal(restored.revision, 1)
      assert.equal(restored.activeAttemptPreserved, false)
      assert.deepEqual(ledger.read({}), committed)
    } finally {
      await adapter.close()
    }
  }

  // Also test extra-field injection on a generic non-graph doc with NO checksum field using default codec
  const fxInject = makeFixture(t, 'dsh-cross-graph-inject-')
  const store = new TrackedGraphStore({
    projectRoot: fxInject.storageRoot,
    directory: fxInject.directory,
    fileName: 'plain.json',
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  const plain = { revision: 1, payload: 'clean' }
  store.compareAndSwap(0, () => plain)
  assert.deepEqual(store.read({}), plain)
  // Attacker appends `checksum: digest(plain)` to the on-disk JSON
  fs.writeFileSync(store.file, JSON.stringify({ ...plain, checksum: digest(plain) }) + '\n', { mode: 0o600 })
  assert.equal(store.inspect().presence.state, 'GRAPH_WITNESS_CONFLICT')
  assert.throws(() => store.read({}), { code: 'GRAPH_RECOVERY_REQUIRED' })
})

// ---------------------------------------------------------------------------
// 5. platform/sandbox.mjs & platform/native/mxc.mjs: Windows MXC outer
//    --payload-file framing (< 2048 chars for 31KB workload + 45 exclusions)
//    and fail-closed verified staged-payload reader (never deletes non-staged files)
// ---------------------------------------------------------------------------
test('Cross #5: Windows mxc-processcontainer stages outer --payload-file under 2048 chars for 31KB workload + 45 exclusions and never deletes non-staged files', t => {
  const fx = makeFixture(t, 'dsh-cross-mxc-payload-')
  const hugeArg = 'M'.repeat(31000)
  const argv = ['cmd.exe', '/d', '/c', 'echo', hugeArg]
  const exclusions = Array.from({ length: 45 }, (_, i) => `C:\\private-vault\\segment-${String(i).padStart(2, '0')}\\secret-data`)

  const mxcPolicy = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: 'C:\\work',
    probeRoot: fx.state,
    directories: exclusions,
    declaredDirectories: exclusions,
    absentDirectories: [],
    locations: ['C:\\keys\\token'],
    privateFiles: ['C:\\keys\\token'],
    readPaths: ['C:\\runtime'],
    excluded: ['SECRET_TOKEN'],
  }

  // Subcase A: Outer sandboxLaunch stages verified payload file with command line strictly < 2048 chars
  const outerVec = sandboxLaunch('mxc-processcontainer', mxcPolicy, argv)
  const outerCmd = windowsCommandLine(outerVec)
  assert.equal(outerVec.length, 4)
  assert.equal(outerVec[0], process.execPath)
  assert.equal(outerVec[1], native('mxc.mjs'))
  assert.equal(outerVec[2], '--payload-file')
  const payloadFile = outerVec[3]
  assert.equal(isStagedOuterPayloadPath(payloadFile), true)
  assert.equal(fs.existsSync(payloadFile), true)
  if (process.platform !== 'win32') assert.equal(fs.statSync(payloadFile).mode & 0o777, 0o600)
  assert.equal(JSON.parse(fs.readFileSync(payloadFile, 'utf8')).__unitflowStagedPayload, 'v1')
  assert.ok(
    outerCmd.length < 2048,
    `MXC outer command line with 31,000-char workload + 45 exclusions must be < 2048 chars, got ${outerCmd.length}`,
  )

  // Payload round-trips exact spec and full 31,000-char argv
  const loaded = readWindowsOuterPayload(payloadFile)
  assert.deepEqual(loaded.policy, windowsLaunchSpec('mxc-processcontainer', mxcPolicy))
  assert.deepEqual(loaded.argv, argv)
  assert.equal(loaded.argv[4].length, 31000)
  assert.ok(loaded.policy.privateRoots.length >= 45)

  // Live execution of outerVec with mocked @microsoft/mxc-sdk/v1 receives full 31KB command + 45 exclusions and cleans up payload file
  const sdk = `export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
    export const run = async request => ({ stdout: JSON.stringify(request), stderr: '', exitCode: 0 })`
  const sdkUrl = 'data:text/javascript,' + encodeURIComponent(sdk)
  const hook = "import {registerHooks} from 'node:module'; registerHooks({resolve(s,c,next){return s==='@microsoft/mxc-sdk/v1'?{url:" +
    JSON.stringify(sdkUrl) + ",shortCircuit:true}:next(s,c)}})"

  const liveMxc = spawnSync(
    outerVec[0],
    ['--import', 'data:text/javascript,' + encodeURIComponent(hook), ...outerVec.slice(1)],
    { input: '', encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 },
  )
  assert.equal(liveMxc.status, 0, liveMxc.stderr)
  assert.equal(fs.existsSync(payloadFile), false, 'mxc.mjs must delete legitimately staged payload file after reading')
  const capturedRequest = JSON.parse(liveMxc.stdout)
  assert.ok(capturedRequest.command.includes(hugeArg), 'MXC request must receive full 31,000-char workload')
  for (const dir of exclusions) {
    assert.ok(capturedRequest.filesystem.deniedPaths.includes(dir), `MXC deniedPaths must include ${dir}`)
  }
  assert.ok(capturedRequest.filesystem.deniedPaths.includes(fx.state), 'MXC deniedPaths must protect stateDirectory')

  // Also verify `policy.stateDirectory` alias works without `probeRoot`
  const aliasVec = sandboxLaunch('mxc-processcontainer', { ...mxcPolicy, probeRoot: undefined, stateDirectory: fx.state }, argv)
  assert.equal(aliasVec[2], '--payload-file')
  assert.ok(windowsCommandLine(aliasVec).length < 2048)

  // Subcase B: Without @microsoft/mxc-sdk/v1 installed (Windows probe fallback), mxc.mjs STILL cleans up legitimately staged payload file!
  const missingSdkRes = spawnSync(aliasVec[0], aliasVec.slice(1), { encoding: 'utf8' })
  assert.equal(missingSdkRes.status, 125)
  assert.match(missingSdkRes.stderr, /unitflow sandbox:/)
  assert.equal(fs.existsSync(aliasVec[3]), false, 'mxc.mjs must clean up verified staged payload even when optional SDK is absent')

  // Subcase C: Security — mxc.mjs --payload-file NEVER deletes arbitrary/non-staged/symlink/hardlink files!
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  fs.mkdirSync(cacheDir, { recursive: true })
  const stagedSpec = windowsLaunchSpec('mxc-processcontainer', mxcPolicy)
  const smallArgv = ['cmd.exe', '/d', '/c', 'exit', '0']

  const preserveCases = [
    {
      name: 'plain text user file outside cache',
      file: path.join(fx.base, 'user-notes.txt'),
      content: 'DO NOT DELETE ME\n',
    },
    {
      name: 'valid JSON with staging marker outside .unitflow-launcher-cache',
      file: path.join(fx.base, 'outer-payload-11111111-2222-4333-8444-555555555555.json'),
      content: JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, spec: stagedSpec, argv: smallArgv }),
    },
    {
      name: 'valid JSON with staging marker inside cache but wrong basename',
      file: path.join(cacheDir, 'unrelated.json'),
      content: JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, spec: stagedSpec, argv: smallArgv }),
    },
    {
      name: 'matching cache path + basename but missing __unitflowStagedPayload marker',
      file: path.join(cacheDir, 'outer-payload-22222222-2222-4333-8444-555555555555.json'),
      content: JSON.stringify({ version: 1, spec: stagedSpec, argv: smallArgv }),
    },
    {
      name: 'matching cache path + basename but invalid JSON',
      file: path.join(cacheDir, 'outer-payload-33333333-2222-4333-8444-555555555555.json'),
      content: '{corrupt',
    },
  ]

  for (const tc of preserveCases) {
    fs.writeFileSync(tc.file, tc.content, { mode: 0o600 })
    const res = spawnSync(process.execPath, [native('mxc.mjs'), '--payload-file', tc.file], { encoding: 'utf8' })
    assert.equal(res.status, 125, `Expected exit 125 for ${tc.name}`)
    assert.equal(fs.existsSync(tc.file), true, `mxc.mjs MUST NOT delete ${tc.name}`)
    assert.equal(fs.readFileSync(tc.file, 'utf8'), tc.content)
  }

  if (process.platform !== 'win32') {
    const preciousTarget = path.join(fx.base, 'precious-mxc-target.json')
    const validStagedBody = JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, spec: stagedSpec, argv: smallArgv })
    fs.writeFileSync(preciousTarget, validStagedBody, { mode: 0o600 })

    const symPath = path.join(cacheDir, 'outer-payload-44444444-2222-4333-8444-555555555555.json')
    fs.symlinkSync(preciousTarget, symPath)
    const symRes = spawnSync(process.execPath, [native('mxc.mjs'), '--payload-file', symPath], { encoding: 'utf8' })
    assert.equal(symRes.status, 125)
    assert.equal(fs.existsSync(preciousTarget), true, 'mxc.mjs must not delete symlink target')
    assert.equal(fs.lstatSync(symPath).isSymbolicLink(), true, 'mxc.mjs must not unlink rejected symlink')

    const hardPath = path.join(cacheDir, 'outer-payload-55555555-2222-4333-8444-555555555555.json')
    fs.linkSync(preciousTarget, hardPath)
    const hardRes = spawnSync(process.execPath, [native('mxc.mjs'), '--payload-file', hardPath], { encoding: 'utf8' })
    assert.equal(hardRes.status, 125)
    assert.equal(fs.existsSync(preciousTarget), true, 'mxc.mjs must not delete hardlink target')
    assert.equal(fs.existsSync(hardPath), true, 'mxc.mjs must not unlink rejected hardlink (nlink > 1)')
  }

  // Subcase D: Backward-compatible small inline args without probeRoot still work, while huge inline args fail closed
  const smallPolicy = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: 'C:\\work',
    directories: ['C:\\state'],
    locations: [],
    excluded: [],
  }
  const inlineVec = sandboxLaunch('mxc-processcontainer', smallPolicy, ['tool', '--ok'])
  assert.equal(inlineVec[0], process.execPath)
  assert.equal(inlineVec[1], native('mxc.mjs'))
  assert.deepEqual(inlineVec.slice(-2), ['tool', '--ok'])

  assert.throws(
    () => sandboxLaunch('mxc-processcontainer', { ...mxcPolicy, probeRoot: undefined, stateDirectory: undefined }, argv),
    /requires private storage outside the workspace/,
  )
})
