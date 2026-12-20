// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { DshBlobStore, exclusivePublishLockPath } from '../adapter/blob-store.mjs'
import { TrackedGraphStore, graphWitnessBinding } from '../graph-presence.mjs'
import { acquireFileLease as rawAcquireFileLease } from '../platform/lease.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  acquireBlobsTxLease,
  beginBlobsTxEpoch,
  finishBlobsTxEpoch,
  flushPendingFileLeases,
  hasLiveBlobsTxWriter,
  hasPendingFileLeases,
  readBlobsTxEpoch,
} from '../platform/store.mjs'
import { WorkflowDatabase } from '../workflow-database.mjs'
import { openWorkflowStorage, storageBinding } from '../workflow-io.mjs'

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


function makeFixture(t, prefix = 'dsh-r15-storage-') {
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

function getDeadPid() {
  const res = spawnSync(process.execPath, ['-e', 'process.exit(0)'], { encoding: 'utf8' })
  assert.equal(res.status, 0)
  assert.ok(Number.isSafeInteger(res.pid) && res.pid > 0)
  return res.pid
}

function hideFlock(t) {
  const origExists = fs.existsSync
  return t.mock.method(fs, 'existsSync', p => {
    if (typeof p === 'string' && p.endsWith('/flock')) return false
    return origExists(p)
  })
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
// 1. [DSH R15 #6 (P2) & Pi R14 #8 (P2)]
//    (a) Meta-only DB (`meta('posix_literal_keys') = '1'`, even when an empty
//        `posix_literal_keys` table is created or pre-exists) MUST preserve
//        `finance\weekly` and `finance/weekly` distinctly across 1st, 2nd, and
//        3rd read-only AND writable reopens!
//    (b) Pre-R13 markerless POSIX stream-only DBs lacking `meta('posix_literal_keys')`
//        MUST NOT blindly reinterpret `streams`/`stream_parts`/`state_history`
//        backslashes on POSIX unless `platform === 'win32'` OR genuine legacy
//        Windows provenance exists in `files` (`files.parent !== path.posix.dirname(files.name)`).
// ---------------------------------------------------------------------------
test('DSH R15 #6 & Pi R14 #8: meta-only DBs (even with empty posix_literal_keys table) and markerless pre-R13 POSIX stream-only DBs preserve finance\\weekly and finance/weekly across 1st, 2nd, and 3rd reopens', async t => {
  if (process.platform === 'win32') return

  // Part A (DSH R15 #6): Meta-only DB across 1st, 2nd, and 3rd readOnly & writable reopens
  for (const precreateEmptyPosixTable of [false, true]) {
    const fx = makeFixture(t, `dsh-r15-6-meta-${precreateEmptyPosixTable ? 'empty-tbl' : 'meta-only'}-`)
    const binding = storageBinding(fx.storageRoot, fx.directory)
    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put('seed.txt', 'seed-bs')
      initDb.appendStream('finance/weekly', 0, Buffer.from('SL-STREAM'))
    } finally {
      initDb.close()
    }
    const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    try {
      raw.exec('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
      raw.prepare("INSERT INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
      if (precreateEmptyPosixTable) {
        raw.exec('CREATE TABLE posix_literal_keys(name TEXT PRIMARY KEY) WITHOUT ROWID')
      }
      const docId = raw.prepare("SELECT doc FROM files WHERE name='seed.txt'").get().doc
      raw.prepare("INSERT INTO streams(name, size) VALUES('finance\\weekly', 7)").run()
      raw.prepare("INSERT INTO stream_parts(name, at, doc) VALUES('finance\\weekly', 0, ?)").run(docId)
    } finally {
      raw.close()
    }

    // 1st, 2nd, AND 3rd reopens (each alternating readOnly + writable)
    for (let round = 1; round <= 3; round++) {
      for (const readOnly of [true, false]) {
        const db = new WorkflowDatabase(fx.directory, binding, { readOnly, platform: 'linux' })
        try {
          assert.equal(db.readStream('finance\\weekly').toString(), 'seed-bs', `round ${round} ro=${readOnly}: finance\\weekly preserved`)
          assert.equal(db.readStream('finance/weekly').toString(), 'SL-STREAM', `round ${round} ro=${readOnly}: finance/weekly preserved`)
        } finally {
          db.close()
        }
      }
    }

    // Also verify single-stream meta-only DB (ONLY `finance\weekly`, no `finance/weekly`) is NEVER renamed
    const fxSingle = makeFixture(t, `dsh-r15-6-single-${precreateEmptyPosixTable ? 'empty-tbl' : 'meta-only'}-`)
    const initSingle = new WorkflowDatabase(fxSingle.directory, binding, { create: true })
    try {
      initSingle.put('seed.txt', 'only-bs')
    } finally {
      initSingle.close()
    }
    const rawSingle = new DatabaseSync(path.join(fxSingle.directory, 'workflow.sqlite'))
    try {
      rawSingle.exec('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
      rawSingle.prepare("INSERT INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
      if (precreateEmptyPosixTable) {
        rawSingle.exec('CREATE TABLE posix_literal_keys(name TEXT PRIMARY KEY) WITHOUT ROWID')
      }
      const docId = rawSingle.prepare("SELECT doc FROM files WHERE name='seed.txt'").get().doc
      rawSingle.prepare("INSERT INTO streams(name, size) VALUES('finance\\weekly', 7)").run()
      rawSingle.prepare("INSERT INTO stream_parts(name, at, doc) VALUES('finance\\weekly', 0, ?)").run(docId)
    } finally {
      rawSingle.close()
    }
    for (let round = 1; round <= 3; round++) {
      for (const readOnly of [true, false]) {
        const db = new WorkflowDatabase(fxSingle.directory, binding, { readOnly, platform: 'linux' })
        try {
          assert.equal(db.readStream('finance\\weekly').toString(), 'only-bs', `single round ${round} ro=${readOnly}`)
          assert.equal(db.readStream('finance/weekly').toString(), '', `single round ${round} ro=${readOnly}: must NOT rename to finance/weekly`)
        } finally {
          db.close()
        }
      }
    }
  }

  // Part B (Pi R14 #8): Pre-R13 markerless POSIX stream-only DB (ZERO `meta`, ZERO `posix_literal_keys`, ZERO `files` rows!)
  {
    const fx = makeFixture(t, 'dsh-r15-pir14-8-markerless-streams-')
    const binding = storageBinding(fx.storageRoot, fx.directory)
    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put('tmp.txt', 'BS-DATA')
      initDb.appendStream('finance/weekly', 0, Buffer.from('SL-DATA'))
      const docId = initDb.info('tmp.txt').doc
      initDb.q("INSERT INTO streams(name, size) VALUES('finance\\weekly', 7)").run()
      initDb.q("INSERT INTO stream_parts(name, at, doc) VALUES('finance\\weekly', 0, ?)").run(docId)
      initDb.remove('tmp.txt')
    } finally {
      initDb.close()
    }
    fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })

    // Verify zero meta, zero posix_literal_keys, zero files rows before reopen!
    const preCheck = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'), { readOnly: true })
    try {
      assert.equal(preCheck.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get(), undefined)
      assert.equal(preCheck.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='posix_literal_keys'").get(), undefined)
      assert.equal(preCheck.prepare('SELECT count(*) AS n FROM files').get().n, 0)
    } finally {
      preCheck.close()
    }

    // 1. Read-only open via BOTH openWorkflowStorage AND bare WorkflowDatabase (zero mutation, zero collision!)
    const roStorage = openWorkflowStorage({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      platform: 'linux',
      readOnly: true,
    })
    try {
      assert.equal(roStorage.db.readStream('finance\\weekly').toString(), 'BS-DATA')
      assert.equal(roStorage.db.readStream('finance/weekly').toString(), 'SL-DATA')
    } finally {
      roStorage.close()
    }
    const roBare = new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'linux' })
    try {
      assert.equal(roBare.readStream('finance\\weekly').toString(), 'BS-DATA')
      assert.equal(roBare.readStream('finance/weekly').toString(), 'SL-DATA')
    } finally {
      roBare.close()
    }

    // 2. Opening the same DB with `platform: 'win32'` still enforces Windows separator collision!
    assert.throws(
      () => new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'win32' }),
      { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
    )

    // 3. Writable reopens (1st, 2nd, 3rd) via openWorkflowStorage AND bare WorkflowDatabase preserve both streams!
    for (let round = 1; round <= 3; round++) {
      const rwStorage = openWorkflowStorage({
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'sqlite',
        platform: 'linux',
      })
      try {
        assert.equal(rwStorage.db.readStream('finance\\weekly').toString(), 'BS-DATA', `markerless writable round ${round}`)
        assert.equal(rwStorage.db.readStream('finance/weekly').toString(), 'SL-DATA', `markerless writable round ${round}`)
      } finally {
        rwStorage.close()
      }
      const roAgain = new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'linux' })
      try {
        assert.equal(roAgain.readStream('finance\\weekly').toString(), 'BS-DATA')
        assert.equal(roAgain.readStream('finance/weekly').toString(), 'SL-DATA')
      } finally {
        roAgain.close()
      }
    }
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R15 #7 (P2)]
//    Legacy SQLite migration MUST keep `display_index` foreign keys intact
//    across ALL migration branches (meta-only, meta + empty posix_literal_keys,
//    unstamped POSIX, and win32) without failing with SQLite error 787!
// ---------------------------------------------------------------------------
test('DSH R15 #7: legacy Windows execution-view-v1 migration migrates referencing display_index cleanly in FK-safe order with zero PRAGMA foreign_key_check violations', t => {
  if (process.platform === 'win32') return
  const itemId = '11111111-1111-4111-8111-111111111111'
  const legacyKey = `execution-view-v1\\${itemId}.json`
  const canonicalSlashKey = `execution-view-v1/${itemId}.json`
  const payload = JSON.stringify({
    id: itemId,
    key: 'unit-1',
    sequence: 1,
    revision: 1,
    state: 'ACTIVE',
  })

  for (const variant of ['meta-only', 'meta-and-empty-table', 'unstamped-posix', 'win32']) {
    const fx = makeFixture(t, `dsh-r15-7-${variant}-`)
    const binding = `binding-${variant}`
    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put(canonicalSlashKey, payload)
    } finally {
      initDb.close()
    }

    // Rewrite `files` + `display_index` into genuine legacy Windows backslash form
    const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    try {
      raw.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
      raw.prepare("UPDATE files SET name=?, parent='execution-view-v1' WHERE name=?").run(legacyKey, canonicalSlashKey)
      raw.prepare('UPDATE display_index SET name=? WHERE name=?').run(legacyKey, canonicalSlashKey)
      if (variant === 'meta-only' || variant === 'meta-and-empty-table') {
        raw.exec('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
        raw.prepare("INSERT INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
      }
      if (variant === 'meta-and-empty-table') {
        raw.exec('CREATE TABLE posix_literal_keys(name TEXT PRIMARY KEY) WITHOUT ROWID')
      }
      raw.exec('COMMIT')
    } finally {
      raw.close()
    }

    const openOpts = variant === 'win32'
      ? { platform: 'win32' }
      : { platform: 'linux', preservePosixBackslash: variant === 'unstamped-posix' }

    // 1. Read-only open exposes migrated `files` AND `display_index` via TEMP VIEWs!
    const ro = new WorkflowDatabase(fx.directory, binding, { ...openOpts, readOnly: true })
    try {
      assert.equal(ro.read(canonicalSlashKey).toString(), payload, `${variant}: ro files view`)
      const diRow = ro.q('SELECT name, id, state FROM display_index WHERE name=?').get(canonicalSlashKey)
      assert.deepEqual({ ...diRow }, { name: canonicalSlashKey, id: itemId, state: 'ACTIVE' }, `${variant}: ro display_index view`)
    } finally {
      ro.close()
    }

    // 2. Writable open MUST succeed with ZERO SQLite error 787 (`FOREIGN KEY constraint failed`)!
    const rw = new WorkflowDatabase(fx.directory, binding, { ...openOpts, readOnly: false })
    try {
      assert.equal(rw.read(canonicalSlashKey).toString(), payload, `${variant}: rw files migrated`)
      const diRow = rw.q('SELECT name, id, state FROM display_index WHERE name=?').get(canonicalSlashKey)
      assert.deepEqual({ ...diRow }, { name: canonicalSlashKey, id: itemId, state: 'ACTIVE' }, `${variant}: rw display_index migrated`)
      const fkViolations = rw.q('PRAGMA foreign_key_check').all()
      assert.deepEqual(fkViolations, [], `${variant}: PRAGMA foreign_key_check must return 0 rows`)
    } finally {
      rw.close()
    }

    // 3. Raw SQLite verification after close
    const verify = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'), { readOnly: true })
    try {
      assert.deepEqual(verify.prepare('PRAGMA foreign_key_check').all(), [])
      assert.deepEqual(
        verify.prepare('SELECT name, parent FROM files').all().map(r => ({ ...r })),
        [{ name: canonicalSlashKey, parent: 'execution-view-v1' }],
      )
      assert.deepEqual(
        verify.prepare('SELECT name, id FROM display_index').all().map(r => ({ ...r })),
        [{ name: canonicalSlashKey, id: itemId }],
      )
    } finally {
      verify.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 3. [DSH R15 #8 (P2)]
//    `evidence.same()` on Windows (`win32`) MUST NOT climb out of an existing
//    empty (or non-ASCII-letter) case-sensitive directory `Box` to its
//    case-insensitive parent!
// ---------------------------------------------------------------------------
test('DSH R15 #8: evidence.same on win32 never climbs out of an existing empty case-sensitive Box directory to its case-insensitive parent', async t => {
  if (process.platform === 'win32') return
  const fx = makeFixture(t, 'dsh-r15-8-win32-cs-box-')

  for (const root of [fx.projectRoot, fx.directory]) {
    // Parent root has an ASCII-cased file (proving parent itself is case-insensitive in our mock)
    fs.writeFileSync(path.join(root, 'README.txt'), 'parent-ci', { mode: 0o600 })
    // Empty case-sensitive child dir `Box`
    fs.mkdirSync(path.join(root, 'Box'), { mode: 0o700 })
    // Case-sensitive child dir with only digits (no ASCII letters to probe!)
    fs.mkdirSync(path.join(root, 'BoxDigits'), { mode: 0o700 })
    fs.writeFileSync(path.join(root, 'BoxDigits', '123.txt'), 'digits-only', { mode: 0o600 })
    // Proven case-insensitive sibling dir `CiBox` with existing cased file
    fs.mkdirSync(path.join(root, 'CiBox'), { mode: 0o700 })
    fs.writeFileSync(path.join(root, 'CiBox', 'Existing.txt'), 'ci-box-file', { mode: 0o600 })
  }

  // Simulate NTFS where `projectRoot` and `directory` and `CiBox` are case-insensitive,
  // while `Box` and `BoxDigits` have per-directory NTFS case sensitivity enabled!
  const mapWin32Path = (rootDir, p) => {
    const prefix = rootDir + path.sep
    if (p !== rootDir && !p.startsWith(prefix)) return null
    if (p === rootDir) return rootDir
    const segs = p.slice(prefix.length).split(path.sep)
    const firstLower = segs[0].toLowerCase()
    if (firstLower === 'readme.txt' && segs.length === 1) {
      return path.join(rootDir, 'README.txt')
    }
    if (firstLower === 'box') {
      // Parent folds `box` -> `Box`, but INSIDE `Box` lookup is strictly case-sensitive!
      return path.join(rootDir, 'Box', ...segs.slice(1))
    }
    if (firstLower === 'boxdigits') {
      return path.join(rootDir, 'BoxDigits', ...segs.slice(1))
    }
    if (firstLower === 'cibox') {
      if (segs.length === 2 && segs[1].toLowerCase() === 'existing.txt') {
        return path.join(rootDir, 'CiBox', 'Existing.txt')
      }
      return path.join(rootDir, 'CiBox', ...segs.slice(1))
    }
    return p
  }
  const mapPath = p => {
    if (typeof p !== 'string') return p
    return mapWin32Path(fx.projectRoot, p) ?? mapWin32Path(fx.directory, p) ?? p
  }

  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const origReaddir = fs.readdirSync
  const origRealpath = fs.realpathSync
  const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapPath(p), opts))
  const statSpy = t.mock.method(fs, 'statSync', (p, opts) => origStat(mapPath(p), opts))
  const readdirSpy = t.mock.method(fs, 'readdirSync', (p, ...rest) => origReaddir(mapPath(p), ...rest))
  const realpathSpy = t.mock.method(fs, 'realpathSync', (p, ...rest) => origRealpath(mapPath(p), ...rest))

  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'files',
    platform: 'win32',
    readOnly: true,
  })
  try {
    for (const scope of ['workspace', 'ledger']) {
      // Exact DSH R15 #8 counterexample: empty CS `Box` inside CI parent -> MUST be false!
      assert.equal(
        adapter.evidence.same(scope, 'Box/Report.txt', 'Box/report.txt'),
        false,
        `${scope}: empty case-sensitive Box must NOT borrow parent CI flag`,
      )
      // Missing nested dir under empty CS `Box` -> MUST also be false!
      assert.equal(
        adapter.evidence.same(scope, 'Box/Sub/Report.txt', 'Box/Sub/report.txt'),
        false,
        `${scope}: missing subdir under empty CS Box must remain false`,
      )
      // CS dir containing only non-ASCII-letter entry `123.txt` -> MUST also be false!
      assert.equal(
        adapter.evidence.same(scope, 'BoxDigits/Report.txt', 'BoxDigits/report.txt'),
        false,
        `${scope}: CS BoxDigits without ASCII letters must NOT climb to parent`,
      )
      // Exact identical missing path inside `Box` stays true
      assert.equal(adapter.evidence.same(scope, 'Box/Report.txt', 'Box/Report.txt'), true)
      // Proven CI sibling dir `CiBox` STILL recognizes both existing AND missing case aliases!
      assert.equal(
        adapter.evidence.same(scope, 'CiBox/Existing.txt', 'CiBox/existing.txt'),
        true,
        `${scope}: existing single-link file in CI CiBox must still compare equal by (dev, ino)`,
      )
      assert.equal(
        adapter.evidence.same(scope, 'CiBox/Future.txt', 'CiBox/future.txt'),
        true,
        `${scope}: missing files inside proven-CI CiBox still fold equal`,
      )
      // Parent dir itself (proven CI via README.txt) still recognizes parent-level missing aliases
      assert.equal(
        adapter.evidence.same(scope, 'ParentFuture.txt', 'parentfuture.txt'),
        true,
        `${scope}: parent CI directory still folds its own direct children`,
      )
    }
  } finally {
    await adapter.close()
    lstatSpy.mock.restore()
    statSpy.mock.restore()
    readdirSpy.mock.restore()
    realpathSpy.mock.restore()
  }
})

// ---------------------------------------------------------------------------
// 4. [Proactive Cross-Pollination — Pi R14 #2 (P1)]
//    Darwin SQLite ledger evidence MUST NEVER verify wrong bytes (`SQL` vs
//    physical `disk` shadow)!
// ---------------------------------------------------------------------------
test('Pi R14 #2 (P1): Darwin SQLite ledger evidence checks SQLite exact key first without realpathSync case rewriting and verifies physical disk shadow bytes for report.txt', async t => {
  if (process.platform === 'win32') return

  for (const realpathMode of ['disk-canonical', 'preserve-input']) {
    const fx = makeFixture(t, `dsh-r15-pir14-2-darwin-${realpathMode}-`)

    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      platform: 'darwin',
    })
    // Write SQLite rows for `Report.txt` and `SubDir/Report.txt`
    adapter.blobs.writeBytes('Report.txt', Buffer.from('SQL'))
    adapter.blobs.writeBytes('SubDir/Report.txt', Buffer.from('SQL-NESTED'))
    // Plant physical shadow files on disk with DIFFERENT bytes (`disk` / `disk-nested`)
    // AND a disk-only file `DiskOnly.txt` absent from SQLite
    fs.writeFileSync(path.join(fx.directory, 'Report.txt'), 'disk', { mode: 0o600 })
    fs.mkdirSync(path.join(fx.directory, 'SubDir'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(fx.directory, 'SubDir', 'Report.txt'), 'disk-nested', { mode: 0o600 })
    fs.writeFileSync(path.join(fx.directory, 'DiskOnly.txt'), 'only-disk', { mode: 0o600 })

    const mapDarwin = p => {
      if (typeof p !== 'string') return p
      const prefix = fx.directory + path.sep
      if (!p.startsWith(prefix)) return p
      const segs = p.slice(prefix.length).split(path.sep).map(seg => {
        const lower = seg.normalize('NFC').toLowerCase()
        if (lower === 'report.txt') return 'Report.txt'
        if (lower === 'subdir') return 'SubDir'
        if (lower === 'diskonly.txt') return 'DiskOnly.txt'
        return seg
      })
      return path.join(fx.directory, ...segs)
    }

    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const origOpen = fs.openSync
    const origReadFile = fs.readFileSync
    const origReaddir = fs.readdirSync
    const origRealpath = fs.realpathSync
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapDarwin(p), opts))
    const statSpy = t.mock.method(fs, 'statSync', (p, opts) => origStat(mapDarwin(p), opts))
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapDarwin(p), flags, mode))
    const readFileSpy = t.mock.method(fs, 'readFileSync', (p, ...rest) => origReadFile(mapDarwin(p), ...rest))
    const readdirSpy = t.mock.method(fs, 'readdirSync', (p, ...rest) => origReaddir(mapDarwin(p), ...rest))
    const realpathSpy = t.mock.method(fs, 'realpathSync', (p, ...rest) => {
      const mapped = mapDarwin(p)
      const canonical = origRealpath(mapped, ...rest)
      if (realpathMode === 'preserve-input' && typeof p === 'string' && mapped !== p) {
        return path.resolve(p)
      }
      return canonical
    })

    try {
      const shaSql = sha256('SQL')
      const shaDisk = sha256('disk')
      const shaSqlNested = sha256('SQL-NESTED')
      const shaDiskNested = sha256('disk-nested')
      const shaOnlyDisk = sha256('only-disk')

      // 1. Lowercase `report.txt`: absent in SQLite -> MUST read & verify physical `disk` bytes!
      assert.equal(adapter.blobs.readText('report.txt'), 'disk', `${realpathMode}: blobs.readText('report.txt')`)
      assert.equal(adapter.evidence.readText('ledger', 'report.txt'), 'disk', `${realpathMode}: evidence.readText must read disk, never SQL`)

      const verifiedDisk = adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'report.txt', sha256: shaDisk })
      assert.equal(verifiedDisk.sha256, shaDisk, `${realpathMode}: verify must accept sha256('disk')`)
      assert.throws(
        () => adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'report.txt', sha256: shaSql }),
        { code: 'ARTIFACT_CHANGED_OR_HASH_MISMATCH' },
        `${realpathMode}: verify('report.txt', sha256('SQL')) MUST fail!`,
      )

      const curDisk = adapter.evidence.current('ledger', { kind: 'artifact', ref: 'report.txt', sha256: shaDisk })
      assert.equal(curDisk.status, 'UNCHANGED')
      assert.equal(curDisk.currentSha256, shaDisk)
      const curWrong = adapter.evidence.current('ledger', { kind: 'artifact', ref: 'report.txt', sha256: shaSql })
      assert.equal(curWrong.status, 'CHANGED')
      assert.equal(curWrong.currentSha256, shaDisk)

      // 2. Exact SQLite key `Report.txt` STILL reads & verifies `'SQL'`!
      assert.equal(adapter.blobs.readText('Report.txt'), 'SQL')
      assert.equal(adapter.evidence.readText('ledger', 'Report.txt'), 'SQL')
      assert.equal(adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'Report.txt', sha256: shaSql }).sha256, shaSql)
      assert.throws(
        () => adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'Report.txt', sha256: shaDisk }),
        { code: 'ARTIFACT_CHANGED_OR_HASH_MISMATCH' },
      )

      // 3. Nested dir case difference (`subdir/Report.txt` & `subdir/report.txt` vs SQLite `SubDir/Report.txt`)!
      for (const nestedRef of ['subdir/Report.txt', 'subdir/report.txt']) {
        assert.equal(adapter.blobs.readText(nestedRef), 'disk-nested')
        assert.equal(adapter.evidence.readText('ledger', nestedRef), 'disk-nested')
        assert.equal(
          adapter.evidence.verify('ledger', { kind: 'artifact', ref: nestedRef, sha256: shaDiskNested }).sha256,
          shaDiskNested,
        )
        assert.throws(
          () => adapter.evidence.verify('ledger', { kind: 'artifact', ref: nestedRef, sha256: shaSqlNested }),
          { code: 'ARTIFACT_CHANGED_OR_HASH_MISMATCH' },
        )
        assert.equal(adapter.evidence.same('ledger', 'SubDir/Report.txt', nestedRef), false)
      }

      // 4. `evidence.same('ledger', 'Report.txt', 'report.txt')` MUST return `false` (SQLite vs disk)!
      assert.equal(adapter.evidence.same('ledger', 'Report.txt', 'report.txt'), false, `${realpathMode}: SQLite vs physical shadow must be false`)
      assert.equal(adapter.evidence.same('ledger', 'Report.txt', path.join(fx.directory, 'Report.txt')), true)

      // 5. Control: Disk-only file (neither spelling in SQLite) still aliases on CI Darwin!
      assert.equal(adapter.evidence.same('ledger', 'DiskOnly.txt', 'diskonly.txt'), true)
      assert.equal(adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'diskonly.txt', sha256: shaOnlyDisk }).sha256, shaOnlyDisk)
    } finally {
      lstatSpy.mock.restore()
      statSpy.mock.restore()
      openSpy.mock.restore()
      readFileSpy.mock.restore()
      readdirSpy.mock.restore()
      realpathSpy.mock.restore()
      await adapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 5. [Proactive Cross-Pollination — Pi R14 #6 (P2) & OC R12 #5 (P2)]
//    Retain & retry ALL files-mode leases on transient `release()` `EIO`:
//    (a) per-key publish lease (`.exclusive-publish-*.lock`)
//    (b) writable blob reader (`.blobs-tx.lock` in `#withFilesReadIsolation`)
//    (c) ledger `.blobs-tx.lock` in `FileGraphStore.#commit`
//    (d) ledger CAS `.transaction-graph.lock` (primary + witness) in `FileGraphStore.#commit`
// ---------------------------------------------------------------------------
test('Pi R14 #6 & OC R12 #5: per-key publish lease, writable blob reader lease, ledger blob lease, and ledger CAS leases retain and retry on release EIO across ops and adapter.close()', async t => {
  if (process.platform === 'win32') return

  // Part A: Per-key publish lease (`.exclusive-publish-*.lock`)
  {
    const fx = makeFixture(t, 'dsh-r15-pir14-6-perkey-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    const keyFull = path.join(fx.directory, 'sub', 'item.txt')
    const keyLockOwner = exclusivePublishLockPath(keyFull) + '.owner'
    const flockSpy = hideFlock(t)
    try {
      const origUnlink = fs.unlinkSync
      let failRemaining = 2 // EIO on writeBytes release AND on 1st adapter.close()
      const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
        if (failRemaining > 0 && path.resolve(String(p)) === keyLockOwner) {
          failRemaining--
          throw Object.assign(new Error('EIO: transient unlink on per-key publish lock'), { code: 'EIO' })
        }
        return origUnlink(p)
      })
      try {
        assert.throws(
          () => adapter.blobs.writeBytes('sub/item.txt', Buffer.from('v1')),
          { code: 'EIO' },
        )
        assert.equal(fs.existsSync(keyLockOwner), true, 'per-key .owner must remain stranded after EIO')
        assert.equal(hasPendingFileLeases(fx.directory), true)
        assert.throws(
          () => rawAcquireFileLease(exclusivePublishLockPath(keyFull), { busy: 'EBUSY', nativeLock: false }),
          { code: 'EBUSY' },
        )
        // 1st adapter.close() hits 2nd EIO -> adapter MUST stay unclosed!
        await assert.rejects(() => adapter.close(), { code: 'EIO' })
        assert.equal(fs.existsSync(keyLockOwner), true)
      } finally {
        unlinkSpy.mock.restore()
      }

      // Next writeBytes on the SAME key drains the stranded per-key lease and SUCCEEDS (zero EBUSY!)
      adapter.blobs.writeBytes('sub/item.txt', Buffer.from('v2'))
      assert.equal(fs.existsSync(keyLockOwner), false)
      assert.equal(adapter.blobs.readText('sub/item.txt'), 'v2')
      await adapter.close()
      assert.equal(hasPendingFileLeases(fx.directory), false)
    } finally {
      flockSpy.mock.restore()
    }
  }

  // Part B (OC R12 #5): Writable blob reader (`#withFilesReadIsolation`) retains failed release() EIO
  {
    const fx = makeFixture(t, 'dsh-r15-ocr12-5-reader-lease-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    adapter.blobs.writeBytes('doc.txt', Buffer.from('readable'))
    const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
    const flockSpy = hideFlock(t)
    try {
      const origUnlink = fs.unlinkSync
      let failRemaining = 2
      const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
        if (failRemaining > 0 && path.resolve(String(p)) === ownerPath) {
          failRemaining--
          throw Object.assign(new Error('EIO: reader release unlink'), { code: 'EIO' })
        }
        return origUnlink(p)
      })
      try {
        assert.throws(() => adapter.blobs.readText('doc.txt'), { code: 'EIO' })
        assert.equal(fs.existsSync(ownerPath), true)
        assert.equal(hasPendingFileLeases(fx.directory), true)
        await assert.rejects(() => adapter.close(), { code: 'EIO' })
        assert.equal(fs.existsSync(ownerPath), true)
      } finally {
        unlinkSpy.mock.restore()
      }
      // 2nd close() drains the stranded reader lease!
      await adapter.close()
      assert.equal(fs.existsSync(ownerPath), false)
      assert.equal(hasPendingFileLeases(fx.directory), false)
    } finally {
      flockSpy.mock.restore()
    }
  }

  // Part C & D: Ledger `.blobs-tx.lock`, primary `.transaction-graph.lock`, AND witness `.transaction-graph.lock`
  for (const targetLock of ['blobs', 'primary-cas', 'witness-cas']) {
    const fx = makeFixture(t, `dsh-r15-pir14-6-ledger-${targetLock}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    const ledger = adapter.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'dynamic-context.json')
    const witnessDir = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding)
    const lockOwnerPath = targetLock === 'blobs'
      ? path.join(fx.directory, '.blobs-tx.lock.owner')
      : targetLock === 'primary-cas'
        ? path.join(fx.directory, '.transaction-graph.lock.owner')
        : path.join(witnessDir, '.transaction-graph.lock.owner')
    const flockSpy = hideFlock(t)
    try {
      const origUnlink = fs.unlinkSync
      let seenUnlinks = 0
      let failRemaining = 1
      // For `witness-cas`, the 1st unlink is PREPARED and the 2nd unlink is COMMITTED (finalize).
      // Injecting EIO on the COMMITTED finalize release keeps the witness `.owner` stranded after CAS!
      const targetNth = targetLock === 'witness-cas' ? 2 : 1
      const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
        if (path.resolve(String(p)) === lockOwnerPath) {
          seenUnlinks++
          if (seenUnlinks >= targetNth && failRemaining > 0) {
            failRemaining--
            throw Object.assign(new Error(`EIO: transient release on ${targetLock}`), { code: 'EIO' })
          }
        }
        return origUnlink(p)
      })
      try {
        assert.throws(
          () => ledger.compareAndSwap(0, () => ({ revision: 1, tag: targetLock })),
          { code: 'EIO' },
          `${targetLock}: EIO on lease.release must propagate`,
        )
      } finally {
        unlinkSpy.mock.restore()
      }

      assert.equal(fs.existsSync(lockOwnerPath), true, `${targetLock}: owner sentinel must still exist`)
      assert.equal(hasPendingFileLeases(targetLock === 'witness-cas' ? witnessDir : fx.directory), true)

      // Next ledger CAS MUST drain the stranded lease and SUCCEED (zero EBUSY / CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL!)
      const doc2 = ledger.compareAndSwap(1, () => ({ revision: 2, tag: `${targetLock}-v2` }))
      assert.equal(doc2.revision, 2)
      assert.equal(fs.existsSync(lockOwnerPath), false, `${targetLock}: owner sentinel must be cleaned after retry`)

      // Now inject EIO again and verify `adapter.close()` drains it (including witness dir!)
      let closeSeen = 0
      let closeFail = 2
      const unlinkSpy2 = t.mock.method(fs, 'unlinkSync', p => {
        if (path.resolve(String(p)) === lockOwnerPath) {
          closeSeen++
          if (closeSeen >= targetNth && closeFail > 0) {
            closeFail--
            throw Object.assign(new Error(`EIO: close retry on ${targetLock}`), { code: 'EIO' })
          }
        }
        return origUnlink(p)
      })
      try {
        assert.throws(
          () => ledger.compareAndSwap(2, () => ({ revision: 3, tag: `${targetLock}-v3` })),
          { code: 'EIO' },
        )
        assert.equal(fs.existsSync(lockOwnerPath), true)
        await assert.rejects(() => adapter.close(), { code: 'EIO' })
        assert.equal(fs.existsSync(lockOwnerPath), true)
      } finally {
        unlinkSpy2.mock.restore()
      }
      await adapter.close()
      assert.equal(fs.existsSync(lockOwnerPath), false, `${targetLock}: second adapter.close() must clean stranded sentinel`)
      assert.equal(hasPendingFileLeases(fx.directory), false)
      assert.equal(hasPendingFileLeases(witnessDir), false)
    } finally {
      flockSpy.mock.restore()
      flushPendingFileLeases(fx.directory)
      flushPendingFileLeases(witnessDir)
    }
  }
})

// ---------------------------------------------------------------------------
// 6. [Proactive Cross-Pollination — Pi R14 #7 (P2)]
//    Dead writer's surviving `.blobs-tx.lock.owner` sentinel MUST NOT block
//    read-only access to an ALREADY-COMMITTED EVEN epoch!
// ---------------------------------------------------------------------------
test('Pi R14 #7: dead-PID .blobs-tx.lock.owner sentinel on committed even epoch allows immediate read-only access without EBUSY/WORKFLOW_STORAGE_BUSY', t => {
  if (process.platform === 'win32') return
  const fx = makeFixture(t, 'dsh-r15-pir14-7-dead-even-')
  const rw = new DshBlobStore({ directory: fx.directory, filesMode: true })
  rw.writeBytes('report.txt', Buffer.from('committed-even-data'))
  const ro = new DshBlobStore({ directory: fx.directory, filesMode: true, readOnly: true })
  const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
  const epochPath = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)

  // Confirm committed EVEN epoch (`seq === 2`)
  const epoch = readBlobsTxEpoch(fx.directory)
  assert.equal(epoch.seq % 2, 0)

  // Plant a dead-PID `.blobs-tx.lock.owner` sentinel (writer crashed after even-epoch commit!)
  const deadPid = getDeadPid()
  fs.writeFileSync(
    ownerPath,
    JSON.stringify({
      host: os.hostname(),
      pid: deadPid,
      token: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      acquiredAt: Date.now() - 10000,
    }),
    { mode: 0o600 },
  )
  assert.equal(hasLiveBlobsTxWriter(fx.directory), false)

  // Read-only access MUST succeed IMMEDIATELY with ZERO Atomics.wait retries!
  const origWait = Atomics.wait
  let waitCalls = 0
  const waitSpy = t.mock.method(Atomics, 'wait', (...args) => {
    waitCalls++
    return origWait(...args)
  })
  try {
    assert.equal(ro.readText('report.txt'), 'committed-even-data')
    assert.equal(ro.exists('report.txt'), true)
    assert.equal(ro.stat('report.txt').size, 'committed-even-data'.length)
    assert.deepEqual(ro.list(''), ['report.txt'])
    assert.equal(Buffer.from(ro.readRange('report.txt', 0, 9)).toString(), 'committed')
    assert.equal(ro.usageBytes(''), 'committed-even-data'.length)
    assert.equal(waitCalls, 0, 'dead-PID sentinel on committed even epoch must succeed immediately with zero waits')
  } finally {
    waitSpy.mock.restore()
  }

  // Control A: LIVE writer holding `.blobs-tx.lock` on even epoch STILL blocks with WORKFLOW_STORAGE_BUSY!
  fs.unlinkSync(ownerPath)
  const liveLease = acquireBlobsTxLease(fx.directory)
  try {
    assert.equal(hasLiveBlobsTxWriter(fx.directory), true)
    assert.throws(() => ro.readText('report.txt'), { code: 'WORKFLOW_STORAGE_BUSY' })
  } finally {
    liveLease.release()
  }

  // Control B: Dead-PID sentinel on ODD epoch STILL immediately throws WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
  fs.writeFileSync(
    epochPath,
    JSON.stringify({ seq: 3, txId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' }) + '\n',
    { mode: 0o600 },
  )
  fs.writeFileSync(
    ownerPath,
    JSON.stringify({
      host: os.hostname(),
      pid: deadPid,
      token: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      acquiredAt: Date.now() - 10000,
    }),
    { mode: 0o600 },
  )
  assert.throws(() => ro.readText('report.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
})

// ---------------------------------------------------------------------------
// 7. [Proactive Cross-Pollination — OC R12 #1 (P1)]
//    Atomic SQLite snapshot for `meta('posix_literal_keys')` + `repairLegacyPaths()`
// ---------------------------------------------------------------------------
test('OC R12 #1 (P1): WorkflowDatabase reads meta(posix_literal_keys) and migrates legacy rows inside one atomic SQLite snapshot defeating concurrent writer race', t => {
  if (process.platform === 'win32') return

  // Part A: Writable opener races with concurrent writer committing `meta('posix_literal_keys') = '1'`
  // + `finance\weekly` + `finance/weekly` right BEFORE opener enters `BEGIN IMMEDIATE`!
  {
    const fx = makeFixture(t, 'dsh-r15-ocr12-1-writable-race-')
    const binding = 'ocr12-1-binding'
    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put('seed.txt', 'hello')
      initDb.appendStream('finance/weekly', 0, Buffer.from('SL-RACE'))
    } finally {
      initDb.close()
    }
    const seedRaw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    let seedDocId
    try {
      seedDocId = seedRaw.prepare("SELECT doc FROM files WHERE name='seed.txt'").get().doc
      // Plant a genuine legacy Windows file row so Phase 1 decides writable migration is needed!
      seedRaw.prepare(
        "INSERT INTO files(name, parent, doc, generation, updated, origin) VALUES('legacy\\old.txt', 'legacy', ?, 1, 1000, 'public')",
      ).run(seedDocId)
    } finally {
      seedRaw.close()
    }

    // Intercept the FIRST `BEGIN IMMEDIATE` in Opener A and have a separate SQLite connection
    // commit `meta('posix_literal_keys') = '1'` + `streams('finance\\weekly')` right BEFORE it!
    const origExec = DatabaseSync.prototype.exec
    let racerCommitted = false
    const execSpy = t.mock.method(DatabaseSync.prototype, 'exec', function (sql) {
      if (!racerCommitted && sql === 'BEGIN IMMEDIATE') {
        racerCommitted = true
        const racer = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
        try {
          racer.exec('PRAGMA busy_timeout=1500; BEGIN IMMEDIATE')
          racer.exec('CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
          racer.prepare("INSERT OR REPLACE INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
          racer.prepare("INSERT INTO streams(name, size) VALUES('finance\\weekly', 5)").run()
          racer.prepare("INSERT INTO stream_parts(name, at, doc) VALUES('finance\\weekly', 0, ?)").run(seedDocId)
          racer.exec('COMMIT')
        } finally {
          racer.close()
        }
      }
      return origExec.call(this, sql)
    })

    let opener
    try {
      opener = new WorkflowDatabase(fx.directory, binding, { platform: 'linux' })
      assert.equal(racerCommitted, true, 'concurrent writer race hook must have fired')
      // Opener A re-read `meta('posix_literal_keys') = '1'` atomically under BEGIN IMMEDIATE:
      // BOTH `finance\weekly` AND `finance/weekly` survive untouched, AND `legacy\old.txt` migrated!
      assert.equal(opener.readStream('finance\\weekly').toString(), 'hello')
      assert.equal(opener.readStream('finance/weekly').toString(), 'SL-RACE')
      assert.equal(opener.read('legacy/old.txt').toString(), 'hello')
    } finally {
      execSpy.mock.restore()
      opener?.close()
    }
  }

  // Part B: Read-only opener inspects `meta` + tables inside ONE single `BEGIN` WAL snapshot
  {
    const fx = makeFixture(t, 'dsh-r15-ocr12-1-readonly-snap-')
    const binding = 'ocr12-1-ro-binding'
    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put('seed.txt', 'hello')
      initDb.appendStream('finance/weekly', 0, Buffer.from('SL-RO'))
    } finally {
      initDb.close()
    }
    const seedRaw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    let seedDocId
    try {
      seedDocId = seedRaw.prepare("SELECT doc FROM files WHERE name='seed.txt'").get().doc
    } finally {
      seedRaw.close()
    }

    // Intercept the FIRST `sqlite_master` read for `meta` inside the read-only snapshot and have
    // a concurrent writer commit `meta('posix_literal_keys') = '1'` + `finance\weekly` mid-open!
    // Because the read-only opener holds ONE single `BEGIN` WAL snapshot, it MUST see a consistent
    // pre-commit snapshot (zero split view, zero WORKFLOW_STORAGE_KEY_COLLISION!).
    const origPrepare = DatabaseSync.prototype.prepare
    let racerRan = false
    const prepSpy = t.mock.method(DatabaseSync.prototype, 'prepare', function (sql) {
      const stmt = origPrepare.call(this, sql)
      if (!racerRan && typeof sql === 'string' && sql.includes("name='meta'")) {
        const origGet = stmt.get.bind(stmt)
        stmt.get = (...args) => {
          const out = origGet(...args)
          if (!racerRan) {
            racerRan = true
            const racer = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
            try {
              racer.exec('PRAGMA busy_timeout=1500; BEGIN IMMEDIATE')
              racer.exec('CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
              racer.prepare("INSERT OR REPLACE INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
              racer.prepare("INSERT INTO streams(name, size) VALUES('finance\\weekly', 5)").run()
              racer.prepare("INSERT INTO stream_parts(name, at, doc) VALUES('finance\\weekly', 0, ?)").run(seedDocId)
              racer.exec('COMMIT')
            } finally {
              racer.close()
            }
          }
          return out
        }
      }
      return stmt
    })

    let ro
    try {
      ro = new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'linux' })
      assert.equal(racerRan, true)
    } finally {
      prepSpy.mock.restore()
      ro?.close()
    }

    // Next read-only open sees the committed `meta` + BOTH streams distinctly!
    const ro2 = new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'linux' })
    try {
      assert.equal(ro2.readStream('finance\\weekly').toString(), 'hello')
      assert.equal(ro2.readStream('finance/weekly').toString(), 'SL-RO')
    } finally {
      ro2.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 8. [Proactive Cross-Pollination — OC R12 #2 (P1)]
//    `beginBlobsTxEpoch().finish()` MUST NOT mark `finished = true` before the
//    even-epoch rename/sync succeeds, AND if `finish()` throws `EIO`, keep
//    `.blobs-tx.lock` HELD with the unfinished epoch-completion attached so
//    `close()` / next `tx()` / next `compareAndSwap()` publishes the even epoch
//    FIRST and then releases `.blobs-tx.lock`!
// ---------------------------------------------------------------------------
test('OC R12 #2 (P1): finishBlobsTxEpoch EIO keeps finished=false and holds .blobs-tx.lock until close()/next op finishes even epoch first', async t => {
  if (process.platform === 'win32') return

  // Part A: Direct `beginBlobsTxEpoch().finish()` invariant
  {
    const fx = makeFixture(t, 'dsh-r15-ocr12-2-unit-')
    const token = beginBlobsTxEpoch(fx.directory)
    assert.equal(token.finished, false)
    assert.equal(readBlobsTxEpoch(fx.directory).seq, 1)

    const origRename = fs.renameSync
    let failRename = 1
    const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
      if (failRename > 0 && path.basename(String(to)) === BLOBS_TX_EPOCH_FILE) {
        failRename--
        throw Object.assign(new Error('EIO: even epoch rename failed'), { code: 'EIO' })
      }
      return origRename(from, to)
    })
    try {
      assert.throws(() => token.finish(), { code: 'EIO' })
      assert.equal(token.finished, false, 'token.finished MUST remain false when rename throws EIO')
      assert.equal(readBlobsTxEpoch(fx.directory).seq, 1)
    } finally {
      renameSpy.mock.restore()
    }
    token.finish()
    assert.equal(token.finished, true)
    assert.equal(readBlobsTxEpoch(fx.directory).seq, 2)
  }

  // Part B: End-to-end `DshBlobStore.tx()` + `adapter.close()` recovery (and read-only sees BUSY, NEVER INCOMPLETE_TRANSACTION!)
  {
    const fx = makeFixture(t, 'dsh-r15-ocr12-2-blobs-tx-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    const ro = new DshBlobStore({ directory: fx.directory, filesMode: true, readOnly: true })
    const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
    const flockSpy = hideFlock(t)
    try {
      const origRename = fs.renameSync
      let epochRenamesSeen = 0
      let failEvenRenames = 2 // EIO on tx() finish AND on 1st adapter.close()!
      const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
        if (path.basename(String(to)) === BLOBS_TX_EPOCH_FILE) {
          epochRenamesSeen++
          // 1st rename is odd epoch (begin); 2nd+ renames are even epoch (finish)!
          if (epochRenamesSeen >= 2 && failEvenRenames > 0) {
            failEvenRenames--
            throw Object.assign(new Error('EIO: transient even-epoch rename failure'), { code: 'EIO' })
          }
        }
        return origRename(from, to)
      })
      try {
        assert.throws(
          () => adapter.blobs.tx(() => {
            adapter.blobs.writeBytes('committed.txt', Buffer.from('durable-v1'))
          }),
          { code: 'EIO' },
        )
        // Epoch is still odd (1) AND `.blobs-tx.lock.owner` MUST STILL BE HELD (not released early!)
        assert.equal(readBlobsTxEpoch(fx.directory).seq, 1)
        assert.equal(fs.existsSync(ownerPath), true, '.blobs-tx.lock.owner MUST stay held until even epoch succeeds')
        assert.equal(hasLiveBlobsTxWriter(fx.directory), true)
        assert.equal(hasPendingFileLeases(fx.directory), true)

        // Read-only reader MUST see WORKFLOW_STORAGE_BUSY (NOT WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!)
        assert.throws(() => ro.readText('committed.txt'), { code: 'WORKFLOW_STORAGE_BUSY' })

        // 1st adapter.close() hits 2nd EIO -> MUST keep adapter unclosed & lock held!
        await assert.rejects(() => adapter.close(), { code: 'EIO' })
        assert.equal(readBlobsTxEpoch(fx.directory).seq, 1)
        assert.equal(fs.existsSync(ownerPath), true)
      } finally {
        renameSpy.mock.restore()
      }

      // 2nd adapter.close() publishes even epoch (2) FIRST, THEN releases `.blobs-tx.lock.owner`!
      await adapter.close()
      assert.equal(readBlobsTxEpoch(fx.directory).seq, 2, 'close() retry must advance epoch to clean even 2')
      assert.equal(fs.existsSync(ownerPath), false, 'close() retry must release .blobs-tx.lock.owner after even epoch')
      assert.equal(hasPendingFileLeases(fx.directory), false)
      // Read-only reader now immediately reads the committed bytes!
      assert.equal(ro.readText('committed.txt'), 'durable-v1')
    } finally {
      flockSpy.mock.restore()
      flushPendingFileLeases(fx.directory)
    }
  }

  // Part C: Same recovery via next `blobs.tx()` (without calling `close()` first!)
  {
    const fx = makeFixture(t, 'dsh-r15-ocr12-2-next-tx-')
    const store = new DshBlobStore({ directory: fx.directory, filesMode: true })
    const flockSpy = hideFlock(t)
    try {
      const origRename = fs.renameSync
      let epochRenamesSeen = 0
      let failEven = 1
      const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
        if (path.basename(String(to)) === BLOBS_TX_EPOCH_FILE) {
          epochRenamesSeen++
          if (epochRenamesSeen >= 2 && failEven > 0) {
            failEven--
            throw Object.assign(new Error('EIO: transient even-epoch rename'), { code: 'EIO' })
          }
        }
        return origRename(from, to)
      })
      try {
        assert.throws(
          () => store.tx(() => {
            store.writeBytes('a.txt', Buffer.from('first'))
          }),
          { code: 'EIO' },
        )
      } finally {
        renameSpy.mock.restore()
      }
      assert.equal(readBlobsTxEpoch(fx.directory).seq, 1)
      assert.equal(store.hasPendingLeaseRelease(), true)

      // Next tx() automatically finishes even epoch (2), releases lock, acquires lock, and runs tx #2 (3 -> 4)!
      store.tx(() => {
        store.writeBytes('b.txt', Buffer.from('second'))
      })
      assert.equal(readBlobsTxEpoch(fx.directory).seq, 4)
      assert.equal(store.hasPendingLeaseRelease(), false)
      assert.equal(store.readText('a.txt'), 'first')
      assert.equal(store.readText('b.txt'), 'second')
    } finally {
      flockSpy.mock.restore()
      flushPendingFileLeases(fx.directory)
    }
  }
})

// ---------------------------------------------------------------------------
// 9. [Proactive Cross-Pollination — OC R12 #3 (P2)]
//    Writer A (odd seq 1) -> Writer B (odd seq 3) handoff in
//    `TrackedGraphStore.inspect()` MUST throw `WORKFLOW_STORAGE_BUSY`,
//    NEVER `WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION`!
// ---------------------------------------------------------------------------
test('OC R12 #3 (P2): TrackedGraphStore.inspect classifies Writer A (odd 1) -> Writer B (odd 3) handoff as WORKFLOW_STORAGE_BUSY instead of WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', t => {
  const fx = makeFixture(t, 'dsh-r15-ocr12-3-handoff-')
  const store = new TrackedGraphStore({
    projectRoot: fx.storageRoot,
    directory: fx.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  store.compareAndSwap(0, () => ({ revision: 1, label: 'initial' }))

  const epochPath = path.join(fx.directory, BLOBS_TX_EPOCH_FILE)
  const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
  // Create a fresh read-only TrackedGraphStore so `inspect()` exercises the
  // read-only retry loop + line 1056 `lastRetryReason === 'epoch'` exhaustion path!
  const roStore = new TrackedGraphStore({
    projectRoot: fx.storageRoot,
    directory: fx.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    readOnly: true,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })

  // Write odd epoch `seq: 1, txId: 'writer-A'` with NO owner file; mock `fs.readFileSync` on
  // `.blobs-tx.epoch` so EVERY read advances to a fresh odd epoch (simulating rapid Writer A ->
  // Writer B -> Writer C handoffs across both the retry loop AND the post-loop recheck!).
  fs.writeFileSync(epochPath, JSON.stringify({ seq: 1, txId: '11111111-1111-4111-8111-111111111111' }) + '\n', { mode: 0o600 })
  fs.rmSync(ownerPath, { force: true })

  const origOpen = fs.openSync
  const origReadFile = fs.readFileSync
  const epochFds = new Set()
  let oddCounter = 0
  const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    const fd = origOpen(p, flags, mode)
    if (path.resolve(String(p)) === epochPath) epochFds.add(fd)
    return fd
  })
  const readSpy = t.mock.method(fs, 'readFileSync', (target, ...rest) => {
    if (typeof target === 'number' && epochFds.has(target)) {
      oddCounter++
      const seq = 2 * oddCounter - 1 // 1, 3, 5, 7, ...
      return JSON.stringify({ seq, txId: `writer-${oddCounter}` }) + '\n'
    }
    return origReadFile(target, ...rest)
  })
  try {
    assert.throws(
      () => roStore.inspect(),
      err => err?.code === 'WORKFLOW_STORAGE_BUSY',
      'Writer A (odd 1) -> Writer B (odd 3) handoff MUST throw WORKFLOW_STORAGE_BUSY, NEVER WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
    )
    assert.ok(oddCounter >= 2, 'must have observed multiple advancing odd epochs')
  } finally {
    readSpy.mock.restore()
    openSpy.mock.restore()
  }

  // Control: Truly stranded SAME odd epoch (`seq: 1, txId: '11111111-...'`) with no live writer
  // MUST STILL throw `WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION`!
  assert.throws(
    () => roStore.inspect(),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
})

// ---------------------------------------------------------------------------
// 10. [Proactive Cross-Pollination — OC R12 #6 (P2)]
//     Legacy Windows SQLite migration on POSIX (proven via `files.parent`)
//     MUST ALSO migrate `blob_tombstones` (`docs\draft` -> `docs/draft`) in
//     BOTH read-only and writable modes!
// ---------------------------------------------------------------------------
test('OC R12 #6 (P2): legacy Windows SQLite migration on POSIX migrates blob_tombstones (docs\\draft -> docs/draft) in both read-only and writable modes', async t => {
  if (process.platform === 'win32') return
  const fx = makeFixture(t, 'dsh-r15-ocr12-6-tombstones-')
  const binding = storageBinding(fx.storageRoot, fx.directory)
  const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
  try {
    initDb.put('docs/readme.txt', 'hello-docs')
  } finally {
    initDb.close()
  }
  const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
  try {
    raw.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
    raw.prepare("UPDATE files SET name='docs\\readme.txt', parent='docs' WHERE name='docs/readme.txt'").run()
    raw.prepare("INSERT INTO blob_tombstones(name) VALUES('docs\\draft')").run()
    raw.exec('COMMIT')
  } finally {
    raw.close()
  }
  fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })
  // Plant a physical shadow file at `docs/draft` to confirm the migrated tombstone still hides it!
  fs.mkdirSync(path.join(fx.directory, 'docs'), { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(fx.directory, 'docs', 'draft'), 'stale-physical-shadow', { mode: 0o600 })

  // 1. Read-only open on POSIX (`preservePosixBackslash: true` via createDshStorageAdapter!)
  const roAdapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
    platform: 'linux',
    readOnly: true,
  })
  try {
    assert.equal(roAdapter._storage.db.hasTombstone('docs/draft'), true, 'read-only migration must expose docs/draft tombstone')
    assert.equal(roAdapter.blobs.exists('docs/draft'), false, 'migrated tombstone must hide stale physical docs/draft in read-only mode')
    assert.equal(roAdapter.blobs.readText('docs/readme.txt'), 'hello-docs')
  } finally {
    await roAdapter.close()
  }

  // 2. Writable open on POSIX migrates `blob_tombstones` durably to `docs/draft`
  const rwAdapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
    platform: 'linux',
  })
  try {
    assert.equal(rwAdapter._storage.db.hasTombstone('docs/draft'), true, 'writable migration must persist docs/draft tombstone')
    assert.equal(rwAdapter._storage.db.hasTombstone('docs\\draft'), false)
    assert.equal(rwAdapter.blobs.exists('docs/draft'), false, 'migrated tombstone must hide stale physical docs/draft')
    assert.equal(rwAdapter.blobs.readText('docs/readme.txt'), 'hello-docs')
  } finally {
    await rwAdapter.close()
  }

  // 3. Reopen read-only after writable migration confirms durable persistence!
  const verifyRaw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'), { readOnly: true })
  try {
    assert.deepEqual(verifyRaw.prepare('SELECT name FROM blob_tombstones ORDER BY name').all().map(r => ({ ...r })), [{ name: 'docs/draft' }])
  } finally {
    verifyRaw.close()
  }
})

// ---------------------------------------------------------------------------
// 11. [Proactive Cross-Pollination — OC R12 #7 (P2)]
//     `evidence.same()` / `evidence.*` MUST NEVER create `.unitflow-probe-*`
//     files even on a WRITABLE Darwin adapter!
// ---------------------------------------------------------------------------
test('OC R12 #7 (P2): writable Darwin adapter evidence.same/verify/current/readText create zero .unitflow-probe-* files in both workspace and ledger scopes', async t => {
  if (process.platform === 'win32') return

  for (const storageFormat of ['files', 'sqlite']) {
    const fx = makeFixture(t, `dsh-r15-ocr12-7-darwin-${storageFormat}-`)
    fs.writeFileSync(path.join(fx.projectRoot, 'Report.txt'), 'ws-approved', { mode: 0o600 })
    const wsSha = sha256('ws-approved')

    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat,
      platform: 'darwin',
      readOnly: false,
    })
    adapter.blobs.writeBytes('Report.txt', Buffer.from('ledger-approved'))
    const ledSha = sha256('ledger-approved')

    const origOpen = fs.openSync
    const origWriteFile = fs.writeFileSync
    const origMkdtemp = fs.mkdtempSync
    const probeAttempts = []
    const workspaceWrites = []

    const checkWritePath = target => {
      const s = String(target)
      if (s.includes('.unitflow-probe')) probeAttempts.push(s)
      if (s === fx.projectRoot || s.startsWith(fx.projectRoot + path.sep)) workspaceWrites.push(s)
    }

    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      const isWrite = (typeof flags === 'number' && Boolean(flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT)))
        || (typeof flags === 'string' && /[wa+]/.test(flags))
      if (isWrite) checkWritePath(p)
      return origOpen(p, flags, mode)
    })
    const writeSpy = t.mock.method(fs, 'writeFileSync', (p, ...rest) => {
      checkWritePath(p)
      return origWriteFile(p, ...rest)
    })
    const mkdtempSpy = t.mock.method(fs, 'mkdtempSync', (prefix, ...rest) => {
      checkWritePath(prefix)
      return origMkdtemp(prefix, ...rest)
    })

    try {
      assert.equal(adapter.evidence.same('workspace', 'Report.txt', 'report.txt'), false)
      assert.equal(adapter.evidence.same('workspace', 'Missing.txt', 'missing.txt'), false)
      assert.equal(adapter.evidence.same('workspace', 'Caf\u00e9.txt', 'Cafe\u0301.txt'), false)
      assert.equal(adapter.evidence.readText('workspace', 'Report.txt'), 'ws-approved')
      assert.equal(adapter.evidence.verify('workspace', { kind: 'artifact', ref: 'Report.txt', sha256: wsSha }).sha256, wsSha)
      assert.equal(adapter.evidence.current('workspace', { kind: 'artifact', ref: 'Report.txt', sha256: wsSha }).status, 'UNCHANGED')

      assert.equal(adapter.evidence.same('ledger', 'Report.txt', 'report.txt'), false)
      assert.equal(adapter.evidence.same('ledger', 'Missing.txt', 'missing.txt'), false)
      assert.equal(adapter.evidence.same('ledger', 'Caf\u00e9.txt', 'Cafe\u0301.txt'), false)
      assert.equal(adapter.evidence.readText('ledger', 'Report.txt'), 'ledger-approved')
      assert.equal(adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'Report.txt', sha256: ledSha }).sha256, ledSha)
      assert.equal(adapter.evidence.current('ledger', { kind: 'artifact', ref: 'Report.txt', sha256: ledSha }).status, 'UNCHANGED')

      assert.deepEqual(probeAttempts, [], `${storageFormat}: evidence.* must NEVER create .unitflow-probe-* files`)
      assert.deepEqual(workspaceWrites, [], `${storageFormat}: evidence.* must perform ZERO writes inside projectRoot`)
      assert.deepEqual(fs.readdirSync(fx.projectRoot).filter(n => n.startsWith('.unitflow-probe')), [])
      assert.deepEqual(fs.readdirSync(fx.directory).filter(n => n.startsWith('.unitflow-probe')), [])
    } finally {
      openSpy.mock.restore()
      writeSpy.mock.restore()
      mkdtempSpy.mock.restore()
      await adapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 12. [Proactive Cross-Pollination — Pi R15 #1 (P1)]
//     When `evidence.verify('ledger', 'readme.md', ...)` or `evidence.current('ledger', 'readme.md', ...)`
//     falls back to a physical disk file on case-insensitive Darwin in SQLite mode,
//     the returned `proof.path` / `cur.ref` MUST preserve the caller's un-canonicalized
//     spelling (`readme.md`), NEVER uppercase `README.md` which would redirect Core's
//     subsequent `evidence.readText('ledger', proof.path)` onto SQLite's `'README.md'`!
// ---------------------------------------------------------------------------
test('Pi R15 #1 (P1): Darwin SQLite physical fallback keeps un-canonicalized proof.path (readme.md) so evidence.readText(proof.path) matches proof.sha256 and evidence.same stays true', async t => {
  if (process.platform === 'win32') return

  for (const realpathMode of ['disk-canonical', 'preserve-input']) {
    const fx = makeFixture(t, `dsh-r15-pir15-1-proofpath-${realpathMode}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      platform: 'darwin',
    })
    adapter.blobs.writeBytes('README.md', Buffer.from('SQL-README'))
    adapter.blobs.writeBytes('SubDir/README.md', Buffer.from('SQL-SUB-README'))
    fs.writeFileSync(path.join(fx.directory, 'README.md'), 'disk-readme', { mode: 0o600 })
    fs.mkdirSync(path.join(fx.directory, 'SubDir'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(fx.directory, 'SubDir', 'README.md'), 'disk-sub-readme', { mode: 0o600 })

    const mapDarwin = p => {
      if (typeof p !== 'string') return p
      const prefix = fx.directory + path.sep
      if (!p.startsWith(prefix)) return p
      const segs = p.slice(prefix.length).split(path.sep).map(seg => {
        const lower = seg.normalize('NFC').toLowerCase()
        if (lower === 'readme.md') return 'README.md'
        if (lower === 'subdir') return 'SubDir'
        return seg
      })
      return path.join(fx.directory, ...segs)
    }

    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const origOpen = fs.openSync
    const origReadFile = fs.readFileSync
    const origReaddir = fs.readdirSync
    const origRealpath = fs.realpathSync
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapDarwin(p), opts))
    const statSpy = t.mock.method(fs, 'statSync', (p, opts) => origStat(mapDarwin(p), opts))
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapDarwin(p), flags, mode))
    const readFileSpy = t.mock.method(fs, 'readFileSync', (p, ...rest) => origReadFile(mapDarwin(p), ...rest))
    const readdirSpy = t.mock.method(fs, 'readdirSync', (p, ...rest) => origReaddir(mapDarwin(p), ...rest))
    const realpathSpy = t.mock.method(fs, 'realpathSync', (p, ...rest) => {
      const mapped = mapDarwin(p)
      const canonical = origRealpath(mapped, ...rest)
      if (realpathMode === 'preserve-input' && typeof p === 'string' && mapped !== p) {
        return path.resolve(p)
      }
      return canonical
    })

    try {
      const shaDisk = sha256('disk-readme')
      const shaDiskSub = sha256('disk-sub-readme')

      // Top-level lowercase `readme.md`
      const proof = adapter.evidence.verify('ledger', { kind: 'artifact', ref: 'readme.md', sha256: shaDisk })
      assert.equal(proof.sha256, shaDisk)
      assert.equal(proof.path, path.join(fx.directory, 'readme.md'), `${realpathMode}: proof.path must keep caller lowercase spelling`)
      const textViaProofPath = adapter.evidence.readText('ledger', proof.path)
      assert.equal(textViaProofPath, 'disk-readme', `${realpathMode}: readText(proof.path) must read physical disk, NOT SQLite README.md`)
      assert.equal(sha256(textViaProofPath), proof.sha256)
      assert.equal(adapter.evidence.same('ledger', 'readme.md', proof.path), true)
      assert.equal(adapter.evidence.same('ledger', 'README.md', proof.path), false)

      const cur = adapter.evidence.current('ledger', { kind: 'artifact', ref: 'readme.md', sha256: shaDisk })
      assert.equal(cur.status, 'UNCHANGED')
      assert.equal(cur.ref, path.join(fx.directory, 'readme.md'), `${realpathMode}: current().ref must keep caller lowercase spelling`)
      assert.equal(adapter.evidence.readText('ledger', cur.ref), 'disk-readme')
      assert.equal(adapter.evidence.same('ledger', 'readme.md', cur.ref), true)

      // Nested case variants `subdir/readme.md` and `subdir/README.md`
      for (const nestedRef of ['subdir/readme.md', 'subdir/README.md']) {
        const subProof = adapter.evidence.verify('ledger', { kind: 'artifact', ref: nestedRef, sha256: shaDiskSub })
        assert.equal(subProof.path, path.join(fx.directory, ...nestedRef.split('/')))
        const subText = adapter.evidence.readText('ledger', subProof.path)
        assert.equal(subText, 'disk-sub-readme')
        assert.equal(sha256(subText), subProof.sha256)
        assert.equal(adapter.evidence.same('ledger', nestedRef, subProof.path), true)
        assert.equal(adapter.evidence.same('ledger', 'SubDir/README.md', subProof.path), false)
      }
    } finally {
      lstatSpy.mock.restore()
      statSpy.mock.restore()
      openSpy.mock.restore()
      readFileSpy.mock.restore()
      readdirSpy.mock.restore()
      realpathSpy.mock.restore()
      await adapter.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 13. [Proactive Cross-Pollination — Pi R15 #2 (P1)]
//     Already-open read-only SQLite `TEMP VIEW` MUST dynamically stop applying
//     its stale `temp.key_map` the instant another writable connection migrates
//     legacy paths (and stamps `meta('legacy_paths_migrated', '1')`)!
// ---------------------------------------------------------------------------
test('Pi R15 #2 (P1): open read-only SQLite TEMP VIEW immediately invalidates stale key_map once another connection migrates legacy paths (with and without pre-existing meta table)', t => {
  if (process.platform === 'win32') return

  for (const hadMetaAtOpen of [false, true]) {
    const fx = makeFixture(t, `dsh-r15-pir15-2-live-inval-${hadMetaAtOpen ? 'with-meta' : 'no-meta'}-`)
    const binding = `live-inval-${hadMetaAtOpen}`
    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put('legacy/item.txt', 'migrated-content')
    } finally {
      initDb.close()
    }
    const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    try {
      raw.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
      raw.prepare("UPDATE files SET name='legacy\\item.txt', parent='legacy' WHERE name='legacy/item.txt'").run()
      if (hadMetaAtOpen) {
        raw.exec('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
        raw.prepare("INSERT INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
      }
      raw.exec('COMMIT')
    } finally {
      raw.close()
    }

    // 1. Open read-only connection and KEEP IT OPEN!
    const ro = new WorkflowDatabase(fx.directory, binding, {
      readOnly: true,
      platform: 'linux',
      preservePosixBackslash: true,
    })
    try {
      // Before migration, TEMP VIEW maps `legacy\item.txt` -> `legacy/item.txt`
      assert.equal(ro.read('legacy/item.txt').toString(), 'migrated-content')
      assert.deepEqual(
        ro.q('SELECT name FROM files ORDER BY name').all().map(r => r.name),
        ['legacy/item.txt'],
      )

      // 2. While `ro` stays open, a second writable connection migrates legacy paths
      //    (stamping `meta('legacy_paths_migrated', '1')`) AND writes a brand-new
      //    POSIX literal-backslash file `legacy\item.txt`!
      const rw = new WorkflowDatabase(fx.directory, binding, {
        readOnly: false,
        platform: 'linux',
        preservePosixBackslash: true,
      })
      try {
        assert.equal(
          rw.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value,
          '1',
          'writable migration must stamp meta(legacy_paths_migrated, 1)',
        )
        rw.put('legacy\\item.txt', 'new-posix-literal')
      } finally {
        rw.close()
      }

      // 3. ALREADY-OPEN `ro` connection MUST immediately stop applying stale `temp.key_map`
      //    and see BOTH `legacy/item.txt` and `legacy\item.txt` distinctly!
      assert.deepEqual(
        ro.q('SELECT name FROM files ORDER BY name').all().map(r => r.name),
        ['legacy/item.txt', 'legacy\\item.txt'],
        `hadMetaAtOpen=${hadMetaAtOpen}: open read-only TEMP VIEW must invalidate stale key_map`,
      )
      assert.equal(ro.read('legacy/item.txt').toString(), 'migrated-content')
      assert.equal(ro.read('legacy\\item.txt').toString(), 'new-posix-literal')
    } finally {
      ro.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 14. [Proactive Cross-Pollination — Pi R15 #3 (P1), #7 (P2), #8 (P2)]
//     (a) `TrackedGraphStore.restore()` MUST keep `.blobs-tx.lock` held with
//         deferred even-epoch completion on `finishBlobsTxEpoch` `EIO`, AND
//         retain both `.blobs-tx.lock` and `.transaction-graph.lock` on release `EIO`.
//     (b) Writable `compareAndSwapPrepared()`, `compareAndSwap()`, `restore()`,
//         `read()`, and `inspect()` MUST drain pending lease/even-epoch repairs
//         at the top BEFORE reading epoch / acquiring locks so same-adapter
//         retries recover immediately instead of hitting `WORKFLOW_STORAGE_BUSY`!
// ---------------------------------------------------------------------------
test('Pi R15 #3, #7, #8: restore() defers even-epoch/lease release on EIO, and compareAndSwapPrepared/compareAndSwap/restore/read/inspect drain pending repairs before epoch checks', async t => {
  if (process.platform === 'win32') return

  // Part A (Pi R15 #3): `restore()` hits EIO on even-epoch finish -> holds `.blobs-tx.lock` ->
  // read-only sees BUSY (never INCOMPLETE_TRANSACTION), and same-adapter retry recovers cleanly!
  {
    const fx = makeFixture(t, 'dsh-r15-pir15-3-restore-epoch-')
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    const ledger = adapter.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const roBlobs = new DshBlobStore({ directory: fx.directory, filesMode: true, readOnly: true })
    const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
    const flockSpy = hideFlock(t)
    try {
      const doc1 = ledger.compareAndSwap(0, () => ({ revision: 1, label: 'v1' }))
      // Corrupt live ledger so restore() runs
      fs.writeFileSync(path.join(fx.directory, 'dynamic-context.json'), '{corrupt', { mode: 0o600 })
      const plan = ledger.recoveryPlan()
      assert.equal(plan.canRestore, true)

      const origRename = fs.renameSync
      let epochRenames = 0
      let failEven = 1
      const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
        if (path.basename(String(to)) === BLOBS_TX_EPOCH_FILE) {
          epochRenames++
          // 1st rename inside restore() is odd begin (seq 3); 2nd is even finish (seq 4)
          if (epochRenames >= 2 && failEven > 0) {
            failEven--
            throw Object.assign(new Error('EIO: restore even-epoch finish failed'), { code: 'EIO' })
          }
        }
        return origRename(from, to)
      })
      try {
        assert.throws(
          () => ledger.restore(plan.expectedWitnessChecksum),
          { code: 'EIO' },
        )
      } finally {
        renameSpy.mock.restore()
      }

      // Epoch is still odd (3), `.blobs-tx.lock.owner` MUST STILL BE HELD!
      assert.equal(readBlobsTxEpoch(fx.directory).seq, 3)
      assert.equal(fs.existsSync(ownerPath), true, 'restore() must keep .blobs-tx.lock.owner held on even-epoch EIO')
      assert.equal(hasPendingFileLeases(fx.directory), true)
      // Read-only blob & ledger readers see WORKFLOW_STORAGE_BUSY, NEVER WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
      assert.throws(() => roBlobs.exists('note.txt'), { code: 'WORKFLOW_STORAGE_BUSY' })
      const roLedger = new TrackedGraphStore({
        projectRoot: fx.storageRoot,
        directory: fx.directory,
        fileName: 'dynamic-context.json',
        codec: null,
        readOnly: true,
        validator: genericValidate,
        updateValidator: genericUpdateValidate,
      })
      assert.throws(() => roLedger.inspect(), { code: 'WORKFLOW_STORAGE_BUSY' })

      // Same-adapter `ledger.read()` immediately drains pending even-epoch repair (3 -> 4) and succeeds!
      assert.deepEqual(ledger.read(), doc1)
      assert.equal(readBlobsTxEpoch(fx.directory).seq, 4)
      assert.equal(fs.existsSync(ownerPath), false)
      assert.equal(hasPendingFileLeases(fx.directory), false)
      await adapter.close()
    } finally {
      flockSpy.mock.restore()
      flushPendingFileLeases(fx.directory)
    }
  }

  // Part B (Pi R15 #7 & #8): After `compareAndSwap` hits even-epoch EIO, same-adapter retries via
  // `compareAndSwapPrepared()`, `compareAndSwap()`, `inspect()`, `read()`, and `restore()` ALL
  // drain the pending even-epoch repair at top and SUCCEED (ZERO WORKFLOW_STORAGE_BUSY)!
  for (const retryMode of ['compareAndSwapPrepared', 'compareAndSwap', 'inspect', 'restore']) {
    const fx = makeFixture(t, `dsh-r15-pir15-78-${retryMode}-`)
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'files',
    })
    const ledger = adapter.openLedger({
      fileName: 'dynamic-context.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const ownerPath = path.join(fx.directory, '.blobs-tx.lock.owner')
    const flockSpy = hideFlock(t)
    try {
      const origRename = fs.renameSync
      let epochRenames = 0
      let failEven = 1
      if (retryMode === 'restore') {
        // Commit rev 1 cleanly first so witness.json is COMMITTED, then defer an even-epoch on blobs.tx()
        ledger.compareAndSwap(0, () => ({ revision: 1, label: 'v1' }))
      }
      const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
        if (path.basename(String(to)) === BLOBS_TX_EPOCH_FILE) {
          epochRenames++
          if (epochRenames >= 2 && failEven > 0) {
            failEven--
            throw Object.assign(new Error('EIO: even-epoch finish failed'), { code: 'EIO' })
          }
        }
        return origRename(from, to)
      })
      try {
        if (retryMode === 'restore') {
          assert.throws(
            () => adapter.blobs.tx(() => { adapter.blobs.writeBytes('note.txt', Buffer.from('v1')) }),
            { code: 'EIO' },
          )
        } else {
          assert.throws(
            () => ledger.compareAndSwap(0, () => ({ revision: 1, label: 'v1' })),
            { code: 'EIO' },
          )
        }
      } finally {
        renameSpy.mock.restore()
      }

      const expectedOdd = retryMode === 'restore' ? 3 : 1
      assert.equal(readBlobsTxEpoch(fx.directory).seq, expectedOdd)
      assert.equal(fs.existsSync(ownerPath), true)
      assert.equal(hasPendingFileLeases(fx.directory), true)

      if (retryMode === 'compareAndSwapPrepared') {
        let preparedSeen = false
        const doc2 = ledger.compareAndSwapPrepared(
          1,
          () => ({ revision: 2, label: 'v2-prepared' }),
          () => { preparedSeen = true },
        )
        assert.equal(preparedSeen, true)
        assert.equal(doc2.revision, 2)
        assert.equal(readBlobsTxEpoch(fx.directory).seq, 4)
      } else if (retryMode === 'compareAndSwap') {
        const doc2 = ledger.compareAndSwap(1, () => ({ revision: 2, label: 'v2-cas' }))
        assert.equal(doc2.revision, 2)
        assert.equal(readBlobsTxEpoch(fx.directory).seq, 4)
      } else if (retryMode === 'inspect') {
        const insp = ledger.inspect()
        assert.equal(insp.presence.state, 'READY')
        assert.equal(insp.state.revision, 1)
        assert.equal(readBlobsTxEpoch(fx.directory).seq, 2)
      } else if (retryMode === 'restore') {
        const binding = graphWitnessBinding(fx.storageRoot, fx.directory, 'dynamic-context.json')
        const witnessFile = path.join(fx.storageRoot, '.dsh', 'workflow-witnesses-v1', binding, 'witness.json')
        const witnessChecksum = JSON.parse(fs.readFileSync(witnessFile, 'utf8')).checksum
        // Corrupt live graph while epoch is deferred odd (3) -> restore() drains (3 -> 4) then restores (5 -> 6)!
        fs.writeFileSync(path.join(fx.directory, 'dynamic-context.json'), '{corrupt', { mode: 0o600 })
        const res = ledger.restore(witnessChecksum)
        assert.equal(res.restored, true)
        assert.equal(res.revision, 1)
        assert.equal(readBlobsTxEpoch(fx.directory).seq, 6)
      }

      assert.equal(fs.existsSync(ownerPath), false, `${retryMode}: stranded lock must be cleaned`)
      assert.equal(hasPendingFileLeases(fx.directory), false)
      await adapter.close()
    } finally {
      flockSpy.mock.restore()
      flushPendingFileLeases(fx.directory)
    }
  }
})

// ---------------------------------------------------------------------------
// 15. [Proactive Cross-Pollination — Pi R15 #9 (P2)]
//     Pre-R13 markerless POSIX DBs MUST NOT treat content-deduplicated shared
//     `doc_id` in `state_history` as legacy Windows provenance (relying ONLY on
//     `files.parent !== path.posix.dirname(files.name)` or `platform === 'win32'`).
// ---------------------------------------------------------------------------
test('Pi R15 #9 (P2): markerless pre-R13 POSIX DB with shared content-deduplicated doc_id in state_history is not treated as legacy Windows provenance', async t => {
  if (process.platform === 'win32') return
  const fx = makeFixture(t, 'dsh-r15-pir15-9-dedup-docid-')
  const binding = storageBinding(fx.storageRoot, fx.directory)
  const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
  try {
    initDb.put('notes/a.txt', 'shared-payload', { revision: 1 })
  } finally {
    initDb.close()
  }
  const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
  try {
    const docId = raw.prepare("SELECT doc FROM files WHERE name='notes/a.txt'").get().doc
    // Add POSIX literal backslash file (`parent === path.posix.dirname(name)`) AND
    // `state_history` row sharing the exact same content-deduplicated `doc_id`!
    raw.prepare(
      "INSERT INTO files(name, parent, doc, generation, updated, origin) VALUES('finance\\weekly/report.txt', 'finance\\weekly', ?, 1, 1000, 'public')",
    ).run(docId)
    raw.prepare(
      "INSERT INTO state_history(series, ordinal, rev, doc) VALUES('notes\\a.txt', 1, 1, ?)",
    ).run(docId)
    // Confirm ZERO `meta` and ZERO `posix_literal_keys`
    assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get(), undefined)
    assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='posix_literal_keys'").get(), undefined)
  } finally {
    raw.close()
  }
  fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })

  // Both read-only AND writable POSIX opens via adapter must preserve all rows distinctly!
  for (const readOnly of [true, false]) {
    const adapter = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      platform: 'linux',
      readOnly,
    })
    try {
      assert.equal(adapter.blobs.readText('notes/a.txt'), 'shared-payload')
      assert.equal(adapter.blobs.readText('finance\\weekly/report.txt'), 'shared-payload')
      const series = adapter._storage.db.q('SELECT series FROM state_history ORDER BY series').all().map(r => r.series)
      assert.deepEqual(series, ['notes/a.txt', 'notes\\a.txt'])
    } finally {
      await adapter.close()
    }
  }
})
