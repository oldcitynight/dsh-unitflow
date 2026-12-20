// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { convertWorkflowInstance } from '../scripts/convert.mjs'
import { WorkflowDatabase } from '../workflow-database.mjs'
import { storageBinding } from '../workflow-io.mjs'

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


function makeFixture(t, prefix = 'dsh-r17-storage-') {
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

// ---------------------------------------------------------------------------
// 1. [DSH R17 #3 (P1)]
//    Markerless POSIX DB with ONLY valid POSIX backslash `files` rows
//    (`Q1\actual.txt`, `parent='.'`, zero legacy rows, zero backslash streams):
//    - Read-only POSIX open (automatic mode) MUST expose `Q1\actual.txt` and
//      NEVER rename/expose it as `Q1/actual.txt`.
//    - Writable POSIX open (automatic mode) MUST preserve `Q1\actual.txt`
//      without renaming it AND durably stamp `meta('posix_literal_keys') = '1'`.
//    - When BOTH legitimate `Q1\actual.txt` (`parent='.'`) and `Q1/actual.txt`
//      (`parent='Q1'`) exist in a markerless DB, public
//      `convertWorkflowInstance(..., { dryRun: true })` AND bare read-only /
//      writable POSIX opens MUST succeed without `WORKFLOW_STORAGE_KEY_COLLISION`!
// ---------------------------------------------------------------------------
test('DSH R17 #3 (P1): markerless POSIX DB with only valid POSIX backslash files preserves Q1\\actual.txt without rename or WORKFLOW_STORAGE_KEY_COLLISION and stamps meta on writable open', async t => {
  if (process.platform === 'win32') return

  // Part A: Solo `Q1\actual.txt` (`parent='.'`), zero legacy rows, zero backslash streams
  {
    const fx = makeFixture(t, 'dsh-r17-3-solo-')
    const binding = storageBinding(fx.storageRoot, fx.directory)
    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put('seed.txt', 'POSIX-ONLY-BODY')
    } finally {
      initDb.close()
    }
    const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    try {
      raw.prepare("UPDATE files SET name='Q1\\actual.txt', parent='.' WHERE name='seed.txt'").run()
      assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get(), undefined)
      assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='posix_literal_keys'").get(), undefined)
      assert.equal(raw.prepare('SELECT count(*) AS n FROM streams').get().n, 0)
    } finally {
      raw.close()
    }
    fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })

    // 1. Bare read-only POSIX open (automatic mode, NO `preservePosixBackslash` arg)
    const roDb = new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'linux' })
    try {
      assert.equal(roDb.read('Q1\\actual.txt').toString(), 'POSIX-ONLY-BODY')
      assert.equal(roDb.info('Q1/actual.txt'), undefined, 'read-only POSIX open must NOT remap Q1\\actual.txt to Q1/actual.txt')
      assert.deepEqual(roDb.list('.'), ['Q1\\actual.txt'])
    } finally {
      roDb.close()
    }

    // Confirm read-only open performed zero mutations
    const afterRo = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'), { readOnly: true })
    try {
      assert.equal(afterRo.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get(), undefined)
      assert.deepEqual(
        afterRo.prepare('SELECT name, parent FROM files ORDER BY name').all().map(r => ({ ...r })),
        [{ name: 'Q1\\actual.txt', parent: '.' }],
      )
    } finally {
      afterRo.close()
    }

    // 2. Bare writable POSIX open (automatic mode) MUST keep `Q1\actual.txt` unrenamed AND stamp `meta`!
    const rwDb = new WorkflowDatabase(fx.directory, binding, { readOnly: false, platform: 'linux' })
    try {
      assert.equal(rwDb.read('Q1\\actual.txt').toString(), 'POSIX-ONLY-BODY')
      assert.equal(rwDb.info('Q1/actual.txt'), undefined, 'writable POSIX open must NOT rename Q1\\actual.txt to Q1/actual.txt')
      assert.deepEqual(rwDb.list('.'), ['Q1\\actual.txt'])
    } finally {
      rwDb.close()
    }

    // 3. Raw SQLite verification after writable close
    const afterRw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'), { readOnly: true })
    try {
      assert.deepEqual(
        afterRw.prepare('SELECT name, parent FROM files ORDER BY name').all().map(r => ({ ...r })),
        [{ name: 'Q1\\actual.txt', parent: '.' }],
      )
      assert.equal(
        afterRw.prepare("SELECT value FROM meta WHERE key='posix_literal_keys'").get()?.value,
        '1',
        'writable POSIX open must durably stamp meta(posix_literal_keys) = 1',
      )
      assert.equal(
        afterRw.prepare("SELECT name FROM posix_literal_keys WHERE name='Q1\\actual.txt'").get()?.name,
        'Q1\\actual.txt',
      )
    } finally {
      afterRw.close()
    }

    // 4. Subsequent read-only & writable reopens preserve `Q1\actual.txt` cleanly
    for (const readOnly of [true, false]) {
      const reopened = new WorkflowDatabase(fx.directory, binding, { readOnly, platform: 'linux' })
      try {
        assert.equal(reopened.read('Q1\\actual.txt').toString(), 'POSIX-ONLY-BODY')
        assert.equal(reopened.info('Q1/actual.txt'), undefined)
      } finally {
        reopened.close()
      }
    }
  }

  // Part B: BOTH legitimate `Q1\actual.txt` (`parent='.'`) AND `Q1/actual.txt` (`parent='Q1'`)
  // in a markerless DB -> `convertWorkflowInstance(..., { dryRun: true })` and bare opens succeed!
  {
    const fx = makeFixture(t, 'dsh-r17-3-twin-')
    const binding = storageBinding(fx.storageRoot, fx.directory)
    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put('Q1/actual.txt', 'SLASH-TWIN-BODY')
      initDb.put('seed.txt', 'POSIX-BACKSLASH-BODY')
    } finally {
      initDb.close()
    }
    const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    try {
      raw.prepare("UPDATE files SET name='Q1\\actual.txt', parent='.' WHERE name='seed.txt'").run()
      assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get(), undefined)
      assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='posix_literal_keys'").get(), undefined)
      assert.equal(raw.prepare('SELECT count(*) AS n FROM streams').get().n, 0)
    } finally {
      raw.close()
    }
    fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })

    // 1. Public `convertWorkflowInstance(..., { dryRun: true })` MUST succeed with ZERO collision!
    const dryRes = convertWorkflowInstance(fx.directory, {
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      dryRun: true,
    })
    assert.equal(dryRes.ok, true)
    assert.equal(dryRes.dryRun, true)
    assert.equal(dryRes.mode, 'sqlite')

    // Confirm dry-run did not create `meta` or alter rows
    const afterDry = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'), { readOnly: true })
    try {
      assert.equal(afterDry.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get(), undefined)
      assert.deepEqual(
        afterDry.prepare('SELECT name, parent FROM files ORDER BY name').all().map(r => ({ ...r })),
        [
          { name: 'Q1/actual.txt', parent: 'Q1' },
          { name: 'Q1\\actual.txt', parent: '.' },
        ],
      )
    } finally {
      afterDry.close()
    }

    // 2. Bare read-only AND writable POSIX opens succeed and preserve both spellings distinctly
    for (const readOnly of [true, false]) {
      const db = new WorkflowDatabase(fx.directory, binding, { readOnly, platform: 'linux' })
      try {
        assert.equal(db.read('Q1\\actual.txt').toString(), 'POSIX-BACKSLASH-BODY')
        assert.equal(db.read('Q1/actual.txt').toString(), 'SLASH-TWIN-BODY')
      } finally {
        db.close()
      }
    }

    const afterRw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'), { readOnly: true })
    try {
      assert.deepEqual(
        afterRw.prepare('SELECT name, parent FROM files ORDER BY name').all().map(r => ({ ...r })),
        [
          { name: 'Q1/actual.txt', parent: 'Q1' },
          { name: 'Q1\\actual.txt', parent: '.' },
        ],
      )
      assert.equal(afterRw.prepare("SELECT value FROM meta WHERE key='posix_literal_keys'").get()?.value, '1')
    } finally {
      afterRw.close()
    }

    // 3. Control: `platform: 'win32'` still enforces separator collision!
    assert.throws(
      () => new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'win32' }),
      { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
    )
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R17 #4 (P1)]
//    Mixed markerless POSIX DB containing:
//      (a) a genuine legacy Windows row (`legacy\draft`, `parent='legacy'`),
//      (b) a valid POSIX literal row (`Q1\actual.txt`, `parent='.'`), and
//      (c) a deletion tombstone `Q1\gone` in `blob_tombstones` (no row in `files`),
//          with physical files at BOTH `Q1\gone` and `Q1/gone`
//    MUST NEVER redirect `Q1\gone` tombstone onto `Q1/gone` (nor migrate
//    uncorroborated `state_history` or `streams`/`stream_parts`) in EITHER
//    read-only or writable POSIX opens — while pure unstamped legacy Windows DBs
//    (zero POSIX literal rows) STILL migrate `blob_tombstones` cleanly!
// ---------------------------------------------------------------------------
test('DSH R17 #4 (P1): mixed markerless POSIX DB never redirects Q1\\gone tombstone (or uncorroborated state_history/streams) onto slash paths, while pure legacy Windows DB still migrates tombstones', async t => {
  if (process.platform === 'win32') return

  // Part A: Mixed markerless POSIX DB via BOTH storage adapter AND bare WorkflowDatabase
  for (const openVia of ['adapter', 'bare-db']) {
    const fx = makeFixture(t, `dsh-r17-4-mixed-${openVia}-`)
    const binding = storageBinding(fx.storageRoot, fx.directory)

    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put('legacy/draft', 'LEGACY-DRAFT', { revision: 1 })
      initDb.put('seed-posix.txt', 'POSIX-ACTUAL')
      initDb.put('seed-stream.txt', 'STREAM-PAYLOAD')
    } finally {
      initDb.close()
    }

    const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    try {
      raw.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
      // (a) Genuine legacy Windows `files` row + corroborated `state_history` row
      raw.prepare("UPDATE files SET name='legacy\\draft', parent='legacy' WHERE name='legacy/draft'").run()
      raw.prepare("UPDATE state_history SET series='legacy\\draft' WHERE series='legacy/draft'").run()
      // (b) Valid POSIX literal `files` row (`parent === '.' === path.posix.dirname('Q1\\actual.txt')`)
      const posixDocId = raw.prepare("SELECT doc FROM files WHERE name='seed-posix.txt'").get().doc
      raw.prepare("UPDATE files SET name='Q1\\actual.txt', parent='.' WHERE name='seed-posix.txt'").run()
      // (c) Deletion tombstone `Q1\gone` (NO row in `files`!) + uncorroborated `state_history` & `streams`
      raw.prepare("INSERT INTO blob_tombstones(name) VALUES('Q1\\gone')").run()
      raw.prepare("INSERT INTO state_history(series, ordinal, rev, doc) VALUES('Q1\\gone', 1, 1, ?)").run(posixDocId)
      const streamDocId = raw.prepare("SELECT doc FROM files WHERE name='seed-stream.txt'").get().doc
      raw.prepare("INSERT INTO streams(name, size) VALUES('Q1\\stream', 14)").run()
      raw.prepare("INSERT INTO stream_parts(name, at, doc) VALUES('Q1\\stream', 0, ?)").run(streamDocId)
      raw.prepare("DELETE FROM files WHERE name='seed-stream.txt'").run()
      assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get(), undefined)
      assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='posix_literal_keys'").get(), undefined)
      raw.exec('COMMIT')
    } finally {
      raw.close()
    }
    fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })

    // Physical entries at BOTH `Q1\gone` (deleted literal) AND `Q1/gone` (independent slash file)
    fs.writeFileSync(path.join(fx.directory, 'Q1\\gone'), 'DELETED-LITERAL-BYTES', { mode: 0o600 })
    fs.mkdirSync(path.join(fx.directory, 'Q1'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(fx.directory, 'Q1', 'gone'), 'INDEPENDENT-SLASH-BYTES', { mode: 0o600 })

    // 1. Read-only POSIX open
    if (openVia === 'adapter') {
      const ro = createDshStorageAdapter({
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'sqlite',
        platform: 'linux',
        readOnly: true,
      })
      try {
        assert.equal(ro.blobs.readText('legacy/draft'), 'LEGACY-DRAFT')
        assert.equal(ro.blobs.readText('Q1\\actual.txt'), 'POSIX-ACTUAL')
        assert.equal(ro.blobs.exists('Q1/actual.txt'), false)

        // Core R17 #4 assertions: `Q1\gone` stays tombstoned; `Q1/gone` stays visible!
        assert.equal(ro._storage.db.hasTombstone('Q1\\gone'), true)
        assert.equal(ro._storage.db.hasTombstone('Q1/gone'), false)
        assert.equal(ro.blobs.exists('Q1\\gone'), false, 'deleted Q1\\gone must remain hidden by its tombstone')
        assert.throws(() => ro.blobs.readText('Q1\\gone'), { code: 'ENOENT' })
        assert.equal(ro.blobs.exists('Q1/gone'), true, 'independent slash file Q1/gone must NOT be hidden by redirected tombstone')
        assert.equal(ro.blobs.readText('Q1/gone'), 'INDEPENDENT-SLASH-BYTES')
        assert.equal(
          ro.evidence.current('ledger', { kind: 'artifact', ref: 'Q1\\gone', sha256: sha256('DELETED-LITERAL-BYTES') }).status,
          'MISSING',
        )
        assert.equal(ro.evidence.readText('ledger', 'Q1/gone'), 'INDEPENDENT-SLASH-BYTES')

        // Corroborated `state_history` migrated; uncorroborated `state_history` & `streams` untouched!
        const roHist = ro._storage.db.q('SELECT series FROM state_history ORDER BY series').all().map(r => r.series)
        assert.deepEqual(roHist, ['Q1\\gone', 'legacy/draft'])
        assert.equal(ro._storage.db.readStream('Q1\\stream').toString(), 'STREAM-PAYLOAD')
        assert.equal(ro._storage.db.readStream('Q1/stream').toString(), '')
      } finally {
        await ro.close()
      }
    } else {
      const roDb = new WorkflowDatabase(fx.directory, binding, { readOnly: true, platform: 'linux' })
      try {
        assert.equal(roDb.read('legacy/draft').toString(), 'LEGACY-DRAFT')
        assert.equal(roDb.read('Q1\\actual.txt').toString(), 'POSIX-ACTUAL')
        assert.equal(roDb.hasTombstone('Q1\\gone'), true)
        assert.equal(roDb.hasTombstone('Q1/gone'), false)
        const roHist = roDb.q('SELECT series FROM state_history ORDER BY series').all().map(r => r.series)
        assert.deepEqual(roHist, ['Q1\\gone', 'legacy/draft'])
        assert.equal(roDb.readStream('Q1\\stream').toString(), 'STREAM-PAYLOAD')
        assert.equal(roDb.readStream('Q1/stream').toString(), '')
      } finally {
        roDb.close()
      }
    }

    // 2. Writable POSIX open
    if (openVia === 'adapter') {
      const rw = createDshStorageAdapter({
        projectRoot: fx.projectRoot,
        storageRoot: fx.storageRoot,
        directory: fx.directory,
        storageFormat: 'sqlite',
        platform: 'linux',
      })
      try {
        assert.equal(rw.blobs.readText('legacy/draft'), 'LEGACY-DRAFT')
        assert.equal(rw.blobs.readText('Q1\\actual.txt'), 'POSIX-ACTUAL')
        assert.equal(rw._storage.db.hasTombstone('Q1\\gone'), true)
        assert.equal(rw._storage.db.hasTombstone('Q1/gone'), false)
        assert.equal(rw.blobs.exists('Q1\\gone'), false)
        assert.throws(() => rw.blobs.readText('Q1\\gone'), { code: 'ENOENT' })
        assert.equal(rw.blobs.exists('Q1/gone'), true)
        assert.equal(rw.blobs.readText('Q1/gone'), 'INDEPENDENT-SLASH-BYTES')
      } finally {
        await rw.close()
      }
    } else {
      const rwDb = new WorkflowDatabase(fx.directory, binding, { readOnly: false, platform: 'linux' })
      try {
        assert.equal(rwDb.read('legacy/draft').toString(), 'LEGACY-DRAFT')
        assert.equal(rwDb.read('Q1\\actual.txt').toString(), 'POSIX-ACTUAL')
        assert.equal(rwDb.hasTombstone('Q1\\gone'), true)
        assert.equal(rwDb.hasTombstone('Q1/gone'), false)
      } finally {
        rwDb.close()
      }
    }

    // 3. Raw SQLite verification after writable close: tombstone NOT redirected!
    const verify = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'), { readOnly: true })
    try {
      assert.deepEqual(verify.prepare('PRAGMA foreign_key_check').all(), [])
      assert.deepEqual(
        verify.prepare('SELECT name, parent FROM files ORDER BY name').all().map(r => ({ ...r })),
        [
          { name: 'Q1\\actual.txt', parent: '.' },
          { name: 'legacy/draft', parent: 'legacy' },
        ],
      )
      assert.deepEqual(
        verify.prepare('SELECT name FROM blob_tombstones ORDER BY name').all().map(r => r.name),
        ['Q1\\gone'],
        'writable open must NEVER persist a redirected Q1/gone tombstone',
      )
      assert.deepEqual(
        verify.prepare('SELECT series FROM state_history ORDER BY series').all().map(r => r.series),
        ['Q1\\gone', 'legacy/draft'],
      )
      assert.deepEqual(
        verify.prepare('SELECT name FROM streams ORDER BY name').all().map(r => r.name),
        ['Q1\\stream'],
      )
      assert.equal(verify.prepare("SELECT value FROM meta WHERE key='posix_literal_keys'").get()?.value, '1')
      assert.equal(verify.prepare("SELECT value FROM meta WHERE key='legacy_paths_migrated'").get()?.value, '1')
    } finally {
      verify.close()
    }

    // 4. Subsequent read-only reopen via adapter still hides `Q1\gone` and exposes `Q1/gone`
    const roPost = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      platform: 'linux',
      readOnly: true,
    })
    try {
      assert.equal(roPost.blobs.exists('Q1\\gone'), false)
      assert.throws(() => roPost.blobs.readText('Q1\\gone'), { code: 'ENOENT' })
      assert.equal(roPost.blobs.exists('Q1/gone'), true)
      assert.equal(roPost.blobs.readText('Q1/gone'), 'INDEPENDENT-SLASH-BYTES')
    } finally {
      await roPost.close()
    }
  }

  // Part B: Pure unstamped legacy Windows DB positive control (ZERO POSIX literal rows):
  // `blob_tombstones` (`docs\draft` -> `docs/draft`) MUST still migrate cleanly on POSIX!
  {
    const fx = makeFixture(t, 'dsh-r17-4-pure-legacy-control-')
    const binding = storageBinding(fx.storageRoot, fx.directory)
    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put('docs/readme.txt', 'LEGACY-DOCS')
    } finally {
      initDb.close()
    }
    const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    try {
      raw.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
      raw.prepare("UPDATE files SET name='docs\\readme.txt', parent='docs' WHERE name='docs/readme.txt'").run()
      raw.prepare("INSERT INTO blob_tombstones(name) VALUES('docs\\draft')").run()
      assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get(), undefined)
      raw.exec('COMMIT')
    } finally {
      raw.close()
    }
    fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })
    fs.mkdirSync(path.join(fx.directory, 'docs'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(fx.directory, 'docs', 'draft'), 'STALE-SHADOW', { mode: 0o600 })

    // Read-only POSIX open migrates `docs\draft` -> `docs/draft`
    const ro = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      platform: 'linux',
      readOnly: true,
    })
    try {
      assert.equal(ro.blobs.readText('docs/readme.txt'), 'LEGACY-DOCS')
      assert.equal(ro._storage.db.hasTombstone('docs/draft'), true)
      assert.equal(ro.blobs.exists('docs/draft'), false)
    } finally {
      await ro.close()
    }

    // Writable POSIX open durably migrates `docs\draft` -> `docs/draft`
    const rw = createDshStorageAdapter({
      projectRoot: fx.projectRoot,
      storageRoot: fx.storageRoot,
      directory: fx.directory,
      storageFormat: 'sqlite',
      platform: 'linux',
    })
    try {
      assert.equal(rw.blobs.readText('docs/readme.txt'), 'LEGACY-DOCS')
      assert.equal(rw._storage.db.hasTombstone('docs/draft'), true)
      assert.equal(rw._storage.db.hasTombstone('docs\\draft'), false)
      assert.equal(rw.blobs.exists('docs/draft'), false)
    } finally {
      await rw.close()
    }

    const verify = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'), { readOnly: true })
    try {
      assert.deepEqual(
        verify.prepare('SELECT name, parent FROM files ORDER BY name').all().map(r => ({ ...r })),
        [{ name: 'docs/readme.txt', parent: 'docs' }],
      )
      assert.deepEqual(
        verify.prepare('SELECT name FROM blob_tombstones ORDER BY name').all().map(r => r.name),
        ['docs/draft'],
      )
    } finally {
      verify.close()
    }
  }

  // Part C: Stamped POSIX DB (`meta('posix_literal_keys') = '1'`) with genuine legacy row
  // + deletion tombstone `Q1\gone` MUST also never redirect `Q1\gone` onto `Q1/gone`!
  {
    const fx = makeFixture(t, 'dsh-r17-4-stamped-posix-')
    const binding = storageBinding(fx.storageRoot, fx.directory)
    const initDb = new WorkflowDatabase(fx.directory, binding, { create: true })
    try {
      initDb.put('legacy/draft', 'STAMPED-LEGACY-DRAFT', { revision: 1 })
    } finally {
      initDb.close()
    }
    const raw = new DatabaseSync(path.join(fx.directory, 'workflow.sqlite'))
    try {
      raw.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
      raw.exec('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
      raw.prepare("INSERT INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
      raw.prepare("UPDATE files SET name='legacy\\draft', parent='legacy' WHERE name='legacy/draft'").run()
      raw.prepare("INSERT INTO blob_tombstones(name) VALUES('Q1\\gone')").run()
      raw.exec('COMMIT')
    } finally {
      raw.close()
    }
    fs.writeFileSync(path.join(fx.directory, '.workflow-storage-v1'), binding + '\n', { mode: 0o600 })
    fs.writeFileSync(path.join(fx.directory, 'Q1\\gone'), 'DELETED-LITERAL-BYTES', { mode: 0o600 })
    fs.mkdirSync(path.join(fx.directory, 'Q1'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(fx.directory, 'Q1', 'gone'), 'INDEPENDENT-SLASH-BYTES', { mode: 0o600 })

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
        assert.equal(adapter.blobs.readText('legacy/draft'), 'STAMPED-LEGACY-DRAFT')
        assert.equal(adapter.blobs.exists('Q1\\gone'), false)
        assert.throws(() => adapter.blobs.readText('Q1\\gone'), { code: 'ENOENT' })
        assert.equal(adapter.blobs.exists('Q1/gone'), true)
        assert.equal(adapter.blobs.readText('Q1/gone'), 'INDEPENDENT-SLASH-BYTES')
      } finally {
        await adapter.close()
      }
    }
  }
})
