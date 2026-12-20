// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { WorkflowDatabase } from '../workflow-database.mjs'
import {
  admitWorkflowRelease,
  legacyStorageBinding,
  legacyStorageBindings,
  openWorkflowStorage,
  storageBinding,
} from '../workflow-io.mjs'
import {
  convertAll,
  convertWorkflowInstance,
  resolveTargetRelease,
} from '../scripts/convert.mjs'
import { createTempWorkspace } from './helpers/mock-sse-server.mjs'

const FILE_RELEASE_TAG = 'files-compatibility-v1\n'

function makeRelease(unitflowVersion, coreVersion = unitflowVersion, extra = {}) {
  return {
    workflowCompatibilityEpoch: 1,
    pluginVersions: {
      'dsh-unitflow': unitflowVersion,
      'unitflow-core': coreVersion,
    },
    ...extra,
  }
}

// ============================================================================
// 1. [DSH R9 P1 #4] Converter MUST re-read .workflow-storage-v1 fresh inside
//    .workflow-open.lock (and SQLite workflow_release inside db.transaction())
//    so it NEVER downgrades a concurrently admitted release during Windows
//    files-marker binding upgrade or release migration.
// ============================================================================

test('DSH R9 P1 #4 (files binding-upgrade race): concurrent admitWorkflowRelease(1.1.0) between converter preflight(1.0.0) and .workflow-open.lock preserves 1.1.0 with canonical binding and never downgrades to 1.0.0', t => {
  const ws = createTempWorkspace('astra-r9-4-files-binding-race-')
  try {
    const mixedRoot = path.join(ws.base, 'WinData')
    const mixedDir = path.join(mixedRoot, 'WorkFlow')
    fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })
    const realRoot = fs.realpathSync(mixedRoot)
    const realDir = fs.realpathSync(mixedDir)

    const canonicalBinding = storageBinding(realRoot, realDir, 'win32')
    const rawLegacyBinding = legacyStorageBinding(realRoot, realDir)
    assert.notEqual(canonicalBinding, rawLegacyBinding, 'Fixture must have distinct canonical and raw-case Windows bindings')
    assert.ok(legacyStorageBindings(realRoot, realDir, 'win32').includes(rawLegacyBinding))

    const rel100 = makeRelease('1.0.0', '1.0.0')
    const rel110 = makeRelease('1.1.0', '1.1.0')
    const markerPath = path.join(realDir, '.workflow-storage-v1')
    const openLockPath = path.join(realDir, '.workflow-open.lock')

    fs.writeFileSync(
      markerPath,
      FILE_RELEASE_TAG + JSON.stringify({ binding: rawLegacyBinding, release: rel100 }) + '\n',
      { mode: 0o600 },
    )

    // Interpose immediately before converter acquires .workflow-open.lock
    // (AFTER converter preflight has already read 1.0.0 and decided !releaseNeedsUpdate && bindingNeedsUpgrade).
    const origLstat = fs.lstatSync
    let interposed = false
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (!interposed && path.resolve(String(p)) === openLockPath) {
        interposed = true
        lstatSpy.mock.restore()
        admitWorkflowRelease(
          { projectRoot: realRoot, storageRoot: realRoot, directory: realDir, platform: 'win32' },
          null,
          rel110,
        )
      }
      return origLstat.call(fs, p, opts)
    })

    try {
      assert.throws(
        () => convertWorkflowInstance(realDir, {
          storageRoot: realRoot,
          backupDir: path.join(ws.base, 'backups-r9-4a'),
          targetRelease: rel100,
          dryRun: false,
          _platform: 'win32',
        }),
        err => err?.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
        'Converter targeting 1.0.0 must reject concurrently admitted 1.1.0 with WORKFLOW_PLUGIN_DOWNGRADE',
      )
    } finally {
      lstatSpy.mock.restore()
    }

    assert.equal(interposed, true, 'Interposition hook must have fired before .workflow-open.lock acquisition')
    const finalBody = fs.readFileSync(markerPath, 'utf8')
    assert.ok(finalBody.startsWith(FILE_RELEASE_TAG))
    const finalMarker = JSON.parse(finalBody.slice(FILE_RELEASE_TAG.length))
    assert.equal(finalMarker.binding, canonicalBinding, 'Canonical binding committed by admitWorkflowRelease must remain intact')
    assert.deepEqual(finalMarker.release, rel110, 'Converter MUST NOT downgrade concurrently admitted 1.1.0 back to cached 1.0.0')
  } finally {
    ws.cleanup()
  }
})

test('DSH R9 P1 #4 (files release-upgrade & legacy-writer races): fresh re-read inside .workflow-open.lock blocks downgrade to 1.0.0, skips redundant write when already canonical at target 1.1.0, and preserves fresh 1.1.0 when upgrading a legacy binding', t => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')
  const rel110 = makeRelease('1.1.0', '1.1.0')

  // Subcase A: releaseNeedsUpdate path (0.9.0 -> target 1.0.0) raced by admitWorkflowRelease(1.1.0)
  {
    const ws = createTempWorkspace('astra-r9-4-files-rel-race-')
    try {
      const mixedRoot = path.join(ws.base, 'WinRelA')
      const mixedDir = path.join(mixedRoot, 'FlowA')
      fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })
      const realRoot = fs.realpathSync(mixedRoot)
      const realDir = fs.realpathSync(mixedDir)
      const canonicalBinding = storageBinding(realRoot, realDir, 'win32')
      const rawLegacyBinding = legacyStorageBinding(realRoot, realDir)
      const markerPath = path.join(realDir, '.workflow-storage-v1')
      const openLockPath = path.join(realDir, '.workflow-open.lock')

      fs.writeFileSync(
        markerPath,
        FILE_RELEASE_TAG + JSON.stringify({ binding: rawLegacyBinding, release: rel090 }) + '\n',
        { mode: 0o600 },
      )

      const origLstat = fs.lstatSync
      let interposed = false
      const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
        if (!interposed && path.resolve(String(p)) === openLockPath) {
          interposed = true
          spy.mock.restore()
          admitWorkflowRelease(
            { projectRoot: realRoot, storageRoot: realRoot, directory: realDir, platform: 'win32' },
            null,
            rel110,
          )
        }
        return origLstat.call(fs, p, opts)
      })
      try {
        assert.throws(
          () => convertWorkflowInstance(realDir, {
            storageRoot: realRoot,
            backupDir: path.join(ws.base, 'backups-a'),
            targetRelease: rel100,
            dryRun: false,
            _platform: 'win32',
          }),
          err => err?.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
        )
      } finally {
        spy.mock.restore()
      }
      assert.equal(interposed, true)
      const finalMarker = JSON.parse(fs.readFileSync(markerPath, 'utf8').slice(FILE_RELEASE_TAG.length))
      assert.equal(finalMarker.binding, canonicalBinding)
      assert.deepEqual(finalMarker.release, rel110)
    } finally {
      ws.cleanup()
    }
  }

  // Subcase B: target is 1.1.0, preflight sees 1.0.0 + legacy binding, concurrent admitWorkflowRelease(1.1.0)
  // already writes canonical binding + 1.1.0 -> converter leaves marker untouched (same inode/bytes)!
  {
    const ws = createTempWorkspace('astra-r9-4-files-noop-race-')
    try {
      const mixedRoot = path.join(ws.base, 'WinRelB')
      const mixedDir = path.join(mixedRoot, 'FlowB')
      fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })
      const realRoot = fs.realpathSync(mixedRoot)
      const realDir = fs.realpathSync(mixedDir)
      const canonicalBinding = storageBinding(realRoot, realDir, 'win32')
      const rawLegacyBinding = legacyStorageBinding(realRoot, realDir)
      const markerPath = path.join(realDir, '.workflow-storage-v1')
      const openLockPath = path.join(realDir, '.workflow-open.lock')

      fs.writeFileSync(
        markerPath,
        FILE_RELEASE_TAG + JSON.stringify({ binding: rawLegacyBinding, release: rel100 }) + '\n',
        { mode: 0o600 },
      )

      const origLstat = fs.lstatSync
      let interposed = false
      let admittedStat = null
      let admittedBytes = null
      const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
        if (!interposed && path.resolve(String(p)) === openLockPath) {
          interposed = true
          spy.mock.restore()
          admitWorkflowRelease(
            { projectRoot: realRoot, storageRoot: realRoot, directory: realDir, platform: 'win32' },
            null,
            rel110,
          )
          admittedStat = origLstat.call(fs, markerPath, { bigint: true })
          admittedBytes = fs.readFileSync(markerPath, 'utf8')
        }
        return origLstat.call(fs, p, opts)
      })
      let res
      try {
        res = convertWorkflowInstance(realDir, {
          storageRoot: realRoot,
          backupDir: path.join(ws.base, 'backups-b'),
          targetRelease: rel110,
          dryRun: false,
          _platform: 'win32',
        })
      } finally {
        spy.mock.restore()
      }
      assert.equal(interposed, true)
      assert.equal(res.ok, true)
      assert.equal(res.changed, false)
      assert.equal(res.alreadyMigrated, true)
      assert.equal(res.release.changed, false)
      assert.deepEqual(res.release.release, rel110)
      const afterStat = fs.lstatSync(markerPath, { bigint: true })
      assert.equal(afterStat.ino, admittedStat.ino, 'Already-canonical up-to-date marker must be left untouched (no rewrite)')
      assert.equal(fs.readFileSync(markerPath, 'utf8'), admittedBytes)
      const finalMarker = JSON.parse(admittedBytes.slice(FILE_RELEASE_TAG.length))
      assert.equal(finalMarker.binding, canonicalBinding)
      assert.deepEqual(finalMarker.release, rel110)
    } finally {
      ws.cleanup()
    }
  }

  // Subcase C: target is 1.1.0, preflight sees 1.0.0 + legacy binding, concurrent legacy writer updates release
  // to 1.1.0 (with extra metadata) while keeping legacy binding -> converter upgrades binding to canonical
  // while preserving the freshly re-read 1.1.0 release (never overwriting with cached 1.0.0 or migratedFrom: 1.0.0)!
  {
    const ws = createTempWorkspace('astra-r9-4-files-legacy-writer-')
    try {
      const mixedRoot = path.join(ws.base, 'WinRelC')
      const mixedDir = path.join(mixedRoot, 'FlowC')
      fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })
      const realRoot = fs.realpathSync(mixedRoot)
      const realDir = fs.realpathSync(mixedDir)
      const canonicalBinding = storageBinding(realRoot, realDir, 'win32')
      const rawLegacyBinding = legacyStorageBinding(realRoot, realDir)
      const markerPath = path.join(realDir, '.workflow-storage-v1')
      const openLockPath = path.join(realDir, '.workflow-open.lock')

      fs.writeFileSync(
        markerPath,
        FILE_RELEASE_TAG + JSON.stringify({ binding: rawLegacyBinding, release: rel100 }) + '\n',
        { mode: 0o600 },
      )

      const rel110Fresh = makeRelease('1.1.0', '1.1.0', {
        migratedFrom: { workflowCompatibilityEpoch: 1, pluginVersions: { 'dsh-unitflow': '1.0.0', 'unitflow-core': '1.0.0' }, migratedAt: '2026-12-01T00:00:00.000Z' },
      })
      const origLstat = fs.lstatSync
      let interposed = false
      const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
        if (!interposed && path.resolve(String(p)) === openLockPath) {
          interposed = true
          spy.mock.restore()
          fs.writeFileSync(
            markerPath,
            FILE_RELEASE_TAG + JSON.stringify({ binding: rawLegacyBinding, release: rel110Fresh }) + '\n',
            { mode: 0o600 },
          )
        }
        return origLstat.call(fs, p, opts)
      })
      let res
      try {
        res = convertWorkflowInstance(realDir, {
          storageRoot: realRoot,
          backupDir: path.join(ws.base, 'backups-c'),
          targetRelease: rel110,
          dryRun: false,
          _platform: 'win32',
        })
      } finally {
        spy.mock.restore()
      }
      assert.equal(interposed, true)
      assert.equal(res.ok, true)
      assert.equal(res.changed, true)
      assert.equal(res.release.changed, false)
      assert.deepEqual(res.release.release, rel110Fresh)
      const finalMarker = JSON.parse(fs.readFileSync(markerPath, 'utf8').slice(FILE_RELEASE_TAG.length))
      assert.equal(finalMarker.binding, canonicalBinding)
      assert.deepEqual(finalMarker.release, rel110Fresh, 'Binding upgrade must preserve freshly re-read release object')
    } finally {
      ws.cleanup()
    }
  }

  // Subcase D: unfrozen files workflow (no marker in preflight) raced by concurrent admitWorkflowRelease(1.1.0)
  // before .workflow-open.lock -> converter targeting 1.0.0 rejects with WORKFLOW_PLUGIN_DOWNGRADE and preserves 1.1.0!
  {
    const ws = createTempWorkspace('astra-r9-4-files-unfrozen-race-')
    try {
      const mixedRoot = path.join(ws.base, 'WinRelD')
      const mixedDir = path.join(mixedRoot, 'FlowD')
      fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })
      const realRoot = fs.realpathSync(mixedRoot)
      const realDir = fs.realpathSync(mixedDir)
      const canonicalBinding = storageBinding(realRoot, realDir, 'win32')
      const markerPath = path.join(realDir, '.workflow-storage-v1')
      const openLockPath = path.join(realDir, '.workflow-open.lock')

      const origLstat = fs.lstatSync
      let interposed = false
      const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
        if (!interposed && path.resolve(String(p)) === openLockPath) {
          interposed = true
          spy.mock.restore()
          admitWorkflowRelease(
            { projectRoot: realRoot, storageRoot: realRoot, directory: realDir, platform: 'win32' },
            null,
            rel110,
          )
        }
        return origLstat.call(fs, p, opts)
      })
      try {
        assert.throws(
          () => convertWorkflowInstance(realDir, {
            storageRoot: realRoot,
            backupDir: path.join(ws.base, 'backups-d'),
            targetRelease: rel100,
            dryRun: false,
            _platform: 'win32',
          }),
          err => err?.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
        )
      } finally {
        spy.mock.restore()
      }
      assert.equal(interposed, true)
      const finalMarker = JSON.parse(fs.readFileSync(markerPath, 'utf8').slice(FILE_RELEASE_TAG.length))
      assert.equal(finalMarker.binding, canonicalBinding)
      assert.deepEqual(finalMarker.release, rel110)
    } finally {
      ws.cleanup()
    }
  }
})

test('DSH R9 P1 #4 (SQLite mode): fresh re-read inside .workflow-open.lock skips redundant marker rewrite, rejects tampered marker, and DB transaction blocks concurrent release downgrade', t => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')
  const rel110 = makeRelease('1.1.0', '1.1.0')

  // Subcase A: SQLite legacy marker already upgraded concurrently before .workflow-open.lock -> left untouched!
  {
    const ws = createTempWorkspace('astra-r9-4-sqlite-marker-race-')
    try {
      const mixedRoot = path.join(ws.base, 'WinSqlA')
      const mixedDir = path.join(mixedRoot, 'FlowSqlA')
      fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })
      const realRoot = fs.realpathSync(mixedRoot)
      const realDir = fs.realpathSync(mixedDir)
      const canonicalBinding = storageBinding(realRoot, realDir, 'win32')
      const rawLegacyBinding = legacyStorageBinding(realRoot, realDir)
      const markerPath = path.join(realDir, '.workflow-storage-v1')
      const openLockPath = path.join(realDir, '.workflow-open.lock')

      const seedDb = new WorkflowDatabase(realDir, canonicalBinding, { create: true })
      try {
        seedDb.transaction(() => {
          seedDb.db.exec('ALTER TABLE instance ADD COLUMN workflow_release TEXT; PRAGMA user_version=2')
          seedDb.q('UPDATE instance SET workflow_release=? WHERE id=1').run(JSON.stringify(rel100))
        })
      } finally {
        seedDb.close()
      }
      fs.writeFileSync(markerPath, rawLegacyBinding + '\n', { mode: 0o600 })

      const origLstat = fs.lstatSync
      let interposed = false
      let upgradedStat = null
      const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
        if (!interposed && path.resolve(String(p)) === openLockPath) {
          interposed = true
          spy.mock.restore()
          const storage = openWorkflowStorage({
            projectRoot: realRoot,
            storageRoot: realRoot,
            directory: realDir,
            storageFormat: 'sqlite',
            platform: 'win32',
          })
          storage.close()
          upgradedStat = origLstat.call(fs, markerPath, { bigint: true })
        }
        return origLstat.call(fs, p, opts)
      })
      let res
      try {
        res = convertWorkflowInstance(realDir, {
          storageRoot: realRoot,
          backupDir: path.join(ws.base, 'backups-sql-a'),
          targetRelease: rel100,
          dryRun: false,
          _platform: 'win32',
        })
      } finally {
        spy.mock.restore()
      }
      assert.equal(interposed, true)
      assert.equal(res.ok, true)
      assert.equal(res.changed, false)
      assert.equal(res.alreadyMigrated, true)
      assert.equal(fs.lstatSync(markerPath, { bigint: true }).ino, upgradedStat.ino, 'Already-canonical SQLite marker must be left untouched')
      assert.equal(fs.readFileSync(markerPath, 'utf8'), canonicalBinding + '\n')
    } finally {
      ws.cleanup()
    }
  }

  // Subcase B: SQLite marker concurrently tampered to foreign binding before .workflow-open.lock -> rejected!
  {
    const ws = createTempWorkspace('astra-r9-4-sqlite-marker-tamper-')
    try {
      const mixedRoot = path.join(ws.base, 'WinSqlB')
      const mixedDir = path.join(mixedRoot, 'FlowSqlB')
      fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })
      const realRoot = fs.realpathSync(mixedRoot)
      const realDir = fs.realpathSync(mixedDir)
      const canonicalBinding = storageBinding(realRoot, realDir, 'win32')
      const rawLegacyBinding = legacyStorageBinding(realRoot, realDir)
      const foreignBinding = storageBinding(path.join(ws.base, 'OtherRoot'), realDir, 'win32')
      const markerPath = path.join(realDir, '.workflow-storage-v1')
      const openLockPath = path.join(realDir, '.workflow-open.lock')

      const seedDb = new WorkflowDatabase(realDir, canonicalBinding, { create: true })
      try {
        seedDb.transaction(() => {
          seedDb.db.exec('ALTER TABLE instance ADD COLUMN workflow_release TEXT; PRAGMA user_version=2')
          seedDb.q('UPDATE instance SET workflow_release=? WHERE id=1').run(JSON.stringify(rel100))
        })
      } finally {
        seedDb.close()
      }
      fs.writeFileSync(markerPath, rawLegacyBinding + '\n', { mode: 0o600 })

      const origLstat = fs.lstatSync
      let interposed = false
      const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
        if (!interposed && path.resolve(String(p)) === openLockPath) {
          interposed = true
          spy.mock.restore()
          fs.writeFileSync(markerPath, foreignBinding + '\n', { mode: 0o600 })
        }
        return origLstat.call(fs, p, opts)
      })
      try {
        assert.throws(
          () => convertWorkflowInstance(realDir, {
            storageRoot: realRoot,
            backupDir: path.join(ws.base, 'backups-sql-b'),
            targetRelease: rel100,
            dryRun: false,
            _platform: 'win32',
          }),
          err => err?.code === 'WORKFLOW_STORAGE_IDENTITY_MISMATCH',
        )
      } finally {
        spy.mock.restore()
      }
      assert.equal(interposed, true)
      assert.equal(fs.readFileSync(markerPath, 'utf8'), foreignBinding + '\n', 'Converter must not overwrite a tampered foreign SQLite marker')
    } finally {
      ws.cleanup()
    }
  }

  // Subcase C: SQLite release upgrade (0.9.0 -> target 1.0.0) raced by concurrent admitWorkflowRelease(1.1.0)
  // -> DB transaction re-reads workflow_release fresh, throws WORKFLOW_PLUGIN_DOWNGRADE, preserves 1.1.0!
  {
    const ws = createTempWorkspace('astra-r9-4-sqlite-release-race-')
    try {
      const storage = openWorkflowStorage({
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        directory: ws.directory,
        storageFormat: 'sqlite',
      })
      try {
        admitWorkflowRelease(
          { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory },
          storage,
          rel090,
        )
      } finally {
        storage.close()
      }

      const origTx = WorkflowDatabase.prototype.transaction
      let interposed = false
      const txSpy = t.mock.method(WorkflowDatabase.prototype, 'transaction', function patchedTx(fn) {
        if (!interposed && !this.readOnly && path.resolve(this.directory) === fs.realpathSync(ws.directory)) {
          interposed = true
          txSpy.mock.restore()
          const racer = openWorkflowStorage({
            projectRoot: ws.projectRoot,
            storageRoot: ws.storageRoot,
            directory: ws.directory,
            storageFormat: 'sqlite',
          })
          try {
            admitWorkflowRelease(
              { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory },
              racer,
              rel110,
            )
          } finally {
            racer.close()
          }
        }
        return origTx.call(this, fn)
      })
      try {
        assert.throws(
          () => convertWorkflowInstance(ws.directory, {
            projectRoot: ws.projectRoot,
            storageRoot: ws.storageRoot,
            backupDir: path.join(ws.base, 'backups-sql-c'),
            targetRelease: rel100,
            dryRun: false,
          }),
          err => err?.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
        )
      } finally {
        txSpy.mock.restore()
      }
      assert.equal(interposed, true)
      const checkStorage = openWorkflowStorage({
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        directory: ws.directory,
        storageFormat: 'sqlite',
      })
      try {
        const persisted = JSON.parse(checkStorage.db.q('SELECT workflow_release FROM instance WHERE id=1').get().workflow_release)
        assert.deepEqual(persisted, rel110, 'SQLite workflow_release MUST NOT be downgraded from 1.1.0 to 1.0.0')
      } finally {
        checkStorage.close()
      }
    } finally {
      ws.cleanup()
    }
  }
})

// ============================================================================
// 2. [DSH R9 P2 #11] Converter MUST NOT certify a SQLite store missing local
//    .workflow-storage-v1 as alreadyMigrated: true, changed: false. On dryRun
//    it must report repair needed without mutating disk; on apply it must
//    repair canonical .workflow-storage-v1 under .workflow-open.lock, verify it
//    in Phase 4, and allow runtime openWorkflowStorage() to open cleanly.
// ============================================================================

test('DSH R9 P2 #11: SQLite store with valid DB + canonical external identity but missing local .workflow-storage-v1 is detected on dryRun, repaired on apply, verified in Phase 4, and opens cleanly via openWorkflowStorage()', () => {
  const ws = createTempWorkspace('astra-r9-11-sqlite-missing-marker-')
  try {
    const targetRelease = resolveTargetRelease()
    const realRoot = fs.realpathSync(ws.storageRoot)
    const realDir = fs.realpathSync(ws.directory)
    const canonicalBinding = storageBinding(realRoot, realDir)
    const markerPath = path.join(realDir, '.workflow-storage-v1')
    const externalIdentityPath = path.join(realRoot, '.dsh', 'workflow-sqlite-v1', canonicalBinding)

    // 1. Seed a genuine, already-current SQLite store with canonical external identity & durable data
    const seeded = openWorkflowStorage({
      projectRoot: realRoot,
      storageRoot: realRoot,
      directory: realDir,
      storageFormat: 'sqlite',
    })
    try {
      admitWorkflowRelease(
        { projectRoot: realRoot, storageRoot: realRoot, directory: realDir },
        seeded,
        targetRelease,
      )
      seeded.db.put('probe.txt', Buffer.from('surviving-sqlite-payload', 'utf8'), { publicBlob: true })
    } finally {
      seeded.close()
    }

    assert.equal(fs.existsSync(markerPath), true)
    assert.equal(fs.existsSync(externalIdentityPath), true)

    // 2. Remove local .workflow-storage-v1 while keeping valid workflow.sqlite + canonical external identity
    fs.unlinkSync(markerPath)
    assert.equal(fs.existsSync(markerPath), false)

    // Runtime openWorkflowStorage() MUST fail with WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING before repair
    assert.throws(
      () => openWorkflowStorage({
        projectRoot: realRoot,
        storageRoot: realRoot,
        directory: realDir,
        storageFormat: 'sqlite',
      }),
      err => err?.code === 'WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING',
    )

    // 3. Converter dryRun: true MUST NOT certify { alreadyMigrated: true, changed: false } and MUST NOT write disk
    const dryRes = convertWorkflowInstance(realDir, {
      projectRoot: realRoot,
      storageRoot: realRoot,
      dryRun: true,
    })
    assert.equal(dryRes.ok, true)
    assert.equal(dryRes.mode, 'sqlite')
    assert.equal(dryRes.binding, canonicalBinding)
    assert.equal(dryRes.changed, true, 'dryRun MUST report changed: true when local .workflow-storage-v1 is missing')
    assert.equal(dryRes.alreadyMigrated, false, 'dryRun MUST report alreadyMigrated: false when local .workflow-storage-v1 is missing')
    assert.equal(dryRes.missingLocalMarker, true, 'dryRun MUST flag missingLocalMarker: true')
    assert.equal(fs.existsSync(markerPath), false, 'dryRun MUST NOT create .workflow-storage-v1 on disk')

    const dryAll = convertAll({
      workflowDir: realDir,
      projectRoot: realRoot,
      storageRoot: realRoot,
      dryRun: true,
    })
    assert.equal(dryAll.ok, true)
    assert.equal(dryAll.changed, true)
    assert.equal(dryAll.alreadyMigrated, false)
    assert.equal(dryAll.phases.workflow.missingLocalMarker, true)
    assert.equal(fs.existsSync(markerPath), false)

    // 4. Converter dryRun: false MUST repair canonical .workflow-storage-v1 under lock, pass Phase 4, and report changed: true
    const applyRes = convertWorkflowInstance(realDir, {
      projectRoot: realRoot,
      storageRoot: realRoot,
      backupDir: path.join(ws.base, 'backups-r9-11'),
      dryRun: false,
    })
    assert.equal(applyRes.ok, true)
    assert.equal(applyRes.mode, 'sqlite')
    assert.equal(applyRes.binding, canonicalBinding)
    assert.equal(applyRes.changed, true)
    assert.equal(applyRes.alreadyMigrated, false)
    assert.equal(applyRes.verification.ok, true)
    assert.equal(fs.existsSync(markerPath), true)
    assert.equal(fs.readFileSync(markerPath, 'utf8'), canonicalBinding + '\n')

    // 5. Runtime openWorkflowStorage() MUST now open cleanly and preserve all durable data!
    const reopened = openWorkflowStorage({
      projectRoot: realRoot,
      storageRoot: realRoot,
      directory: realDir,
      storageFormat: 'sqlite',
    })
    try {
      assert.equal(reopened.binding, canonicalBinding)
      assert.equal(reopened.db.read('probe.txt').toString('utf8'), 'surviving-sqlite-payload')
    } finally {
      reopened.close()
    }

    // 6. Re-running converter (dryRun and apply) is now strictly idempotent
    const rerunDry = convertWorkflowInstance(realDir, {
      projectRoot: realRoot,
      storageRoot: realRoot,
      dryRun: true,
    })
    assert.equal(rerunDry.ok, true)
    assert.equal(rerunDry.changed, false)
    assert.equal(rerunDry.alreadyMigrated, true)
    assert.equal(rerunDry.missingLocalMarker, undefined)

    const rerunApply = convertWorkflowInstance(realDir, {
      projectRoot: realRoot,
      storageRoot: realRoot,
      backupDir: path.join(ws.base, 'backups-r9-11-noop'),
      dryRun: false,
    })
    assert.equal(rerunApply.ok, true)
    assert.equal(rerunApply.changed, false)
    assert.equal(rerunApply.alreadyMigrated, true)
  } finally {
    ws.cleanup()
  }
})

test('DSH R9 P2 #11 (edge cases): missing local SQLite marker with legacy Windows identity, without external identity, and Phase 4 guard if marker disappears before verification', t => {
  const targetRelease = resolveTargetRelease()

  // Edge A: Legacy Windows SQLite DB + legacy external identity + missing local .workflow-storage-v1
  {
    const ws = createTempWorkspace('astra-r9-11-win-legacy-')
    try {
      const mixedRoot = path.join(ws.base, 'WinSqlMissing')
      const mixedDir = path.join(mixedRoot, 'WorkMissing')
      fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })
      const realRoot = fs.realpathSync(mixedRoot)
      const realDir = fs.realpathSync(mixedDir)
      const canonicalBinding = storageBinding(realRoot, realDir, 'win32')
      const rawLegacyBinding = legacyStorageBinding(realRoot, realDir)
      const markerPath = path.join(realDir, '.workflow-storage-v1')
      const extDir = path.join(realRoot, '.dsh', 'workflow-sqlite-v1')
      fs.mkdirSync(extDir, { recursive: true, mode: 0o700 })
      const legacyExtPath = path.join(extDir, rawLegacyBinding)
      const canonicalExtPath = path.join(extDir, canonicalBinding)

      const seedDb = new WorkflowDatabase(realDir, rawLegacyBinding, { create: true })
      try {
        seedDb.transaction(() => {
          seedDb.db.exec('ALTER TABLE instance ADD COLUMN workflow_release TEXT; PRAGMA user_version=2')
          seedDb.q('UPDATE instance SET workflow_release=? WHERE id=1').run(JSON.stringify(targetRelease))
          seedDb.put('win.txt', Buffer.from('win-sqlite-missing-marker', 'utf8'), { publicBlob: true })
        })
      } finally {
        seedDb.close()
      }
      fs.writeFileSync(legacyExtPath, rawLegacyBinding + '\n', { mode: 0o600 })
      assert.equal(fs.existsSync(markerPath), false)

      assert.throws(
        () => openWorkflowStorage({
          projectRoot: realRoot,
          storageRoot: realRoot,
          directory: realDir,
          storageFormat: 'sqlite',
          platform: 'win32',
        }),
        err => err?.code === 'WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING',
      )

      const dryRes = convertWorkflowInstance(realDir, {
        storageRoot: realRoot,
        dryRun: true,
        _platform: 'win32',
      })
      assert.equal(dryRes.ok, true)
      assert.equal(dryRes.changed, true)
      assert.equal(dryRes.alreadyMigrated, false)
      assert.equal(dryRes.missingLocalMarker, true)
      assert.equal(dryRes.binding, canonicalBinding)
      assert.equal(fs.existsSync(markerPath), false)

      const applyRes = convertWorkflowInstance(realDir, {
        storageRoot: realRoot,
        backupDir: path.join(ws.base, 'backups-win-missing'),
        dryRun: false,
        _platform: 'win32',
      })
      assert.equal(applyRes.ok, true)
      assert.equal(applyRes.changed, true)
      assert.equal(applyRes.alreadyMigrated, false)
      assert.equal(fs.readFileSync(markerPath, 'utf8'), canonicalBinding + '\n')
      assert.equal(fs.readFileSync(canonicalExtPath, 'utf8'), canonicalBinding + '\n')
      assert.equal(fs.existsSync(legacyExtPath), false)

      const opened = openWorkflowStorage({
        projectRoot: realRoot,
        storageRoot: realRoot,
        directory: realDir,
        storageFormat: 'sqlite',
        platform: 'win32',
      })
      try {
        assert.equal(opened.binding, canonicalBinding)
        assert.equal(opened.db.read('win.txt').toString('utf8'), 'win-sqlite-missing-marker')
      } finally {
        opened.close()
      }
    } finally {
      ws.cleanup()
    }
  }

  // Edge B: Valid workflow.sqlite WITHOUT external identity AND WITHOUT local .workflow-storage-v1
  {
    const ws = createTempWorkspace('astra-r9-11-no-ext-')
    try {
      const realRoot = fs.realpathSync(ws.storageRoot)
      const realDir = fs.realpathSync(ws.directory)
      const canonicalBinding = storageBinding(realRoot, realDir)
      const markerPath = path.join(realDir, '.workflow-storage-v1')

      const seedDb = new WorkflowDatabase(realDir, canonicalBinding, { create: true })
      try {
        seedDb.transaction(() => {
          seedDb.db.exec('ALTER TABLE instance ADD COLUMN workflow_release TEXT; PRAGMA user_version=2')
          seedDb.q('UPDATE instance SET workflow_release=? WHERE id=1').run(JSON.stringify(targetRelease))
        })
      } finally {
        seedDb.close()
      }
      assert.equal(fs.existsSync(markerPath), false)

      assert.throws(
        () => openWorkflowStorage({
          projectRoot: realRoot,
          storageRoot: realRoot,
          directory: realDir,
          storageFormat: 'sqlite',
        }),
        err => err?.code === 'WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE',
      )

      const dryRes = convertWorkflowInstance(realDir, {
        storageRoot: realRoot,
        dryRun: true,
      })
      assert.equal(dryRes.changed, true)
      assert.equal(dryRes.alreadyMigrated, false)
      assert.equal(dryRes.missingLocalMarker, true)

      const applyRes = convertWorkflowInstance(realDir, {
        storageRoot: realRoot,
        backupDir: path.join(ws.base, 'backups-no-ext'),
        dryRun: false,
      })
      assert.equal(applyRes.ok, true)
      assert.equal(applyRes.changed, true)
      assert.equal(fs.readFileSync(markerPath, 'utf8'), canonicalBinding + '\n')

      const opened = openWorkflowStorage({
        projectRoot: realRoot,
        storageRoot: realRoot,
        directory: realDir,
        storageFormat: 'sqlite',
      })
      opened.close()
    } finally {
      ws.cleanup()
    }
  }

  // Edge C: Phase 4 verification MUST throw WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING if .workflow-storage-v1
  // disappears after preflight on an otherwise-unchanged SQLite store (never silently certify!).
  {
    const ws = createTempWorkspace('astra-r9-11-phase4-missing-')
    try {
      const realRoot = fs.realpathSync(ws.storageRoot)
      const realDir = fs.realpathSync(ws.directory)
      const markerPath = path.join(realDir, '.workflow-storage-v1')

      const seeded = openWorkflowStorage({
        projectRoot: realRoot,
        storageRoot: realRoot,
        directory: realDir,
        storageFormat: 'sqlite',
      })
      try {
        admitWorkflowRelease(
          { projectRoot: realRoot, storageRoot: realRoot, directory: realDir },
          seeded,
          targetRelease,
        )
      } finally {
        seeded.close()
      }

      const origQ = WorkflowDatabase.prototype.q
      let bindingQueryCount = 0
      let unlinkedBeforePhase4 = false
      const spy = t.mock.method(WorkflowDatabase.prototype, 'q', function patchedQ(sql, ...rest) {
        if (sql === 'SELECT binding FROM instance WHERE id=1') {
          bindingQueryCount++
          // Call 1: WorkflowDatabase constructor verification; Call 2: Phase 4 verification!
          if (bindingQueryCount === 2 && fs.existsSync(markerPath)) {
            unlinkedBeforePhase4 = true
            fs.unlinkSync(markerPath)
          }
        }
        return origQ.call(this, sql, ...rest)
      })
      try {
        assert.throws(
          () => convertWorkflowInstance(realDir, {
            projectRoot: realRoot,
            storageRoot: realRoot,
            dryRun: false,
          }),
          err => err?.code === 'WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING',
          'Phase 4 verification MUST reject missing .workflow-storage-v1 with WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING',
        )
      } finally {
        spy.mock.restore()
      }
      assert.equal(unlinkedBeforePhase4, true)
    } finally {
      ws.cleanup()
    }
  }
})
