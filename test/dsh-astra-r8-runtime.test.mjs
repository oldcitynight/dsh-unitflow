// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { digest } from 'unitflow-core/graph'
import { DirectJournal } from 'unitflow-core/engine/execution/direct-journal.mjs'
import { createDshBlobStore } from '../adapter/blob-store.mjs'
import { acquireFileLease } from '../platform/store.mjs'
import { WorkflowDatabase } from '../workflow-database.mjs'
import {
  legacyStorageBinding,
  legacyStorageBindings,
  openWorkflowStorage,
  storageBinding,
} from '../workflow-io.mjs'
import {
  convertAll,
  convertWorkflowInstance,
  resolveTargetRelease,
  verifyContinuationJournal,
} from '../scripts/convert.mjs'
import { createTempWorkspace } from './helpers/mock-sse-server.mjs'

const FILE_RELEASE_TAG = 'files-compatibility-v1\n'

const seal = value => {
  const body = JSON.parse(JSON.stringify(value))
  return { ...body, checksum: digest(body) }
}
const encodeSealed = value => Buffer.from(JSON.stringify(seal(value)) + '\n', 'utf8')

function makeEioError(file, syscall = 'open') {
  return Object.assign(new Error(`EIO: i/o error, ${syscall} '${file}'`), {
    code: 'EIO',
    errno: -5,
    syscall,
    path: file,
  })
}

function makeEaccesError(file, syscall = 'open') {
  return Object.assign(new Error(`EACCES: permission denied, ${syscall} '${file}'`), {
    code: 'EACCES',
    errno: -13,
    syscall,
    path: file,
  })
}

// ============================================================================
// 1. [DSH R8 P2 #15] Converter MUST accept legacy Windows storage bindings
//    accepted by storage (both files-mode and SQLite-mode), upgrade markers to
//    canonical binding on non-dry-run migration, and reject foreign bindings.
// ============================================================================

test('DSH R8 P2 #15 (files mode): converter accepts legacy mixed-case Windows storage bindings on dryRun and upgrades marker to canonical binding on apply while rejecting foreign bindings', () => {
  const ws = createTempWorkspace('astra-r8-15-files-')
  try {
    const mixedRoot = path.join(ws.base, 'Data')
    const mixedDir = path.join(mixedRoot, 'Work')
    fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })
    const realRoot = fs.realpathSync(mixedRoot)
    const realDir = fs.realpathSync(mixedDir)

    const canonicalBinding = storageBinding(realRoot, realDir, 'win32')
    const rawLegacyBinding = legacyStorageBinding(realRoot, realDir)
    assert.notEqual(canonicalBinding, rawLegacyBinding, 'Fixture must have distinct canonical and raw-case Windows bindings')
    assert.ok(
      legacyStorageBindings(realRoot, realDir, 'win32').includes(rawLegacyBinding),
      'workflow-io legacyStorageBindings() must recognize rawLegacyBinding',
    )

    const targetRelease = resolveTargetRelease()
    const legacyRelease = {
      workflowCompatibilityEpoch: targetRelease.workflowCompatibilityEpoch,
      pluginVersions: { 'dsh-dynamic-context': '0.9.0', 'dsh-better-task-grapth': '0.9.0' },
    }
    const markerPath = path.join(realDir, '.workflow-storage-v1')
    const legacyMarkerText = FILE_RELEASE_TAG + JSON.stringify({ binding: rawLegacyBinding, release: legacyRelease }) + '\n'
    fs.writeFileSync(markerPath, legacyMarkerText, { mode: 0o600 })

    // (a) dryRun: true with _platform: 'win32' MUST accept legacy Windows binding without mutating disk
    const dryRes = convertWorkflowInstance(realDir, {
      storageRoot: realRoot,
      dryRun: true,
      _platform: 'win32',
    })
    assert.equal(dryRes.ok, true)
    assert.equal(dryRes.mode, 'files')
    assert.equal(dryRes.binding, canonicalBinding)
    assert.equal(dryRes.changed, true)
    assert.equal(fs.readFileSync(markerPath, 'utf8'), legacyMarkerText, 'dryRun must not mutate files marker')

    // (b) Non-dry-run conversion MUST accept legacy binding AND rewrite marker with canonical binding
    const backupDir = path.join(ws.base, 'backups-files-legacy')
    const applyRes = convertWorkflowInstance(realDir, {
      storageRoot: realRoot,
      backupDir,
      dryRun: false,
      _platform: 'win32',
    })
    assert.equal(applyRes.ok, true)
    assert.equal(applyRes.changed, true)
    assert.equal(applyRes.binding, canonicalBinding)
    const migratedBody = fs.readFileSync(markerPath, 'utf8')
    assert.ok(migratedBody.startsWith(FILE_RELEASE_TAG))
    const migratedJson = JSON.parse(migratedBody.slice(FILE_RELEASE_TAG.length))
    assert.equal(migratedJson.binding, canonicalBinding, 'Non-dry-run conversion must write canonical binding')

    // (c) Idempotent re-run sees canonical binding & target release
    const rerunDry = convertWorkflowInstance(realDir, {
      storageRoot: realRoot,
      dryRun: true,
      _platform: 'win32',
    })
    assert.equal(rerunDry.ok, true)
    assert.equal(rerunDry.changed, false)
    assert.equal(rerunDry.alreadyMigrated, true)

    // (d) Already-current target release with legacy Windows binding still upgrades marker to canonical
    const alreadyReleaseLegacyText = FILE_RELEASE_TAG + JSON.stringify({ binding: rawLegacyBinding, release: targetRelease }) + '\n'
    fs.writeFileSync(markerPath, alreadyReleaseLegacyText, { mode: 0o600 })
    const dryAlready = convertWorkflowInstance(realDir, {
      storageRoot: realRoot,
      dryRun: true,
      _platform: 'win32',
    })
    assert.equal(dryAlready.ok, true)
    assert.equal(dryAlready.binding, canonicalBinding)
    assert.equal(dryAlready.changed, true)
    assert.equal(dryAlready.release.changed, false)
    assert.equal(fs.readFileSync(markerPath, 'utf8'), alreadyReleaseLegacyText)

    const applyAlready = convertWorkflowInstance(realDir, {
      storageRoot: realRoot,
      backupDir: path.join(ws.base, 'backups-files-upgrade-only'),
      dryRun: false,
      _platform: 'win32',
    })
    assert.equal(applyAlready.ok, true)
    assert.equal(applyAlready.changed, true)
    assert.equal(applyAlready.release.changed, false)
    const upgradedOnlyJson = JSON.parse(fs.readFileSync(markerPath, 'utf8').slice(FILE_RELEASE_TAG.length))
    assert.equal(upgradedOnlyJson.binding, canonicalBinding)

    // (e) Genuinely foreign path binding MUST STILL throw WORKFLOW_STORAGE_IDENTITY_MISMATCH
    const foreignRoot = path.join(ws.base, 'OtherData')
    const foreignDir = path.join(foreignRoot, 'Work')
    const foreignCanonical = storageBinding(foreignRoot, foreignDir, 'win32')
    const foreignLegacy = legacyStorageBinding(foreignRoot, foreignDir)
    for (const badBinding of [foreignCanonical, foreignLegacy]) {
      fs.writeFileSync(
        markerPath,
        FILE_RELEASE_TAG + JSON.stringify({ binding: badBinding, release: targetRelease }) + '\n',
        { mode: 0o600 },
      )
      assert.throws(
        () => convertWorkflowInstance(realDir, {
          storageRoot: realRoot,
          dryRun: true,
          _platform: 'win32',
        }),
        err => err?.code === 'WORKFLOW_STORAGE_IDENTITY_MISMATCH',
        `Foreign binding ${badBinding} must be rejected with WORKFLOW_STORAGE_IDENTITY_MISMATCH`,
      )
    }

    // (f) On Linux (_platform: 'linux'), a Windows case-folded binding is NOT accepted as a legacy alias
    fs.writeFileSync(
      markerPath,
      FILE_RELEASE_TAG + JSON.stringify({ binding: canonicalBinding, release: targetRelease }) + '\n',
      { mode: 0o600 },
    )
    assert.throws(
      () => convertWorkflowInstance(realDir, {
        storageRoot: realRoot,
        dryRun: true,
        _platform: 'linux',
      }),
      err => err?.code === 'WORKFLOW_STORAGE_IDENTITY_MISMATCH',
      'Linux mode must remain strictly case-sensitive and reject win32 bindings',
    )
  } finally {
    ws.cleanup()
  }
})

test('DSH R8 P2 #15 (SQLite mode): converter accepts legacy mixed-case Windows SQLite binding + marker + .dsh/workflow-sqlite-v1/<binding> on dryRun and upgrades all artifacts on apply while rejecting foreign bindings', () => {
  const ws = createTempWorkspace('astra-r8-15-sqlite-')
  try {
    const mixedRoot = path.join(ws.base, 'WinSqlData')
    const mixedDir = path.join(mixedRoot, 'WorkFlow')
    fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })
    const realRoot = fs.realpathSync(mixedRoot)
    const realDir = fs.realpathSync(mixedDir)

    const canonicalBinding = storageBinding(realRoot, realDir, 'win32')
    const rawLegacyBinding = legacyStorageBinding(realRoot, realDir)
    assert.notEqual(canonicalBinding, rawLegacyBinding)
    assert.ok(legacyStorageBindings(realRoot, realDir, 'win32').includes(rawLegacyBinding))

    // Seed legacy SQLite DB, .workflow-storage-v1, and .dsh/workflow-sqlite-v1/<rawLegacyBinding>
    const seedDb = new WorkflowDatabase(realDir, rawLegacyBinding, { create: true })
    seedDb.put('probe.txt', Buffer.from('sqlite-legacy-win'), { publicBlob: true })
    seedDb.close()
    const markerPath = path.join(realDir, '.workflow-storage-v1')
    fs.writeFileSync(markerPath, rawLegacyBinding + '\n', { mode: 0o600 })
    const extDir = path.join(realRoot, '.dsh', 'workflow-sqlite-v1')
    fs.mkdirSync(extDir, { recursive: true, mode: 0o700 })
    const legacyExtFile = path.join(extDir, rawLegacyBinding)
    const canonicalExtFile = path.join(extDir, canonicalBinding)
    fs.writeFileSync(legacyExtFile, rawLegacyBinding + '\n', { mode: 0o600 })

    // (a) dryRun: true accepts legacy SQLite binding without mutating DB, marker, or external identity
    const dryRes = convertWorkflowInstance(realDir, {
      storageRoot: realRoot,
      dryRun: true,
      _platform: 'win32',
    })
    assert.equal(dryRes.ok, true)
    assert.equal(dryRes.mode, 'sqlite')
    assert.equal(dryRes.binding, canonicalBinding)
    assert.equal(dryRes.changed, true)
    assert.equal(fs.readFileSync(markerPath, 'utf8'), rawLegacyBinding + '\n')
    assert.equal(fs.existsSync(legacyExtFile), true)
    assert.equal(fs.existsSync(canonicalExtFile), false)
    const roCheck = new WorkflowDatabase(realDir, canonicalBinding, {
      readOnly: true,
      storageRoot: realRoot,
      platform: 'win32',
    })
    try {
      assert.equal(roCheck.q('SELECT binding FROM instance WHERE id=1').get().binding, rawLegacyBinding)
    } finally {
      roCheck.close()
    }

    // (b) convertAll dryRun also plumbs _platform cleanly
    const allDry = convertAll({
      workflowDir: realDir,
      storageRoot: realRoot,
      dryRun: true,
      _platform: 'win32',
    })
    assert.equal(allDry.ok, true)
    assert.equal(allDry.phases.workflow.binding, canonicalBinding)

    // (c) Non-dry-run conversion upgrades SQLite instance.binding, .workflow-storage-v1, and .dsh/workflow-sqlite-v1/<binding>
    const applyRes = convertWorkflowInstance(realDir, {
      storageRoot: realRoot,
      backupDir: path.join(ws.base, 'backups-sqlite-legacy'),
      dryRun: false,
      _platform: 'win32',
    })
    assert.equal(applyRes.ok, true)
    assert.equal(applyRes.changed, true)
    assert.equal(applyRes.binding, canonicalBinding)
    assert.equal(fs.readFileSync(markerPath, 'utf8'), canonicalBinding + '\n')
    assert.equal(fs.readFileSync(canonicalExtFile, 'utf8'), canonicalBinding + '\n')
    assert.equal(fs.existsSync(legacyExtFile), false, 'Superseded legacy external identity file must be removed')

    // Storage opens cleanly after migration with upgraded canonical binding and preserved data
    const opened = openWorkflowStorage({
      projectRoot: realRoot,
      storageRoot: realRoot,
      directory: realDir,
      storageFormat: 'sqlite',
      platform: 'win32',
    })
    try {
      assert.equal(opened.binding, canonicalBinding)
      assert.equal(opened.db.q('SELECT binding FROM instance WHERE id=1').get().binding, canonicalBinding)
      assert.equal(opened.db.read('probe.txt').toString('utf8'), 'sqlite-legacy-win')
    } finally {
      opened.close()
    }

    // Re-running converter is now idempotent (alreadyMigrated: true)
    const rerun = convertWorkflowInstance(realDir, {
      storageRoot: realRoot,
      dryRun: true,
      _platform: 'win32',
    })
    assert.equal(rerun.ok, true)
    assert.equal(rerun.changed, false)
    assert.equal(rerun.alreadyMigrated, true)

    // (d) Half-upgraded SQLite (DB has canonical, marker still has legacy) is accepted and repaired
    fs.writeFileSync(markerPath, rawLegacyBinding + '\n', { mode: 0o600 })
    const halfDry = convertWorkflowInstance(realDir, {
      storageRoot: realRoot,
      dryRun: true,
      _platform: 'win32',
    })
    assert.equal(halfDry.ok, true)
    assert.equal(halfDry.changed, true)
    const halfApply = convertWorkflowInstance(realDir, {
      storageRoot: realRoot,
      backupDir: path.join(ws.base, 'backups-sqlite-half'),
      dryRun: false,
      _platform: 'win32',
    })
    assert.equal(halfApply.ok, true)
    assert.equal(fs.readFileSync(markerPath, 'utf8'), canonicalBinding + '\n')

    // (e) Foreign storageRoot / foreign binding MUST STILL be rejected with WORKFLOW_STORAGE_IDENTITY_MISMATCH
    const foreignRoot = path.join(ws.base, 'ForeignRoot')
    fs.mkdirSync(foreignRoot, { recursive: true, mode: 0o700 })
    assert.throws(
      () => convertWorkflowInstance(realDir, {
        storageRoot: foreignRoot,
        dryRun: true,
        _platform: 'win32',
      }),
      err => err?.code === 'WORKFLOW_STORAGE_IDENTITY_MISMATCH',
      'Foreign storageRoot must be rejected with WORKFLOW_STORAGE_IDENTITY_MISMATCH',
    )

    // Tampered foreign marker binding is rejected even with matching DB
    const foreignBinding = storageBinding(foreignRoot, realDir, 'win32')
    fs.writeFileSync(markerPath, foreignBinding + '\n', { mode: 0o600 })
    assert.throws(
      () => convertWorkflowInstance(realDir, {
        storageRoot: realRoot,
        dryRun: true,
        _platform: 'win32',
      }),
      err => err?.code === 'WORKFLOW_STORAGE_IDENTITY_MISMATCH',
      'Foreign SQLite marker binding must be rejected with WORKFLOW_STORAGE_IDENTITY_MISMATCH',
    )
  } finally {
    ws.cleanup()
  }
})

test('DSH R8 P2 #15 (Windows case aliases): C:\\DATA\\WORK vs C:\\Data\\Work vs c:\\data\\work and simulated case-insensitive NTFS mount accept legacy & canonical bindings in both files and SQLite modes while rejecting foreign paths', t => {
  // Part A: Verify exact Windows drive-letter path aliases C:\DATA\WORK vs C:\Data\Work vs c:\data\work
  {
    const canonical = storageBinding('C:\\Data', 'C:\\Data\\Work', 'win32')
    assert.equal(storageBinding('C:\\DATA', 'C:\\DATA\\WORK', 'win32'), canonical)
    assert.equal(storageBinding('c:\\data', 'c:\\data\\work', 'win32'), canonical)

    const diskLegacy = legacyStorageBinding('C:\\Data', 'C:\\Data\\Work')
    const upperLegacy = legacyStorageBinding('C:\\DATA', 'C:\\DATA\\WORK')
    const foreignLegacy = legacyStorageBinding('C:\\Other', 'C:\\Other\\Work')

    const origNativeRealpath = fs.realpathSync.native
    const origReaddir = fs.readdirSync
    t.mock.method(fs.realpathSync, 'native', (p, ...rest) => {
      if (typeof p === 'string' && /^c:\\data(?:\\work)?$/i.test(p)) {
        return p.toLowerCase() === 'c:\\data' ? 'C:\\Data' : 'C:\\Data\\Work'
      }
      return origNativeRealpath.call(fs.realpathSync, p, ...rest)
    })
    t.mock.method(fs, 'readdirSync', (p, ...rest) => {
      if (typeof p === 'string' && /^c:\\$/i.test(p)) return ['Data']
      if (typeof p === 'string' && /^c:\\data$/i.test(p)) return ['Work']
      return origReaddir.call(fs, p, ...rest)
    })

    const fromLower = legacyStorageBindings('c:\\data', 'c:\\data\\work', 'win32')
    assert.ok(fromLower.includes(diskLegacy), 'c:\\data\\work must discover on-disk C:\\Data\\Work legacy binding')
    assert.ok(!fromLower.includes(foreignLegacy), 'foreign C:\\Other\\Work must not be accepted')

    const fromUpper = legacyStorageBindings('C:\\DATA', 'C:\\DATA\\WORK', 'win32')
    assert.ok(fromUpper.includes(diskLegacy), 'C:\\DATA\\WORK must accept on-disk C:\\Data\\Work legacy binding')
    assert.ok(fromUpper.includes(upperLegacy), 'C:\\DATA\\WORK must accept caller-case C:\\DATA\\WORK legacy binding')
    assert.ok(!fromUpper.includes(foreignLegacy), 'foreign C:\\Other\\Work must not be accepted')
    t.mock.restoreAll()
  }

  // Part B: End-to-end convertWorkflowInstance in BOTH files and SQLite modes under simulated
  // case-insensitive volume where on-disk casing is .../Data/Work and callers pass
  // .../DATA/WORK, .../Data/Work, and .../data/work!
  const ws = createTempWorkspace('astra-r8-15-case-variants-')
  try {
    const baseReal = fs.realpathSync(ws.base)
    const diskRoot = path.join(baseReal, 'Data')
    const diskFilesDir = path.join(diskRoot, 'WorkFiles')
    const diskSqliteDir = path.join(diskRoot, 'WorkSqlite')
    fs.mkdirSync(diskFilesDir, { recursive: true, mode: 0o700 })
    fs.mkdirSync(diskSqliteDir, { recursive: true, mode: 0o700 })

    const upperRoot = path.join(baseReal, 'DATA')
    const lowerRoot = path.join(baseReal, 'data')
    const upperFilesDir = path.join(upperRoot, 'WORKFILES')
    const lowerFilesDir = path.join(lowerRoot, 'workfiles')
    const upperSqliteDir = path.join(upperRoot, 'WORKSQLITE')
    const lowerSqliteDir = path.join(lowerRoot, 'worksqlite')

    // Map any case-variant of baseReal/{Data,WorkFiles,WorkSqlite} to its real on-disk path
    const mapCaseAlias = p => {
      if (typeof p !== 'string') return p
      const prefix = baseReal + path.sep
      if (!p.startsWith(prefix)) return p
      const rest = p.slice(prefix.length)
      const parts = rest.split(path.sep)
      if (parts[0]?.toLowerCase() === 'data') {
        parts[0] = 'Data'
        if (parts[1]?.toLowerCase() === 'workfiles') parts[1] = 'WorkFiles'
        else if (parts[1]?.toLowerCase() === 'worksqlite') parts[1] = 'WorkSqlite'
        return prefix + parts.join(path.sep)
      }
      return p
    }

    const origLstat = fs.lstatSync
    const origRealpath = fs.realpathSync
    const origNativeRealpath = fs.realpathSync.native
    t.mock.method(fs, 'lstatSync', (p, ...rest) => origLstat.call(fs, mapCaseAlias(p), ...rest))
    t.mock.method(fs, 'realpathSync', (p, ...rest) => origRealpath.call(fs, mapCaseAlias(p), ...rest))
    Object.defineProperty(fs.realpathSync, 'native', {
      value: (p, ...rest) => origNativeRealpath.call(fs.realpathSync, mapCaseAlias(p), ...rest),
      configurable: true,
    })

    const targetRelease = resolveTargetRelease()
    const filesCanonical = storageBinding(diskRoot, diskFilesDir, 'win32')
    const filesDiskLegacy = legacyStorageBinding(diskRoot, diskFilesDir)
    const filesUpperLegacy = legacyStorageBinding(upperRoot, upperFilesDir)
    const filesMarker = path.join(diskFilesDir, '.workflow-storage-v1')

    // Files mode: disk-case legacy binding accepted from ALL THREE caller casings (UPPER, Mixed, lower)
    fs.writeFileSync(
      filesMarker,
      FILE_RELEASE_TAG + JSON.stringify({ binding: filesDiskLegacy, release: targetRelease }) + '\n',
      { mode: 0o600 },
    )
    for (const [callerRoot, callerDir] of [
      [upperRoot, upperFilesDir],
      [diskRoot, diskFilesDir],
      [lowerRoot, lowerFilesDir],
    ]) {
      const res = convertWorkflowInstance(callerDir, {
        storageRoot: callerRoot,
        dryRun: true,
        _platform: 'win32',
      })
      assert.equal(res.ok, true)
      assert.equal(res.binding, filesCanonical)
    }

    // Files mode: uppercase legacy binding accepted when called with uppercase path (even though realpathSync canonicalizes to disk casing!)
    fs.writeFileSync(
      filesMarker,
      FILE_RELEASE_TAG + JSON.stringify({ binding: filesUpperLegacy, release: targetRelease }) + '\n',
      { mode: 0o600 },
    )
    const upperFilesRes = convertWorkflowInstance(upperFilesDir, {
      storageRoot: upperRoot,
      dryRun: true,
      _platform: 'win32',
    })
    assert.equal(upperFilesRes.ok, true)
    assert.equal(upperFilesRes.binding, filesCanonical)

    // SQLite mode: disk-case legacy binding accepted from ALL THREE caller casings (UPPER, Mixed, lower)
    const sqliteCanonical = storageBinding(diskRoot, diskSqliteDir, 'win32')
    const sqliteDiskLegacy = legacyStorageBinding(diskRoot, diskSqliteDir)
    const seedDb = new WorkflowDatabase(diskSqliteDir, sqliteDiskLegacy, { create: true })
    seedDb.close()
    fs.writeFileSync(path.join(diskSqliteDir, '.workflow-storage-v1'), sqliteDiskLegacy + '\n', { mode: 0o600 })

    for (const [callerRoot, callerDir] of [
      [upperRoot, upperSqliteDir],
      [diskRoot, diskSqliteDir],
      [lowerRoot, lowerSqliteDir],
    ]) {
      const res = convertWorkflowInstance(callerDir, {
        storageRoot: callerRoot,
        dryRun: true,
        _platform: 'win32',
      })
      assert.equal(res.ok, true)
      assert.equal(res.binding, sqliteCanonical)
    }
  } finally {
    t.mock.restoreAll()
    ws.cleanup()
  }
})

// ============================================================================
// 2. [DSH R8 P2 #16] Lease-inspection I/O error (EIO / EACCES / etc.) MUST
//    NEVER be swallowed as "inactive lease" and misreported as a crashed tail
//    (DIRECT_JOURNAL_UNCOMMITTED_TAIL). Only ENOENT means no active lease.
// ============================================================================

test('DSH R8 P2 #16: held lease reports DIRECT_EXECUTION_LEASE_HELD, EIO/EACCES on owner-file open or read propagates the I/O error (NEVER DIRECT_JOURNAL_UNCOMMITTED_TAIL), and genuine ENOENT with crashed tail still reports DIRECT_JOURNAL_UNCOMMITTED_TAIL', t => {
  const ws = createTempWorkspace('astra-r8-16-lease-eio-')
  try {
    const binding = storageBinding(ws.storageRoot, ws.directory)
    const release = resolveTargetRelease()
    fs.writeFileSync(
      path.join(ws.directory, '.workflow-storage-v1'),
      FILE_RELEASE_TAG + JSON.stringify({ binding, release }) + '\n',
      { mode: 0o600 },
    )

    const blobs = createDshBlobStore({ directory: ws.directory })
    const identity = { workflowId: 'wf_r8_16', runId: 'run_r8_16', attemptId: 'attempt_1' }
    const journal = new DirectJournal(blobs, 'attempt_1', identity)
    const rec1 = journal.append('DISPATCHED', { step: 1 })
    assert.equal(rec1.sequence, 1)

    // Write valid chained next record-2.json while head.json remains at sequence 1
    const contDir = path.join(ws.directory, 'attempt_1', 'continuation')
    const rec2Bytes = encodeSealed({
      schema: 1,
      sequence: 2,
      previous: rec1.checksum,
      identity,
      phase: 'TOOL_FINISHED',
      data: { step: 2 },
    })
    fs.writeFileSync(path.join(contDir, 'record-2.json'), rec2Bytes, { mode: 0o600 })

    const blobsLockPath = path.join(ws.directory, '.blobs-tx.lock')
    const blobsOwnerPath = blobsLockPath + '.owner'
    const workflowOwnerPath = path.join(ws.directory, '.direct-execution.lock.owner')

    // (a) Baseline: valid chained next record + held .blobs-tx.lock lease => DIRECT_EXECUTION_LEASE_HELD
    const heldLease = acquireFileLease(blobsLockPath)
    try {
      assert.equal(fs.existsSync(blobsOwnerPath), true)
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          dryRun: true,
        }),
        err => err?.code === 'DIRECT_EXECUTION_LEASE_HELD',
        'Active held lease with chained next record must report DIRECT_EXECUTION_LEASE_HELD',
      )

      // (b) Exact R8 #16 repro: keep BOTH chained record-2.json AND held lease UNCHANGED,
      //     and inject EIO on owner-file openSync => MUST propagate EIO, NEVER DIRECT_JOURNAL_UNCOMMITTED_TAIL!
      {
        const origOpenSync = fs.openSync
        const openSpy = t.mock.method(fs, 'openSync', (file, ...rest) => {
          if (file === blobsOwnerPath) {
            throw makeEioError(file, 'open')
          }
          return origOpenSync.call(fs, file, ...rest)
        })
        try {
          let observed = null
          try {
            convertWorkflowInstance(ws.directory, {
              projectRoot: ws.projectRoot,
              storageRoot: ws.storageRoot,
              dryRun: true,
            })
            assert.fail('Expected EIO to be thrown when owner-file open fails with EIO')
          } catch (err) {
            observed = err
          }
          assert.equal(
            observed?.code,
            'EIO',
            `Expected EIO from lease owner open failure, got ${observed?.code}: ${observed?.message}`,
          )
          assert.notEqual(
            observed?.code,
            'DIRECT_JOURNAL_UNCOMMITTED_TAIL',
            'EIO on owner-file open MUST NEVER be misreported as DIRECT_JOURNAL_UNCOMMITTED_TAIL',
          )
        } finally {
          openSpy.mock.restore()
        }
      }

      // (c) EACCES on owner-file openSync => MUST propagate EACCES, NEVER DIRECT_JOURNAL_UNCOMMITTED_TAIL
      {
        const origOpenSync = fs.openSync
        const openSpy = t.mock.method(fs, 'openSync', (file, ...rest) => {
          if (file === blobsOwnerPath) {
            throw makeEaccesError(file, 'open')
          }
          return origOpenSync.call(fs, file, ...rest)
        })
        try {
          assert.throws(
            () => convertWorkflowInstance(ws.directory, {
              projectRoot: ws.projectRoot,
              storageRoot: ws.storageRoot,
              dryRun: true,
            }),
            err => err?.code === 'EACCES',
            'EACCES on owner-file open must propagate EACCES and never classify as uncommitted tail',
          )
        } finally {
          openSpy.mock.restore()
        }
      }

      // (d) EIO on owner-file readFileSync (after open succeeds) => MUST propagate EIO
      {
        const origOpenSync = fs.openSync
        const origReadFileSync = fs.readFileSync
        let ownerFd = null
        const openSpy = t.mock.method(fs, 'openSync', (file, ...rest) => {
          const fd = origOpenSync.call(fs, file, ...rest)
          if (file === blobsOwnerPath) ownerFd = fd
          return fd
        })
        const readSpy = t.mock.method(fs, 'readFileSync', (target, ...rest) => {
          if (ownerFd !== null && target === ownerFd) {
            throw makeEioError(blobsOwnerPath, 'read')
          }
          return origReadFileSync.call(fs, target, ...rest)
        })
        try {
          assert.throws(
            () => convertWorkflowInstance(ws.directory, {
              projectRoot: ws.projectRoot,
              storageRoot: ws.storageRoot,
              dryRun: true,
            }),
            err => err?.code === 'EIO',
            'EIO on reading owner-file fd must propagate EIO',
          )
        } finally {
          readSpy.mock.restore()
          openSpy.mock.restore()
        }
      }
    } finally {
      heldLease.release()
    }

    // (e) EIO on .direct-execution.lock.owner when .blobs-tx.lock.owner is absent (ENOENT)
    //     MUST also propagate EIO and NEVER return DIRECT_JOURNAL_UNCOMMITTED_TAIL
    assert.equal(fs.existsSync(blobsOwnerPath), false)
    {
      const origOpenSync = fs.openSync
      const openSpy = t.mock.method(fs, 'openSync', (file, ...rest) => {
        if (file === workflowOwnerPath) {
          throw makeEioError(file, 'open')
        }
        return origOpenSync.call(fs, file, ...rest)
      })
      try {
        assert.throws(
          () => convertWorkflowInstance(ws.directory, {
            projectRoot: ws.projectRoot,
            storageRoot: ws.storageRoot,
            dryRun: true,
          }),
          err => err?.code === 'EIO',
          'EIO on .direct-execution.lock.owner must propagate EIO, never DIRECT_JOURNAL_UNCOMMITTED_TAIL',
        )
      } finally {
        openSpy.mock.restore()
      }
    }

    // (f) Genuine absent lease (ENOENT on both sentinels) with crashed uncommitted tail
    //     MUST STILL report DIRECT_JOURNAL_UNCOMMITTED_TAIL
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        dryRun: true,
      }),
      err => err?.code === 'DIRECT_JOURNAL_UNCOMMITTED_TAIL',
      'Genuine ENOENT absent lease with crashed tail must still return DIRECT_JOURNAL_UNCOMMITTED_TAIL',
    )

    // (g) Symlink lease owner sentinel (ELOOP) MUST still fail closed with WORKFLOW_STORAGE_UNSAFE_FILE
    const decoy = path.join(ws.base, 'decoy-owner.json')
    fs.writeFileSync(decoy, '{}', { mode: 0o600 })
    fs.symlinkSync(decoy, blobsOwnerPath)
    try {
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          dryRun: true,
        }),
        err => err?.code === 'WORKFLOW_STORAGE_UNSAFE_FILE',
        'Symlink lease owner sentinel must fail closed with WORKFLOW_STORAGE_UNSAFE_FILE',
      )
    } finally {
      fs.unlinkSync(blobsOwnerPath)
    }

    // (h) Initial append without head.json (record-1.json exists) + EIO on owner-file open
    //     MUST propagate EIO rather than misreporting DIRECT_NO_SAFE_CHECKPOINT
    fs.unlinkSync(path.join(contDir, 'head.json'))
    fs.unlinkSync(path.join(contDir, 'record-2.json'))
    {
      const origOpenSync = fs.openSync
      const openSpy = t.mock.method(fs, 'openSync', (file, ...rest) => {
        if (file === blobsOwnerPath) {
          throw makeEioError(file, 'open')
        }
        return origOpenSync.call(fs, file, ...rest)
      })
      try {
        assert.throws(
          () => verifyContinuationJournal(
            {
              mode: 'files',
              workflowDir: ws.directory,
              exists: k => fs.existsSync(path.join(ws.directory, k)),
              readBytes: k => fs.readFileSync(path.join(ws.directory, k)),
              resolveSnapshotRelKey: (p, r) => `${p}/${path.basename(r)}`,
            },
            'attempt_1/continuation',
          ),
          err => err?.code === 'EIO',
          'EIO during initial-append lease inspection must propagate EIO, not DIRECT_NO_SAFE_CHECKPOINT',
        )
      } finally {
        openSpy.mock.restore()
      }
    }
  } finally {
    ws.cleanup()
  }
})
