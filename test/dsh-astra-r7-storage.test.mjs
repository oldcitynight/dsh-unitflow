// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { digest } from 'unitflow-core/graph'
import { MemoryFlowJournalStore } from 'unitflow-core/engine/workflow/memory-journal-store.mjs'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { DshBlobStore } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { WorkflowDatabase, privateFile, sha256 } from '../workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../workflow-backup.mjs'
import {
  admitWorkflowRelease,
  isLegacyLedgerRow,
  isReservedPhysicalStorageKey,
  legacyStorageBinding,
  legacyStorageBindings,
  openWorkflowStorage,
  storageBinding,
  storePathKey,
} from '../workflow-io.mjs'
import {
  TrackedGraphStore,
  graphWitnessBinding,
  legacyGraphWitnessBinding,
} from '../graph-presence.mjs'
import { FileGraphStore, isReservedLedgerFileName, isReservedLedgerKey } from '../platform/store.mjs'
import { realProjectPath } from '../artifacts.mjs'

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


const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

function makeFixture(t, prefix = 'dsh-r7-storage-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const projectRoot = path.join(base, 'project')
  const storageRoot = path.join(base, 'storage')
  const directory = path.join(storageRoot, 'workflow')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  t.after(() => __ufWinSafeRm(base))
  return { base, projectRoot, storageRoot, directory }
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

function makePngPayload(seedByte) {
  // Real PNG signature + >= 4096 base64 chars so WorkflowDatabase.pieces() pins it via mediaLookup
  const raw = Buffer.alloc(3600, seedByte)
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(raw, 0)
  const sha = createHash('sha256').update(raw).digest('hex')
  const b64 = raw.toString('base64')
  const docBytes = Buffer.from(JSON.stringify({ kind: 'img', data: `data:image/png;base64,${b64}` }) + '\n')
  return { raw, sha, docBytes }
}

// ---------------------------------------------------------------------------
// 1. [DSH R7 #1] Losing exclusive files-mode tx NEVER unlinks winning wx creator's file
// ---------------------------------------------------------------------------
test('DSH R7 #1: losing exclusive files-mode tx never deletes independent wx creator winning file (linkSync and fallback)', t => {
  for (const mode of ['linkSync', 'renameFallback']) {
    const fx = makeFixture(t, `dsh-r7-1-${mode}-`)
    const store = new DshBlobStore({ directory: fx.directory })
    const targetPath = path.join(fx.directory, 'race-item.txt')
    const winnerBytes = Buffer.from(`winner-payload-${mode}`)

    const origLink = fs.linkSync
    let injected = false
    const linkSpy = t.mock.method(fs, 'linkSync', (src, dst) => {
      if (!injected && path.resolve(String(dst)) === targetPath) {
        injected = true
        // Independent wx creator wins immediately before tx's exclusive publish
        const wfd = fs.openSync(targetPath, 'wx', 0o600)
        try {
          fs.writeFileSync(wfd, winnerBytes)
          fs.fsyncSync(wfd)
        } finally {
          fs.closeSync(wfd)
        }
        if (mode === 'renameFallback') {
          throw Object.assign(new Error('ENOTSUP: no hard links'), { code: 'ENOTSUP' })
        }
      }
      return origLink(src, dst)
    })

    try {
      assert.throws(
        () => store.tx(() => {
          store.writeBytes('other-in-tx.txt', Buffer.from('rolled-back-sibling'))
          store.writeBytes('race-item.txt', Buffer.from('loser-payload'), { exclusive: true })
        }),
        { code: 'EEXIST' },
        `${mode}: losing exclusive tx must receive EEXIST`,
      )
    } finally {
      linkSpy.mock.restore()
    }

    assert.equal(fs.existsSync(targetPath), true, `${mode}: winning creator file must survive rollback`)
    assert.deepEqual(fs.readFileSync(targetPath), winnerBytes, `${mode}: winning creator bytes must be intact`)
    assert.equal(fs.existsSync(path.join(fx.directory, 'other-in-tx.txt')), false, `${mode}: tx's own sibling write must still roll back`)
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R7 #2] Case aliases on case-insensitive volumes share ONE pre-image entry
// ---------------------------------------------------------------------------
test('DSH R7 #2: case aliases in files-mode blobs.tx() share one NFC case-folded pre-image entry on case-insensitive volumes', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem or POSIX umask (covered on ubuntu-latest & macos-latest)' : false }, t => {
  // Model a case-insensitive directory layer over real disk: any path under fx.directory
  // whose basename matches case-insensitively maps to the existing on-disk spelling.
  const runCaseInsensitive = (fx, initialSaved) => {
    const dir = fx.directory
    const resolveCi = p => {
      const str = String(p)
      if (!str.startsWith(dir + path.sep)) return p
      const base = path.basename(str)
      const parent = path.dirname(str)
      if (parent !== dir) return p
      if (base.startsWith('.')) return p
      try {
        const entries = fs.readdirSync(dir)
        const match = entries.find(e => e.normalize('NFC').toLowerCase() === base.normalize('NFC').toLowerCase())
        if (match) return path.join(dir, match)
      } catch {}
      return p
    }
    const origLstat = fs.lstatSync
    const origOpen = fs.openSync
    const origRename = fs.renameSync
    const origUnlink = fs.unlinkSync
    const origRealpath = fs.realpathSync
    const s1 = t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(resolveCi(p), opts))
    const s2 = t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(resolveCi(p), flags, mode))
    const s3 = t.mock.method(fs, 'renameSync', (a, b) => origRename(resolveCi(a), resolveCi(b)))
    const s4 = t.mock.method(fs, 'unlinkSync', p => origUnlink(resolveCi(p)))
    const s5 = t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(resolveCi(p), opts))
    try {
      const store = new DshBlobStore({ directory: dir })
      if (initialSaved !== null) {
        fs.writeFileSync(path.join(dir, 'Receipt'), initialSaved, { mode: 0o600 })
      }
      assert.throws(
        () => store.tx(() => {
          store.writeBytes('Receipt', Buffer.from('aborted-first'))
          store.writeBytes('receipt', Buffer.from('aborted-second'))
          throw new Error('abort-case-alias')
        }),
        /abort-case-alias/,
      )
      if (initialSaved === null) {
        assert.equal(fs.existsSync(path.join(dir, 'Receipt')), false, 'initially absent case-alias must be absent after abort')
        assert.equal(fs.existsSync(path.join(dir, 'receipt')), false)
      } else {
        assert.equal(fs.readFileSync(path.join(dir, 'Receipt'), 'utf8'), initialSaved, 'pre-existing case-alias must restore original saved bytes')
      }
    } finally {
      s5.mock.restore()
      s4.mock.restore()
      s3.mock.restore()
      s2.mock.restore()
      s1.mock.restore()
    }
  }

  runCaseInsensitive(makeFixture(t, 'dsh-r7-2-absent-'), null)
  runCaseInsensitive(makeFixture(t, 'dsh-r7-2-saved-'), 'saved')

  // Case-sensitive Linux still tracks distinct 'Receipt' and 'receipt' files independently!
  const fxCs = makeFixture(t, 'dsh-r7-2-cs-')
  const csStore = new DshBlobStore({ directory: fxCs.directory })
  assert.throws(
    () => csStore.tx(() => {
      csStore.writeBytes('Receipt', Buffer.from('upper'))
      csStore.writeBytes('receipt', Buffer.from('lower'))
      throw new Error('abort-cs')
    }),
    /abort-cs/,
  )
  assert.equal(fs.existsSync(path.join(fxCs.directory, 'Receipt')), false)
  assert.equal(fs.existsSync(path.join(fxCs.directory, 'receipt')), false)
})

// ---------------------------------------------------------------------------
// 3. [Pi R4 #2, #10, DSH R7 #20, OC R5 #7] Files-mode read isolation, read-only fallback,
//    umask-independent mode restoration, and AggregateError on rollback failure
// ---------------------------------------------------------------------------
test('Pi R4 #2/#10, DSH R7 #20 & OC R5 #7: files-mode read isolation, read-only idle EACCES/EPERM/EROFS fallback, exact mode restore, and AggregateError', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem or POSIX umask (covered on ubuntu-latest & macos-latest)' : false }, t => {
  // Part A [Pi R4 #2]: external reader acquires .blobs-tx.lock + same-thread fence so it never observes tentative bytes
  const fxA = makeFixture(t, 'dsh-r7-readiso-')
  const writer = new DshBlobStore({ directory: fxA.directory })
  const reader = new DshBlobStore({ directory: fxA.directory })
  writer.writeBytes('doc.txt', Buffer.from('before'))
  assert.throws(
    () => writer.tx(() => {
      writer.writeBytes('doc.txt', Buffer.from('tentative'))
      assert.throws(() => reader.readBytes('doc.txt'), { code: 'EBUSY' })
      assert.throws(() => reader.readRange('doc.txt', 0, 4), { code: 'EBUSY' })
      assert.throws(() => reader.exists('doc.txt'), { code: 'EBUSY' })
      assert.throws(() => reader.stat('doc.txt'), { code: 'EBUSY' })
      assert.throws(() => reader.list(''), { code: 'EBUSY' })
      throw new Error('rollback-tentative')
    }),
    /rollback-tentative/,
  )
  assert.equal(reader.readText('doc.txt'), 'before')

  // Reader holding read isolation also blocks a same-thread writer from starting mid-read
  const origOpen = fs.openSync
  const targetDoc = path.join(fxA.directory, 'doc.txt')
  let writerBlockedDuringRead = false
  const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    if (path.resolve(String(p)) === targetDoc && !writerBlockedDuringRead) {
      writerBlockedDuringRead = true
      assert.throws(() => writer.tx(() => writer.writeBytes('doc.txt', Buffer.from('mid-read'))), { code: 'EBUSY' })
    }
    return origOpen(p, flags, mode)
  })
  try {
    assert.equal(reader.readText('doc.txt'), 'before')
    assert.equal(writerBlockedDuringRead, true)
  } finally {
    openSpy.mock.restore()
  }

  // Part B [DSH R7 #20]: read-only idle store with EACCES/EPERM/EROFS on .blobs-tx.lock reads cleanly,
  // while active .blobs-tx.lock.owner still fails closed!
  const fxB = makeFixture(t, 'dsh-r7-ro-read-')
  const roStore = new DshBlobStore({ directory: fxB.directory })
  roStore.writeBytes('note.txt', Buffer.from('readable-idle'))
  const lockFile = path.join(fxB.directory, '.blobs-tx.lock')
  const ownerFile = lockFile + '.owner'
  assert.equal(fs.existsSync(lockFile), true)
  assert.equal(fs.existsSync(ownerFile), false)

  for (const errCode of ['EACCES', 'EPERM', 'EROFS']) {
    const spy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (path.resolve(String(p)) === lockFile) {
        throw Object.assign(new Error(`${errCode}: denied`), { code: errCode })
      }
      return origOpen(p, flags, mode)
    })
    try {
      assert.equal(roStore.readText('note.txt'), 'readable-idle', `${errCode} on idle lock must allow readText`)
      assert.equal(roStore.exists('note.txt'), true)
      assert.ok(roStore.stat('note.txt'))
      assert.deepEqual(roStore.list(''), ['note.txt'])
      assert.equal(Buffer.from(roStore.readRange('note.txt', 0, 8)).toString('utf8'), 'readable')

      // When .blobs-tx.lock.owner IS present (active writer!), fallback MUST fail closed!
      fs.writeFileSync(ownerFile, JSON.stringify({ token: '00000000-0000-4000-8000-000000000001', pid: process.pid, host: os.hostname() }))
      try {
        assert.throws(() => roStore.readBytes('note.txt'), { code: errCode })
      } finally {
        fs.unlinkSync(ownerFile)
      }
    } finally {
      spy.mock.restore()
    }
  }

  // Part C [Pi R4 #10]: exact saved POSIX mode (0o644, 0o755) preserved on rollback under umask 0o077
  const fxC = makeFixture(t, 'dsh-r7-umask-')
  const modeStore = new DshBlobStore({ directory: fxC.directory })
  const f644 = path.join(fxC.directory, 'pub.txt')
  const f755 = path.join(fxC.directory, 'run.sh')
  fs.writeFileSync(f644, 'orig-644')
  fs.chmodSync(f644, 0o644)
  fs.writeFileSync(f755, 'orig-755')
  fs.chmodSync(f755, 0o755)
  const prevUmask = process.umask(0o077)
  try {
    assert.throws(
      () => modeStore.tx(() => {
        modeStore.writeBytes('pub.txt', Buffer.from('mutated'))
        modeStore.delete('run.sh')
        throw new Error('abort-mode')
      }),
      /abort-mode/,
    )
    if (process.platform !== 'win32') assert.equal(fs.statSync(f644).mode & 0o777, 0o644, 'rollback must restore exact 0644 under umask 0077')
    if (process.platform !== 'win32') assert.equal(fs.statSync(f755).mode & 0o777, 0o755, 'rollback must restore exact 0755 under umask 0077')
    assert.equal(fs.readFileSync(f644, 'utf8'), 'orig-644')
    assert.equal(fs.readFileSync(f755, 'utf8'), 'orig-755')
  } finally {
    process.umask(prevUmask)
  }

  // Part D [OC R5 #7]: non-ENOENT EIO during rollback unlink surfaces AggregateError([origError, rollbackErr])
  // while still completing remaining rollback phases (e.g. restoring pre-existing files!)
  const fxD = makeFixture(t, 'dsh-r7-rollback-eio-')
  const eioStore = new DshBlobStore({ directory: fxD.directory })
  eioStore.writeBytes('keep.txt', Buffer.from('original-keep'))
  const newPath = path.join(fxD.directory, 'fresh.txt')
  const origUnlink = fs.unlinkSync
  let failFreshUnlink = true
  const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
    if (failFreshUnlink && path.resolve(String(p)) === newPath) {
      throw Object.assign(new Error('EIO: rollback unlink failed'), { code: 'EIO' })
    }
    return origUnlink(p)
  })
  try {
    let caught = null
    try {
      eioStore.tx(() => {
        eioStore.writeBytes('fresh.txt', Buffer.from('uncommitted'))
        eioStore.writeBytes('keep.txt', Buffer.from('overwritten'))
        throw new Error('tx-callback-abort')
      })
    } catch (err) {
      caught = err
    }
    assert.ok(caught instanceof AggregateError, 'rollback EIO must throw AggregateError, not swallow error')
    assert.equal(caught.errors[0].message, 'tx-callback-abort')
    assert.equal(caught.errors[1].code, 'EIO')
    assert.equal(fs.readFileSync(path.join(fxD.directory, 'keep.txt'), 'utf8'), 'original-keep', 'Phase 3 must still restore other files')
  } finally {
    failFreshUnlink = false
    unlinkSpy.mock.restore()
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R7 #3, #4, #8, #9 & OC R5 #9] Backup manifest safety, legacy pin derivation,
//    short-read looping, restore EBUSY staging cleanup, and compaction ENOSPC cleanup
// ---------------------------------------------------------------------------
test('DSH R7 #3 & OC R5 #9: manifest() never relies on existsSync, fails closed on EIO/SyntaxError/missing-with-parts, and readBlock() loops short reads', t => {
  const fx = makeFixture(t, 'dsh-r7-backup-3-')
  const binding = storageBinding(fx.storageRoot, fx.directory)
  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  try {
    db.put('a.txt', Buffer.from('gen-1-payload-' + 'x'.repeat(256)), { publicBlob: true })
    const g1 = backupWorkflow(db)
    db.put('b.txt', Buffer.from('gen-2-payload-' + 'y'.repeat(256)), { publicBlob: true })
    const g2 = backupWorkflow(db)

    const recoveryDir = path.join(fx.directory, 'recovery')
    const manifestPath = path.join(recoveryDir, 'manifest.json')
    const origExists = fs.existsSync
    const existsSpy = t.mock.method(fs, 'existsSync', p => {
      if (path.resolve(String(p)) === manifestPath) return false
      return origExists(p)
    })
    try {
      db.put('c.txt', Buffer.from('gen-3-payload-' + 'z'.repeat(256)), { publicBlob: true })
      const g3 = backupWorkflow(db)
      assert.equal(g3.retained, 2, 'false existsSync(manifest.json) must NEVER erase prior backup history')
      const m = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content
      assert.deepEqual(m.generations.map(g => g.id), [g3.generation, g2.generation])
    } finally {
      existsSpy.mock.restore()
    }

    // OC R5 #9: short positive fs.readSync calls on part-* must loop instead of throwing WORKFLOW_BACKUP_TRUNCATED
    const origRead = fs.readSync
    let shortReadsTriggered = 0
    const readSpy = t.mock.method(fs, 'readSync', (fd, buf, offset, length, position) => {
      if (position !== null && position !== undefined && length > 19) {
        shortReadsTriggered++
        return origRead(fd, buf, offset, 19, position)
      }
      return origRead(fd, buf, offset, length, position)
    })
    try {
      const restoreTarget = path.join(fx.directory, 'restored-short-read.sqlite')
      restoreWorkflow(recoveryDir, restoreTarget)
      assert.ok(shortReadsTriggered > 0)
      assert.equal(fs.existsSync(restoreTarget), true)
    } finally {
      readSpy.mock.restore()
    }

    // Non-ENOENT EIO reading manifest.json must throw immediately and preserve all segments
    const partsBefore = fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-')).sort()
    const origReadFile = fs.readFileSync
    const readFileSpy = t.mock.method(fs, 'readFileSync', (p, opts) => {
      if (typeof p === 'string' && path.resolve(p) === manifestPath) {
        throw Object.assign(new Error('EIO: manifest read failed'), { code: 'EIO' })
      }
      return origReadFile(p, opts)
    })
    try {
      assert.throws(() => backupWorkflow(db), { code: 'EIO' })
    } finally {
      readFileSpy.mock.restore()
    }
    assert.deepEqual(fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-')).sort(), partsBefore)

    // Corrupt manifest JSON -> SyntaxError, zero segments deleted
    const savedManifest = fs.readFileSync(manifestPath)
    fs.writeFileSync(manifestPath, '{corrupt', { mode: 0o600 })
    try {
      assert.throws(() => backupWorkflow(db), SyntaxError)
      assert.deepEqual(fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-')).sort(), partsBefore)
    } finally {
      fs.writeFileSync(manifestPath, savedManifest, { mode: 0o600 })
    }

    // Missing manifest.json (ENOENT) while part-* segments exist -> fail closed WORKFLOW_BACKUP_MANIFEST_MISSING
    fs.unlinkSync(manifestPath)
    try {
      assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_MANIFEST_MISSING' })
      assert.deepEqual(fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-')).sort(), partsBefore)
    } finally {
      fs.writeFileSync(manifestPath, savedManifest, { mode: 0o600 })
    }
  } finally {
    db.close()
  }
})

test('DSH R7 #4: legacy generation omitting manifest pins derives required pins from snapshot and never evicts healthy G1', t => {
  const fx = makeFixture(t, 'dsh-r7-backup-4-')
  const binding = storageBinding(fx.storageRoot, fx.directory)
  const img = makePngPayload(0x41)
  const sourceImg = path.join(fx.base, 'source-img.png')
  fs.writeFileSync(sourceImg, img.raw, { mode: 0o600 })

  const db = new WorkflowDatabase(fx.directory, binding, {
    create: true,
    mediaLookup: sha => (sha === img.sha ? sourceImg : null),
  })
  try {
    // G1: healthy generation with no media pins
    db.put('plain.txt', Buffer.from('healthy-g1'), { publicBlob: true })
    const g1 = backupWorkflow(db)

    // G2: generation referencing pinned media img.sha
    db.put('img-doc.json', img.docBytes, { publicBlob: true })
    const g2 = backupWorkflow(db)

    const recoveryDir = path.join(fx.directory, 'recovery')
    const manifestPath = path.join(recoveryDir, 'manifest.json')
    const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
    // Convert G2 into legacy v1 format (omit `pins`) and re-seal checksum
    const g2Row = parsed.content.generations.find(g => g.id === g2.generation)
    delete g2Row.pins
    parsed.checksum = sha256(JSON.stringify(parsed.content))
    fs.writeFileSync(manifestPath, JSON.stringify(parsed), { mode: 0o600 })

    // Remove the media pin referenced by legacy G2 AND remove img-doc from live DB so G3 is healthy!
    const pinPath = path.join(fx.directory, 'media-pins', img.sha)
    assert.equal(fs.existsSync(pinPath), true)
    db.remove('img-doc.json')
    fs.unlinkSync(pinPath)

    // Capture G3: legacy G2 MUST be detected as missing its derived pin and dropped, retaining healthy G1!
    const g3 = backupWorkflow(db)
    const after = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content
    assert.deepEqual(after.generations.map(g => g.id), [g3.generation, g1.generation], 'must drop unrestorable legacy G2 and keep healthy G1')

    // Verify retained G1 restores cleanly
    const restoredG1 = path.join(fx.directory, 'restored-g1.sqlite')
    restoreWorkflow(recoveryDir, restoredG1, g1.generation)
    assert.equal(fs.existsSync(restoredG1), true)
  } finally {
    db.close()
  }
})

test('DSH R7 #8 & #9: restore cleans staged hard-link after transient EBUSY (nlink===1), preserves record dirs on post-link EIO, and compaction cleans partial segment on first-write ENOSPC', t => {
  const fx = makeFixture(t, 'dsh-r7-backup-89-')
  const binding = storageBinding(fx.storageRoot, fx.directory)
  const db = new WorkflowDatabase(fx.directory, binding, { create: true })
  try {
    // Seed a managed record directory so restore creates `attempt_r7`
    db.put('attempt_r7/trace.json', Buffer.from(JSON.stringify({ ok: true }) + '\n'), { publicBlob: true })
    db.put('big-a.bin', Buffer.alloc(96 * 1024, 0x11), { publicBlob: true })
    backupWorkflow(db)
    db.put('big-b.bin', Buffer.alloc(96 * 1024, 0x22), { publicBlob: true })
    backupWorkflow(db)

    // #9: trigger compaction by dropping big-a.bin and taking G3 so part1 has dead blocks,
    // then inject ENOSPC after 8 bytes on the FIRST write to a compaction part-*!
    db.remove('big-a.bin')
    db.put('big-c.bin', Buffer.alloc(96 * 1024, 0x33), { publicBlob: true })
    const recoveryDir = path.join(fx.directory, 'recovery')
    const origWriteFile = fs.writeFileSync
    let manifestRenames = 0
    const origRename = fs.renameSync
    let injectedEnospc = false
    const renameSpy = t.mock.method(fs, 'renameSync', (a, b) => {
      if (path.basename(String(b)) === 'manifest.json') manifestRenames++
      return origRename(a, b)
    })
    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, opts) => {
      if (manifestRenames >= 1 && typeof target === 'number' && !injectedEnospc && Buffer.isBuffer(data) && data.length >= 8) {
        injectedEnospc = true
        // Write 8 partial bytes then throw ENOSPC on first compaction segment write!
        fs.writeSync(target, data, 0, 8)
        throw Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })
      }
      return origWriteFile(target, data, opts)
    })
    try {
      assert.throws(() => backupWorkflow(db), { code: 'ENOSPC' })
      assert.equal(injectedEnospc, true)
    } finally {
      writeSpy.mock.restore()
      renameSpy.mock.restore()
    }
    const manifestAfterEnospc = JSON.parse(fs.readFileSync(path.join(recoveryDir, 'manifest.json'), 'utf8')).content
    const referencedParts = new Set(Object.values(manifestAfterEnospc.objects).map(o => o.part))
    const diskParts = fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-'))
    for (const p of diskParts) {
      assert.equal(referencedParts.has(p), true, `partial compaction segment ${p} must be cleaned up on ENOSPC`)
    }

    // #8 Part A: one-time EBUSY unlinking staged .restore-* after hard link retries cleanly and leaves nlink === 1
    const restoreDirA = path.join(fx.base, 'restore-a')
    fs.mkdirSync(restoreDirA, { recursive: true, mode: 0o700 })
    const destA = path.join(restoreDirA, 'workflow.sqlite')
    const origUnlink = fs.unlinkSync
    let ebusyLeft = 2
    const unlinkSpyA = t.mock.method(fs, 'unlinkSync', p => {
      if (path.basename(String(p)).startsWith('.restore-') && ebusyLeft > 0) {
        ebusyLeft--
        throw Object.assign(new Error('EBUSY: busy staged unlink'), { code: 'EBUSY' })
      }
      return origUnlink(p)
    })
    try {
      restoreWorkflow(recoveryDir, destA)
      assert.equal(ebusyLeft, 0)
    } finally {
      unlinkSpyA.mock.restore()
    }
    const statA = privateFile(destA)
    assert.equal(statA.nlink, 1, 'restored destination must have nlink === 1 after EBUSY retry')
    assert.equal(fs.readdirSync(restoreDirA).filter(f => f.startsWith('.restore-')).length, 0)

    // #8 Part B (Pi R4 #11 / OC R5 #10): EBUSY > 5 retries in unlinkStaged still gets cleaned by finally
    // AND post-link EIO preserves created record directories (attempt_r7) because onPublished fired before unlinkStaged!
    const restoreDirB = path.join(fx.base, 'restore-b')
    fs.mkdirSync(restoreDirB, { recursive: true, mode: 0o700 })
    const destB = path.join(restoreDirB, 'workflow.sqlite')
    let eioOnce = true
    const unlinkSpyB = t.mock.method(fs, 'unlinkSync', p => {
      if (path.basename(String(p)).startsWith('.restore-') && eioOnce) {
        eioOnce = false
        throw Object.assign(new Error('EIO: post-link unlink failure'), { code: 'EIO' })
      }
      return origUnlink(p)
    })
    try {
      assert.throws(() => restoreWorkflow(recoveryDir, destB), { code: 'EIO' })
    } finally {
      unlinkSpyB.mock.restore()
    }
    // finally STILL unlinked staged .restore-* so destB has nlink === 1 AND attempt_r7 was NOT removed!
    assert.equal(privateFile(destB).nlink, 1, 'finally must unlink staged temp even when published===true')
    assert.equal(fs.existsSync(path.join(restoreDirB, 'attempt_r7')), true, 'record dir must be preserved once published')
  } finally {
    db.close()
  }
})

// ---------------------------------------------------------------------------
// 5. [DSH R7 #5, #11 & OC R5 #1, #11, #12, #13] SQLite origin migration, tx.db.close() block,
//    backslash repair order, concurrent ALTER race, physical->virtual dir tx, and handle-leak-free open
// ---------------------------------------------------------------------------
test('DSH R7 #5 & OC R5 #1/#12: pre-origin SQLite keeps public graph/state sharing doc ID with named ledger as public, repairs backslashes first, and handles concurrent origin migration', t => {
  // Part A [DSH R7 #5]: pre-origin DB where public graph/state shares deduplicated doc ID with named ledger
  const fxA = makeFixture(t, 'dsh-r7-origin-5-')
  const bindingA = storageBinding(fxA.storageRoot, fxA.directory)
  const setupDb = new WorkflowDatabase(fxA.directory, bindingA, { create: true })
  const sharedDoc = { revision: 1, label: 'shared-named-and-public' }
  const sharedBytes = Buffer.from(JSON.stringify(sharedDoc) + '\n')
  try {
    setupDb.put('.unitflow-ledger/by-name/f-second.json/state', sharedBytes, { revision: 1 })
    setupDb.put('graph/state', sharedBytes, { publicBlob: true })
    setupDb.close()
  } catch (e) {
    setupDb.close()
    throw e
  }

  // Strip `origin` column to simulate pre-origin DB (identical doc ID shared by named ledger + public graph/state)
  const rawA = new DatabaseSync(path.join(fxA.directory, 'workflow.sqlite'))
  try {
    rawA.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
    rawA.exec('CREATE TABLE files_old(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents, generation INTEGER NOT NULL, updated INTEGER NOT NULL) WITHOUT ROWID')
    rawA.exec('INSERT INTO files_old SELECT name, parent, doc, generation, updated FROM files')
    rawA.exec('DROP TABLE files; ALTER TABLE files_old RENAME TO files; CREATE INDEX file_directory ON files(parent,name); CREATE INDEX files_doc ON files(doc); COMMIT')
  } finally {
    rawA.close()
  }

  // Read-only classification MUST classify graph/state as 'public', NOT 'legacy_ledger'!
  const roA = new WorkflowDatabase(fxA.directory, bindingA, { readOnly: true, storageRoot: fxA.storageRoot })
  try {
    assert.equal(roA.hasOriginColumn, false)
    assert.equal(roA.info('graph/state').origin, 'public')
    assert.equal(isLegacyLedgerRow(roA, 'graph/state'), false)
  } finally {
    roA.close()
  }

  // Writable reopen MUST preserve graph/state as 'public' and NOT create .unitflow-ledger/state!
  const rwA = new WorkflowDatabase(fxA.directory, bindingA, { storageRoot: fxA.storageRoot })
  try {
    assert.equal(rwA.hasOriginColumn, true)
    assert.equal(rwA.info('graph/state')?.origin, 'public')
    assert.equal(rwA.info('.unitflow-ledger/state'), undefined, 'must NOT invent default ledger from public graph/state')
    assert.equal(rwA.info('.unitflow-ledger/by-name/f-second.json/state')?.origin, 'ledger')
    assert.equal(isLegacyLedgerRow(rwA, 'graph/state'), false)
  } finally {
    rwA.close()
  }

  // Part B [OC R5 #1]: pre-origin DB with backslash `graph\state` & `graph\witness` repairs paths BEFORE origin migration
  const fxB = makeFixture(t, 'dsh-r7-backslash-')
  const bindingB = storageBinding(fxB.storageRoot, fxB.directory)
  const adapterB = createDshStorageAdapter({
    projectRoot: fxB.projectRoot,
    storageRoot: fxB.storageRoot,
    directory: fxB.directory,
    storageFormat: 'sqlite',
  })
  const doc1 = { revision: 1, title: 'backslash-legacy' }
  const ledgerB = adapterB.openLedger({ codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate })
  ledgerB.compareAndSwap(0, () => doc1)
  const stateDocId = adapterB._storage.db.info('.unitflow-ledger/state').doc
  const witnessDocId = adapterB._storage.db.info('.unitflow-ledger/witness').doc
  adapterB._storage.close()

  const rawB = new DatabaseSync(path.join(fxB.directory, 'workflow.sqlite'))
  try {
    rawB.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
    rawB.exec('CREATE TABLE files_old(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents, generation INTEGER NOT NULL, updated INTEGER NOT NULL) WITHOUT ROWID')
    rawB.prepare("INSERT INTO files_old VALUES('graph\\state','graph',?,1,1000)").run(stateDocId)
    rawB.prepare("INSERT INTO files_old VALUES('graph\\witness','graph',?,1,1000)").run(witnessDocId)
    rawB.exec('DROP TABLE files; ALTER TABLE files_old RENAME TO files; CREATE INDEX file_directory ON files(parent,name); CREATE INDEX files_doc ON files(doc); COMMIT')
  } finally {
    rawB.close()
  }

  const roB = new WorkflowDatabase(fxB.directory, bindingB, { readOnly: true, storageRoot: fxB.storageRoot })
  try {
    assert.equal(roB.info('graph/state')?.origin, 'legacy_ledger')
    assert.equal(roB.info('graph/witness')?.origin, 'legacy_ledger')
  } finally {
    roB.close()
  }

  const adapterB2 = createDshStorageAdapter({
    projectRoot: fxB.projectRoot,
    storageRoot: fxB.storageRoot,
    directory: fxB.directory,
    storageFormat: 'sqlite',
  })
  try {
    const reopenedLedger = adapterB2.openLedger({ codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate })
    assert.equal(reopenedLedger.inspect().presence.state, 'READY', 'backslash legacy ledger must stay READY after upgrade')
    assert.deepEqual(reopenedLedger.read(), doc1)
  } finally {
    adapterB2._storage.close()
  }

  // Part C [OC R5 #12]: two concurrent openers racing origin migration (interpose completed migration before BEGIN IMMEDIATE)
  const fxC = makeFixture(t, 'dsh-r7-race-origin-')
  const bindingC = storageBinding(fxC.storageRoot, fxC.directory)
  const dbC = new WorkflowDatabase(fxC.directory, bindingC, { create: true })
  dbC.close()
  const rawC = new DatabaseSync(path.join(fxC.directory, 'workflow.sqlite'))
  try {
    rawC.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
    rawC.exec('CREATE TABLE files_old(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents, generation INTEGER NOT NULL, updated INTEGER NOT NULL) WITHOUT ROWID')
    rawC.exec('DROP TABLE files; ALTER TABLE files_old RENAME TO files; CREATE INDEX file_directory ON files(parent,name); CREATE INDEX files_doc ON files(doc); COMMIT')
  } finally {
    rawC.close()
  }

  const origExec = DatabaseSync.prototype.exec
  let interposed = false
  const execSpy = t.mock.method(DatabaseSync.prototype, 'exec', function (sql) {
    if (!interposed && sql === 'BEGIN IMMEDIATE') {
      interposed = true
      // Another opener completes the migration right before our BEGIN IMMEDIATE!
      const racer = new DatabaseSync(path.join(fxC.directory, 'workflow.sqlite'))
      try {
        racer.exec("BEGIN IMMEDIATE; ALTER TABLE files ADD COLUMN origin TEXT NOT NULL DEFAULT 'public'; COMMIT")
      } finally {
        racer.close()
      }
    }
    return origExec.call(this, sql)
  })
  try {
    const dbC2 = new WorkflowDatabase(fxC.directory, bindingC)
    try {
      assert.equal(interposed, true)
      assert.equal(dbC2.hasOriginColumn, true)
      dbC2.put('ok.txt', Buffer.from('after-race'), { publicBlob: true })
      assert.equal(dbC2.read('ok.txt').toString('utf8'), 'after-race')
    } finally {
      dbC2.close()
    }
  } finally {
    execSpy.mock.restore()
  }
})

test('DSH R7 #11, OC R5 #11 & OC R5 #13: tx.db/tx.rawDb block close/open/dispose, SQLite tx converts physical file to virtual dir, and openWorkflowStorage never leaks DatabaseSync', async t => {
  // Part A [DSH R7 #11]: retained tx.db / tx.rawDb / tx cannot close or open shared SQLite connection
  const fxA = makeFixture(t, 'dsh-r7-11-')
  const bindingA = storageBinding(fxA.storageRoot, fxA.directory)
  const db = new WorkflowDatabase(fxA.directory, bindingA, { create: true })
  try {
    // Synchronous inside tx
    db.transaction(tx => {
      assert.throws(() => tx.db.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => tx.rawDb.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => tx.db.open(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => tx.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => tx.db[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    })

    // Retained from a rejected async transaction
    let leakedTxDb = null
    let leakedTxRawDb = null
    let leakedTx = null
    let deferredDone
    const deferredReady = new Promise(resolve => { deferredDone = resolve })
    assert.throws(
      () => db.transaction(tx => {
        leakedTxDb = tx.db
        leakedTxRawDb = tx.rawDb
        leakedTx = tx
        return Promise.resolve().then(() => {
          assert.throws(() => leakedTxDb.close(), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
          assert.throws(() => leakedTxRawDb.close(), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
          assert.throws(() => leakedTxDb.open(), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
          assert.throws(() => leakedTx.close(), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
          assert.throws(() => leakedTxDb[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
          deferredDone()
        })
      }),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )
    await deferredReady
    assert.equal(db.q('SELECT 1 AS n').get().n, 1, 'shared SQLite connection must remain open after blocked tx.db.close()')
  } finally {
    db.close()
  }

  // Part B [OC R5 #11]: SQLite blobs.tx(() => { blobs.delete('prior'); blobs.writeBytes('prior/child', bytes) })
  const fxB = makeFixture(t, 'dsh-r7-oc11-')
  const adapterB = createDshStorageAdapter({
    projectRoot: fxB.projectRoot,
    storageRoot: fxB.storageRoot,
    directory: fxB.directory,
    storageFormat: 'sqlite',
  })
  try {
    const priorPath = path.join(fxB.directory, 'prior')
    fs.writeFileSync(priorPath, 'physical-prior', { mode: 0o600 })

    // Rollback case: physical 'prior' MUST survive untouched if tx aborts!
    assert.throws(
      () => adapterB.blobs.tx(() => {
        adapterB.blobs.delete('prior')
        adapterB.blobs.writeBytes('prior/child', Buffer.from('nested-aborted'))
        assert.equal(adapterB.blobs.readText('prior/child'), 'nested-aborted')
        assert.equal(fs.existsSync(priorPath), true, 'physical prior must remain on disk until COMMIT')
        throw new Error('abort-convert')
      }),
      /abort-convert/,
    )
    assert.equal(fs.existsSync(priorPath), true)
    assert.equal(adapterB.blobs.readText('prior'), 'physical-prior')
    assert.equal(adapterB.blobs.exists('prior/child'), false)

    // Commit case: converts physical 'prior' into virtual directory 'prior/child' in one atomic tx!
    adapterB.blobs.tx(() => {
      adapterB.blobs.delete('prior')
      adapterB.blobs.writeBytes('prior/child', Buffer.from('converted-child'))
      assert.equal(adapterB.blobs.readText('prior/child'), 'converted-child')
      assert.deepEqual(adapterB.blobs.list('prior'), ['child'])
    })
    assert.equal(fs.existsSync(priorPath), false, 'onCommit must unlink physical prior')
    assert.equal(adapterB.blobs.readText('prior/child'), 'converted-child')
    assert.equal(adapterB.blobs.stat('prior')?.isDirectory, true)
  } finally {
    await adapterB.close()
  }

  // Part C [OC R5 #13]: startup failure in sampleInitialBackupWatermark() closes DatabaseSync with zero handle leaks
  const fxC = makeFixture(t, 'dsh-r7-oc13-')
  const initStorage = openWorkflowStorage({
    projectRoot: fxC.projectRoot,
    storageRoot: fxC.storageRoot,
    directory: fxC.directory,
    storageFormat: 'sqlite',
  })
  initStorage.close()

  let closeCount = 0
  const origDbClose = DatabaseSync.prototype.close
  const closeSpy = t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
    closeCount++
    return origDbClose.apply(this, args)
  })
  const origWatermark = WorkflowDatabase.prototype.changeWatermark
  const wmSpy = t.mock.method(WorkflowDatabase.prototype, 'changeWatermark', () => {
    throw Object.assign(new Error('EIO: watermark failed'), { code: 'EIO' })
  })
  try {
    closeCount = 0
    assert.throws(
      () => openWorkflowStorage({
        projectRoot: fxC.projectRoot,
        storageRoot: fxC.storageRoot,
        directory: fxC.directory,
        storageFormat: 'sqlite',
      }),
      { code: 'EIO' },
    )
    assert.ok(closeCount >= 1, 'openWorkflowStorage must close DatabaseSync when sampleInitialBackupWatermark fails')
  } finally {
    wmSpy.mock.restore()
    closeSpy.mock.restore()
  }
  // Subsequent clean open succeeds because registry was not poisoned
  const reopened = openWorkflowStorage({
    projectRoot: fxC.projectRoot,
    storageRoot: fxC.storageRoot,
    directory: fxC.directory,
    storageFormat: 'sqlite',
  })
  assert.ok(reopened)
  reopened.close()
})

// ---------------------------------------------------------------------------
// 6. [DSH R7 #6 & Pi R4 #3, #4, #5, #12, #13] Cross-process persistent named files-mode ledgers,
//    fail-closed manifest reads, pre-upgrade witness detection, reserved filename rejection, and evidence enforcement
// ---------------------------------------------------------------------------
test('DSH R7 #6 & Pi R4 #3/#4/#5/#12/#13: cross-process .workflow-ledgers.json persistence, fail-closed errors, pre-upgrade witness protection, reserved ledger names, and evidence enforcement', async t => {
  // Part A [DSH R7 #6 & Pi R4 #13]: cross-process persistence + evidence port enforcement
  const fxA = makeFixture(t, 'dsh-r7-6-')
  const adapterA = createDshStorageAdapter({
    projectRoot: fxA.projectRoot,
    storageRoot: fxA.storageRoot,
    directory: fxA.directory,
    storageFormat: 'files',
  })
  try {
    const ledger = adapterA.openLedger({
      fileName: 'first.json',
      codec: null,
      validate: genericValidate,
      validateUpdate: genericUpdateValidate,
    })
    const doc = { revision: 1, secret: 'named-ledger-data' }
    ledger.compareAndSwap(0, () => doc)

    const manifestPath = path.join(fxA.directory, '.workflow-ledgers.json')
    assert.equal(fs.existsSync(manifestPath), true, '.workflow-ledgers.json must be persisted on disk')
    assert.equal(isReservedPhysicalStorageKey('.workflow-ledgers.json'), true)
    assert.equal(adapterA.blobs.list('').includes('.workflow-ledgers.json'), false)
    assert.throws(() => adapterA.blobs.writeBytes('.workflow-ledgers.json', Buffer.from('{}')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

    // Pi R4 #13: evidence port MUST enforce isReservedLedgerKey on named files-mode ledgers!
    const ledgerSha = sha256(fs.readFileSync(path.join(fxA.directory, 'first.json')))
    assert.throws(() => adapterA.evidence.readText('ledger', 'first.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapterA.evidence.verify('ledger', { kind: 'artifact', ref: 'first.json', sha256: ledgerSha }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapterA.evidence.current('ledger', { kind: 'artifact', ref: 'first.json', sha256: ledgerSha }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.equal(adapterA.evidence.same('ledger', 'first.json', 'first.json'), false)

    // True fresh OS process (empty in-memory reservedLedgerFilesByDir!) CANNOT list, read, write, or delete first.json!
    const childScript = `
      import assert from 'node:assert/strict'
      import { createDshStorageAdapter } from ${JSON.stringify(pathToFileURL(path.join(PACKAGE_ROOT, 'adapter/storage-adapter.mjs')).href)}
      const cfg = ${JSON.stringify({ projectRoot: fxA.projectRoot, storageRoot: fxA.storageRoot, directory: fxA.directory, storageFormat: 'files' })}
      const adapter = createDshStorageAdapter(cfg)
      assert.equal(adapter.blobs.list('').includes('first.json'), false)
      assert.equal(adapter.blobs.list('').includes('.workflow-ledgers.json'), false)
      assert.throws(() => adapter.blobs.readBytes('first.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => adapter.blobs.writeBytes('first.json', Buffer.from('clobber')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => adapter.blobs.delete('first.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => adapter.evidence.readText('ledger', 'first.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      await adapter.close()
    `
    const res = spawnSync(process.execPath, ['--input-type=module', '-e', childScript], {
      encoding: 'utf8',
      cwd: PACKAGE_ROOT,
    })
    assert.equal(res.status, 0, `fresh process check failed: ${res.stderr}`)
    assert.deepEqual(ledger.read(), doc, 'underlying ledger must remain intact')
  } finally {
    await adapterA.close()
  }

  // Part B [Pi R4 #4]: non-ENOENT error (EIO / SyntaxError / symlink ELOOP) reading .workflow-ledgers.json MUST fail closed!
  const fxB = makeFixture(t, 'dsh-r7-pi4-')
  const manifestB = path.join(fxB.directory, '.workflow-ledgers.json')
  fs.writeFileSync(manifestB, JSON.stringify({ version: 1, ledgers: ['audit.json'] }) + '\n', { mode: 0o600 })
  const blobsB = new DshBlobStore({ directory: fxB.directory, projectRoot: fxB.projectRoot, storageRoot: fxB.storageRoot })

  const origOpen = fs.openSync
  const eioOpen = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    if (path.resolve(String(p)) === manifestB) {
      throw Object.assign(new Error('EIO: ledger manifest unreadable'), { code: 'EIO' })
    }
    return origOpen(p, flags, mode)
  })
  try {
    assert.throws(() => isReservedLedgerKey(fxB.directory, 'audit.json'), { code: 'EIO' })
    assert.throws(() => blobsB.writeBytes('audit.json', Buffer.from('overwrite')), { code: 'EIO' })
    const otherStore = new FileGraphStore({ projectRoot: fxB.storageRoot, directory: fxB.directory, fileName: 'other.json', validator: genericValidate, updateValidator: genericUpdateValidate })
    assert.throws(
      () => otherStore.compareAndSwap(0, () => ({ revision: 1, note: 'blocked-by-eio-manifest' })),
      { code: 'EIO' },
    )
  } finally {
    eioOpen.mock.restore()
  }
  // Manifest contents must remain uncorrupted
  assert.deepEqual(JSON.parse(fs.readFileSync(manifestB, 'utf8')).ledgers, ['audit.json'])

  // Corrupt JSON in .workflow-ledgers.json also fails closed
  fs.writeFileSync(manifestB, '{broken', { mode: 0o600 })
  assert.throws(() => blobsB.writeBytes('audit.json', Buffer.from('overwrite')), SyntaxError)

  // Part C [Pi R4 #5]: pre-upgrade named ledger WITHOUT .workflow-ledgers.json is protected via sealed witness.json!
  const fxC = makeFixture(t, 'dsh-r7-pi5-')
  const adapterC = createDshStorageAdapter({
    projectRoot: fxC.projectRoot,
    storageRoot: fxC.storageRoot,
    directory: fxC.directory,
    storageFormat: 'files',
  })
  const secLedger = adapterC.openLedger({ fileName: 'second.json', codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate })
  secLedger.compareAndSwap(0, () => ({ revision: 1, note: 'pre-upgrade' }))
  await adapterC.close()
  // Delete .workflow-ledgers.json to simulate pre-upgrade files-mode store
  fs.unlinkSync(path.join(fxC.directory, '.workflow-ledgers.json'))
  const childPreUpgrade = `
    import assert from 'node:assert/strict'
    import { createDshStorageAdapter } from ${JSON.stringify(pathToFileURL(path.join(PACKAGE_ROOT, 'adapter/storage-adapter.mjs')).href)}
    const cfg = ${JSON.stringify({ projectRoot: fxC.projectRoot, storageRoot: fxC.storageRoot, directory: fxC.directory, storageFormat: 'files' })}
    const adapter = createDshStorageAdapter(cfg)
    assert.equal(adapter.blobs.list('').includes('second.json'), false, 'pre-upgrade named ledger must be hidden from blobs.list')
    assert.throws(() => adapter.blobs.delete('second.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.writeBytes('second.json', Buffer.from('clobber')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.evidence.readText('ledger', 'second.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    await adapter.close()
  `
  const resC = spawnSync(process.execPath, ['--input-type=module', '-e', childPreUpgrade], {
    encoding: 'utf8',
    cwd: PACKAGE_ROOT,
  })
  assert.equal(resC.status, 0, `pre-upgrade child failed: ${resC.stderr}`)

  // Part D [Pi R4 #3]: TOCTOU race — named ledger committed between blob validation and .blobs-tx.lock acquisition!
  const fxD = makeFixture(t, 'dsh-r7-pi3-')
  const blobsD = new DshBlobStore({ directory: fxD.directory, projectRoot: fxD.projectRoot, storageRoot: fxD.storageRoot })
  const lockD = path.join(fxD.directory, '.blobs-tx.lock')
  let raced = false
  const raceOpenSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
    if (!raced && path.resolve(String(p)) === lockD) {
      raced = true
      raceOpenSpy.mock.restore()
      // Concurrent ledger opens & commits 'raced.json' right before blob acquires .blobs-tx.lock!
      const racedStore = new TrackedGraphStore({
        projectRoot: fxD.storageRoot,
        directory: fxD.directory,
        fileName: 'raced.json',
        codec: null,
        validator: genericValidate,
        updateValidator: genericUpdateValidate,
      })
      racedStore.compareAndSwap(0, () => ({ revision: 1, racer: true }))
    }
    return origOpen(p, flags, mode)
  })
  try {
    assert.throws(() => blobsD.writeBytes('raced.json', Buffer.from('clobber-race')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.equal(raced, true)
  } finally {
    raceOpenSpy.mock.restore()
  }
  const verifyRaced = new TrackedGraphStore({
    projectRoot: fxD.storageRoot,
    directory: fxD.directory,
    fileName: 'raced.json',
    codec: null,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  assert.equal(verifyRaced.inspect().presence.state, 'READY')

  // Part E [Pi R4 #12]: reserved storage filenames rejected with WORKFLOW_STORAGE_RESERVED_PATH
  const fxE = makeFixture(t, 'dsh-r7-pi12-')
  const adapterE = createDshStorageAdapter({
    projectRoot: fxE.projectRoot,
    storageRoot: fxE.storageRoot,
    directory: fxE.directory,
    storageFormat: 'files',
  })
  try {
    const reservedNames = [
      'workflow.sqlite',
      'flow-journal.sqlite',
      'flow-journal.sqlite-wal',
      'workflow.sqlite-shm',
      'custom.lock',
      'recovery',
      'media-pins',
      '.blobs-tx.lock',
      '.workflow-ledgers.json',
      '.empty-mask',
      'sub/ledger.json',
      'sub\\ledger.json',
      'bad..ledger.json',
      '..',
    ]
    for (const bad of reservedNames) {
      assert.equal(isReservedLedgerFileName(bad), true, `expected ${bad} to be reserved`)
      assert.throws(
        () => adapterE.openLedger({ fileName: bad, codec: null, validate: genericValidate, validateUpdate: genericUpdateValidate }),
        { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
        `openLedger(${bad}) must reject with WORKFLOW_STORAGE_RESERVED_PATH`,
      )
      assert.throws(
        () => new FileGraphStore({ projectRoot: fxE.storageRoot, directory: fxE.directory, fileName: bad, validator: genericValidate, updateValidator: genericUpdateValidate }),
        { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
        `FileGraphStore(${bad}) must reject with WORKFLOW_STORAGE_RESERVED_PATH`,
      )
    }
  } finally {
    await adapterE.close()
  }
})

// ---------------------------------------------------------------------------
// 7. [DSH R7 #10 & Pi R4 #22] Tombstone-first evidence on 2-link shadow & uniform .gguf policy
// ---------------------------------------------------------------------------
test('DSH R7 #10 & Pi R4 #22: evidence port checks tombstone before nlink on 2-link shadow and rejects .gguf identically in SQLite and files modes', async t => {
  const fx = makeFixture(t, 'dsh-r7-10-22-')
  const adapter = createDshStorageAdapter({
    projectRoot: fx.projectRoot,
    storageRoot: fx.storageRoot,
    directory: fx.directory,
    storageFormat: 'sqlite',
  })
  try {
    // DSH R7 #10: surviving 2-link physical shadow of a tombstoned blob
    const shadow = path.join(fx.directory, 'shadow-two.txt')
    const linkTwin = path.join(fx.base, 'shadow-twin.txt')
    const bytes = Buffer.from('two-link-shadow-bytes')
    const sha = sha256(bytes)
    fs.writeFileSync(shadow, bytes, { mode: 0o600 })
    fs.linkSync(shadow, linkTwin)
    assert.equal(fs.lstatSync(shadow).nlink, 2)

    const origUnlink = fs.unlinkSync
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
      if (path.resolve(String(p)) === shadow) {
        throw Object.assign(new Error('EBUSY: shadow locked'), { code: 'EBUSY' })
      }
      return origUnlink(p)
    })
    try {
      adapter.blobs.delete('shadow-two.txt')
    } finally {
      unlinkSpy.mock.restore()
    }
    assert.equal(fs.lstatSync(shadow).nlink, 2)

    const ref = { kind: 'artifact', ref: 'shadow-two.txt', sha256: sha }
    assert.equal(
      adapter.evidence.current('ledger', ref).status,
      'MISSING',
      'evidence.current must report MISSING, never WORKSPACE_FILE_TYPE_DENIED on tombstoned 2-link shadow',
    )
    assert.throws(() => adapter.evidence.verify('ledger', ref), { code: 'ENOENT' })
    assert.throws(() => adapter.evidence.readText('ledger', 'shadow-two.txt'), { code: 'ENOENT' })
    assert.equal(realProjectPath(fx.directory, shadow, { directory: false, allowMissing: true, singleLink: true }), shadow)
    assert.throws(() => realProjectPath(fx.directory, shadow, { directory: false, allowMissing: false, singleLink: true }), { code: 'ENOENT' })

    // Pi R4 #22: SQLite-mode verification enforces .gguf rejection identically to files mode
    const ggufBytes = Buffer.from('GGUF-model-weights')
    const ggufSha = sha256(ggufBytes)
    adapter.blobs.writeBytes('weights.gguf', ggufBytes)
    const ggufRef = { kind: 'artifact', ref: 'weights.gguf', sha256: ggufSha }
    assert.throws(() => adapter.evidence.verify('ledger', ggufRef), { code: 'MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT' })
    assert.throws(() => adapter.evidence.current('ledger', ggufRef), { code: 'MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT' })
  } finally {
    await adapter.close()
  }

  // Control: files mode produces exact same MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT
  const fxFiles = makeFixture(t, 'dsh-r7-22-files-')
  const filesAdapter = createDshStorageAdapter({
    projectRoot: fxFiles.projectRoot,
    storageRoot: fxFiles.storageRoot,
    directory: fxFiles.directory,
    storageFormat: 'files',
  })
  try {
    const ggufBytes = Buffer.from('GGUF-model-weights')
    filesAdapter.blobs.writeBytes('weights.gguf', ggufBytes)
    const ggufRef = { kind: 'artifact', ref: 'weights.gguf', sha256: sha256(ggufBytes) }
    assert.throws(() => filesAdapter.evidence.verify('ledger', ggufRef), { code: 'MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT' })
    assert.throws(() => filesAdapter.evidence.current('ledger', ggufRef), { code: 'MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT' })
  } finally {
    await filesAdapter.close()
  }
})

// ---------------------------------------------------------------------------
// 8. [DSH R7 #13, #14 & Pi R4 #15] 100.0% MemoryFlowJournalStore Parity
// ---------------------------------------------------------------------------
test('DSH R7 #13, #14 & Pi R4 #15: SqliteFlowJournalStore matches MemoryFlowJournalStore for non-transitive step order, copyStep rowid preservation, and empty JSON member segments', t => {
  for (const mode of ['hosted', 'standalone']) {
    const fx = makeFixture(t, `dsh-r7-journal-${mode}-`)
    const hostDb = mode === 'hosted'
      ? new WorkflowDatabase(fx.directory, storageBinding(fx.storageRoot, fx.directory), { create: true })
      : null
    const sqlite = hostDb
      ? new SqliteFlowJournalStore({ workflowDatabase: hostDb })
      : new SqliteFlowJournalStore({ directory: fx.directory })
    const memory = new MemoryFlowJournalStore()
    try {
      // #13: insertion order ["2", "10", "1a"] (non-transitive mixed numeric/text comparator)
      for (const k of ['2', '10', '1a']) {
        sqlite.startStep('inv-1', k, 'h-' + k)
        memory.startStep('inv-1', k, 'h-' + k)
      }
      assert.deepEqual(
        sqlite.listStepsOrdered('inv-1').map(s => s.k),
        memory.listStepsOrdered('inv-1').map(s => s.k),
        `${mode}: listStepsOrdered must match Core insertion-ordered start sequence`,
      )
      assert.deepEqual(sqlite.listStepsOrdered('inv-1').map(s => s.k), ['2', '10', '1a'])
      assert.deepEqual(sqlite.listStepKeys('inv-1'), memory.listStepKeys('inv-1'))

      // Pi R4 #15: copyStep updates in place preserving original rowid on collation ties (composed é vs decomposed e+combining acute)
      const composed = '\u00e9'
      const decomposed = 'e\u0301'
      for (const k of [composed, decomposed]) {
        sqlite.startStep('inv-tie', k, 'h1')
        memory.startStep('inv-tie', k, 'h1')
      }
      sqlite.copyStep('inv-tie', { k: composed, hash: 'h2', phase: 'done', value: { updated: true } })
      memory.copyStep('inv-tie', { k: composed, hash: 'h2', phase: 'done', value: { updated: true } })
      assert.deepEqual(
        sqlite.listStepsOrdered('inv-tie').map(s => s.k),
        memory.listStepsOrdered('inv-tie').map(s => s.k),
        `${mode}: copyStep must preserve original insertion order on localeCompare ties`,
      )
      assert.deepEqual(sqlite.listStepsOrdered('inv-tie').map(s => s.k), [composed, decomposed])

      // #14: empty JSON member segments ('fields..name', 'data.', '.a', '') match Core verbatim
      const invs = [
        { id: 'e1', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'running', fields: { '': { name: 'valid' } } },
        { id: 'e2', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'running', data: { '': 'ok' } },
        { id: 'e3', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'running', '': { a: 'lead' } },
        { id: 'e4', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'running', '': 'top-empty' },
      ]
      for (const inv of invs) {
        sqlite.bindInvocation(inv, { name: 'p1' })
        memory.bindInvocation(inv, { name: 'p1' })
      }
      for (const [field, expected] of [
        ['fields..name', 'valid'],
        ['data.', 'ok'],
        ['.a', 'lead'],
        ['', 'top-empty'],
      ]) {
        const sRes = sqlite.findInvocationByField('betweenUnits', 's1', field, expected)
        const mRes = memory.findInvocationByField('betweenUnits', 's1', field, expected)
        assert.ok(sRes, `${mode}: expected match for field ${JSON.stringify(field)}`)
        assert.deepEqual(sRes, mRes, `${mode}: findInvocationByField(${JSON.stringify(field)}) must match Core`)
        assert.deepEqual(
          sqlite.findLatestInvocationWithField('betweenUnits', 's1', field),
          memory.findLatestInvocationWithField('betweenUnits', 's1', field),
          `${mode}: findLatestInvocationWithField(${JSON.stringify(field)}) must match Core`,
        )
      }
      // Prototype-pollution & non-string fields still rejected
      for (const bad of ['__proto__', 'a.constructor.b', 'prototype', null, 123, undefined]) {
        assert.throws(() => sqlite.findInvocationByField('betweenUnits', 's1', bad, 'x'), { code: 'FLOW_INVALID_FIELD' })
      }
    } finally {
      sqlite.close()
      hostDb?.close()
    }
  }
})

// ---------------------------------------------------------------------------
// 9. [DSH R7 #18, #19 & OC R5 #2] Legacy Windows storage bindings, case-changed first reopen,
//    and legacy witness cleanup + anti-downgrade guard
// ---------------------------------------------------------------------------
test('DSH R7 #19: legacy Windows raw-case storageBinding opens and upgrades cleanly in both SQLite and files release markers', t => {
  // Part A: SQLite database + .workflow-storage-v1 + external identity seeded with raw-case Windows binding
  const fxA = makeFixture(t, 'dsh-r7-19-sql-')
  const mixedRoot = path.join(fxA.base, 'WinData')
  const mixedDir = path.join(mixedRoot, 'WorkDir')
  fs.mkdirSync(mixedDir, { recursive: true, mode: 0o700 })

  const canonicalBinding = storageBinding(mixedRoot, mixedDir, 'win32')
  const rawLegacyBinding = legacyStorageBinding(mixedRoot, mixedDir)
  assert.notEqual(canonicalBinding, rawLegacyBinding)
  assert.ok(legacyStorageBindings(mixedRoot, mixedDir, 'win32').includes(rawLegacyBinding))

  // Seed legacy SQLite DB, .workflow-storage-v1, and external identity under rawLegacyBinding
  const legacyDb = new WorkflowDatabase(mixedDir, rawLegacyBinding, { create: true })
  legacyDb.put('kept.txt', Buffer.from('legacy-win-data'), { publicBlob: true })
  legacyDb.close()
  fs.writeFileSync(path.join(mixedDir, '.workflow-storage-v1'), rawLegacyBinding + '\n', { mode: 0o600 })
  const extDir = path.join(mixedRoot, '.dsh', 'workflow-sqlite-v1')
  fs.mkdirSync(extDir, { recursive: true, mode: 0o700 })
  const legacyExtFile = path.join(extDir, rawLegacyBinding)
  fs.writeFileSync(legacyExtFile, rawLegacyBinding + '\n', { mode: 0o600 })

  // Read-only WorkflowDatabase accepts legacy Windows binding without mutating
  const roDb = new WorkflowDatabase(mixedDir, canonicalBinding, {
    readOnly: true,
    storageRoot: mixedRoot,
    platform: 'win32',
  })
  try {
    assert.equal(roDb.read('kept.txt').toString('utf8'), 'legacy-win-data')
    assert.equal(roDb.q('SELECT binding FROM instance WHERE id=1').get().binding, rawLegacyBinding)
  } finally {
    roDb.close()
  }

  // Writable openWorkflowStorage accepts rawLegacyBinding AND upgrades DB, marker, and external identity!
  const opened = openWorkflowStorage({
    projectRoot: mixedRoot,
    storageRoot: mixedRoot,
    directory: mixedDir,
    storageFormat: 'sqlite',
    platform: 'win32',
  })
  try {
    assert.equal(opened.binding, canonicalBinding)
    assert.equal(opened.db.read('kept.txt').toString('utf8'), 'legacy-win-data')
    assert.equal(opened.db.q('SELECT binding FROM instance WHERE id=1').get().binding, canonicalBinding)
    assert.equal(fs.readFileSync(path.join(mixedDir, '.workflow-storage-v1'), 'utf8'), canonicalBinding + '\n')
    assert.equal(fs.readFileSync(path.join(extDir, canonicalBinding), 'utf8'), canonicalBinding + '\n')
    assert.equal(fs.existsSync(legacyExtFile), false, 'superseded legacy external identity should be cleaned up')
  } finally {
    opened.close()
  }

  // Part B: Files-mode release marker with legacy raw-case Windows binding opens and upgrades cleanly!
  const fxB = makeFixture(t, 'dsh-r7-19-files-')
  const filesRoot = path.join(fxB.base, 'WinFilesRoot')
  const filesDir = path.join(filesRoot, 'WinFilesWork')
  fs.mkdirSync(filesDir, { recursive: true, mode: 0o700 })
  const canonicalFilesBinding = storageBinding(filesRoot, filesDir, 'win32')
  const rawLegacyFilesBinding = legacyStorageBinding(filesRoot, filesDir)
  const release = { workflowCompatibilityEpoch: 1, pluginVersions: { 'unitflow-core': '1.0.0' } }
  const markerPath = path.join(filesDir, '.workflow-storage-v1')
  fs.writeFileSync(
    markerPath,
    'files-compatibility-v1\n' + JSON.stringify({ binding: rawLegacyFilesBinding, release }) + '\n',
    { mode: 0o600 },
  )

  // checkOnly accepts legacy binding without error
  admitWorkflowRelease({ projectRoot: filesRoot, storageRoot: filesRoot, directory: filesDir, platform: 'win32' }, null, release, { checkOnly: true })

  // Writable openWorkflowStorage (files mode) accepts AND upgrades files release marker binding to canonical!
  const filesStorage = openWorkflowStorage({
    projectRoot: filesRoot,
    storageRoot: filesRoot,
    directory: filesDir,
    storageFormat: 'files',
    platform: 'win32',
  })
  assert.equal(filesStorage, null)
  const upgradedBody = fs.readFileSync(markerPath, 'utf8')
  assert.ok(upgradedBody.startsWith('files-compatibility-v1\n'))
  const upgradedJson = JSON.parse(upgradedBody.slice('files-compatibility-v1\n'.length))
  assert.equal(upgradedJson.binding, canonicalFilesBinding)
  assert.deepEqual(upgradedJson.release, release)
})

test('DSH R7 #18 & OC R5 #2: legacy Windows witness is found on case-changed first reopen via on-disk canonical casing, cleaned up after canonical commit, and never authorizes downgrade', t => {
  // Part A [DSH R7 #18]: Witness created under C:\Data\Work, first reopen as c:\data\work before migration!
  const rawRoot = 'C:\\Data'
  const rawDir = 'C:\\Data\\Work'
  const lowerRoot = 'c:\\data'
  const lowerDir = 'c:\\data\\work'
  const fileName = 'dynamic-context.json'
  const legacyBinding = legacyGraphWitnessBinding(rawRoot, rawDir, fileName)
  const normalizedBinding = graphWitnessBinding(rawRoot, rawDir, fileName, 'win32')
  assert.notEqual(legacyBinding, normalizedBinding)

  const slots = new Map()
  const ntfsKey = p => storePathKey(p, 'win32')
  const makeMemStore = fields => {
    const file = path.win32.join(fields.directory, fields.fileName)
    const slotKey = ntfsKey(file)
    return {
      projectRoot: fields.projectRoot,
      directory: fields.directory,
      file,
      read() {
        const val = slots.get(slotKey) ? structuredClone(slots.get(slotKey)) : null
        if (val) fields.validator(val)
        return val
      },
      compareAndSwap(expected, update) {
        const prev = this.read()
        if ((prev?.revision ?? 0) !== expected) throw Object.assign(new Error('CAS_CONFLICT'), { code: 'CAS_CONFLICT' })
        const next = update(prev ? structuredClone(prev) : null)
        fields.validator(next)
        fields.updateValidator(prev, next)
        slots.set(slotKey, structuredClone(next))
        return structuredClone(next)
      },
    }
  }

  const doc1 = { revision: 1, title: 'rev1-sealed-mixed-case' }
  const legacyWitnessBody = {
    revision: 2,
    binding: legacyBinding,
    phase: 'COMMITTED',
    digestVersion: 2,
    committed: doc1,
    candidateChecksum: digest(doc1),
  }
  const legacyWitness = { ...legacyWitnessBody, checksum: digest(legacyWitnessBody) }
  const graphSlot = ntfsKey(path.win32.join(rawDir, fileName))
  const legacyWitnessSlot = ntfsKey(path.win32.join(rawRoot, '.dsh', 'workflow-witnesses-v1', legacyBinding, 'witness.json'))
  const canonicalWitnessSlot = ntfsKey(path.win32.join(rawRoot, '.dsh', 'workflow-witnesses-v1', normalizedBinding, 'witness.json'))
  slots.set(graphSlot, doc1)
  slots.set(legacyWitnessSlot, legacyWitness)

  // Model Windows NTFS on-disk canonical casing via fs.realpathSync.native returning C:\Data and C:\Data\Work!
  const origRealNative = fs.realpathSync.native
  const nativeSpy = t.mock.method(fs.realpathSync, 'native', p => {
    const k = storePathKey(String(p), 'win32')
    if (k === 'c:\\data') return rawRoot
    if (k === 'c:\\data\\work') return rawDir
    return origRealNative(p)
  })
  try {
    // First reopen under DIFFERENT case spelling (c:\data\work) BEFORE any migration commit!
    const caseChangedStore = new TrackedGraphStore(
      {
        projectRoot: lowerRoot,
        directory: lowerDir,
        fileName,
        platform: 'win32',
        codec: null,
        validator: genericValidate,
        updateValidator: genericUpdateValidate,
      },
      makeMemStore,
    )
    assert.equal(caseChangedStore.inspect().presence.state, 'READY', 'first case-changed Windows reopen must find legacy witness and report READY')
    assert.deepEqual(caseChangedStore.read(), doc1)

    // Commit revision 2 -> populates canonical witness slot
    const doc2 = caseChangedStore.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'rev2-canonical' }))
    assert.equal(doc2.revision, 2)
    assert.equal(slots.get(canonicalWitnessSlot)?.binding, normalizedBinding)

    // Part B [OC R5 #2 in-memory fixture]: make ONLY canonical witness unavailable while stale legacy rev 1 witness remains!
    slots.delete(canonicalWitnessSlot)
    const afterCanonicalLost = caseChangedStore.inspect()
    assert.equal(
      afterCanonicalLost.presence.state,
      'COMMIT_WITNESS_MISSING',
      'stale legacy rev 1 witness must NOT classify rev 2 graph as GRAPH_WITNESS_CONFLICT',
    )
    const plan = caseChangedStore.recoveryPlan(afterCanonicalLost)
    assert.equal(plan.canRestore, false, 'stale legacy rev 1 witness must NEVER offer downgrade restore for rev 2')
    assert.equal(plan.restoreRevision, undefined)
    assert.throws(
      () => caseChangedStore.restore(legacyWitness.checksum),
      { code: 'GRAPH_RECOVERY_WITNESS_CHANGED' },
      'restore() must NEVER downgrade rev 2 back to rev 1 using stale legacy witness',
    )
    assert.deepEqual(slots.get(graphSlot), doc2, 'live rev 2 graph must remain intact')
  } finally {
    nativeSpy.mock.restore()
  }

  // Part C [OC R5 #2 real disk]: once legacy files-mode witness migrates & commits rev 2, old legacy witness dir is immediately removed!
  const fxDisk = makeFixture(t, 'dsh-r7-oc2-disk-')
  const diskRoot = path.join(fxDisk.base, 'DiskData')
  const diskDir = path.join(diskRoot, 'DiskWork')
  fs.mkdirSync(diskDir, { recursive: true, mode: 0o700 })
  const diskLegacyBinding = legacyGraphWitnessBinding(diskRoot, diskDir, fileName)
  const diskCanonicalBinding = graphWitnessBinding(diskRoot, diskDir, fileName, 'win32')
  const diskLegacyDir = path.join(diskRoot, '.dsh', 'workflow-witnesses-v1', diskLegacyBinding)
  fs.mkdirSync(diskLegacyDir, { recursive: true, mode: 0o700 })
  const diskDoc1 = { revision: 1, title: 'disk-rev1' }
  const diskWBody = {
    revision: 2,
    binding: diskLegacyBinding,
    phase: 'COMMITTED',
    digestVersion: 2,
    committed: diskDoc1,
    candidateChecksum: digest(diskDoc1),
  }
  const diskW = { ...diskWBody, checksum: digest(diskWBody) }
  fs.writeFileSync(path.join(diskDir, fileName), JSON.stringify(diskDoc1) + '\n', { mode: 0o600 })
  fs.writeFileSync(path.join(diskLegacyDir, 'witness.json'), JSON.stringify(diskW) + '\n', { mode: 0o600 })

  const diskStore = new TrackedGraphStore({
    projectRoot: diskRoot,
    directory: diskDir,
    fileName,
    platform: 'win32',
    codec: null,
    validator: genericValidate,
    updateValidator: genericUpdateValidate,
  })
  assert.equal(diskStore.inspect().presence.state, 'READY')
  const diskDoc2 = diskStore.compareAndSwap(1, prev => ({ revision: prev.revision + 1, title: 'disk-rev2' }))
  assert.equal(diskDoc2.revision, 2)
  assert.equal(diskStore.witness.read().binding, diskCanonicalBinding)
  assert.equal(fs.existsSync(diskLegacyDir), false, 'old legacy witness directory must be immediately removed after canonical commit')
})
