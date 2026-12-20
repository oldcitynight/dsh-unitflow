// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import test from 'node:test'
import {
  cleanupStagedOuterPayload,
  resolveSandbox,
  sandboxLaunch,
} from '../platform/sandbox.mjs'
import { probeConfinement } from '../platform/probe.mjs'
import {
  MAX_STAGED_PAYLOAD_BYTES,
  cleanupStagedPayloadFile,
  forgetStagedPayloadIdentity,
  getStagedPayloadIdentity,
  isStagedInnerPayloadPath,
  isStagedOuterPayloadPath,
  retainPendingStagedPayloadCleanup,
  retryPendingStagedPayloadCleanups,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'
import {
  buildCompatibilityManifest,
  isDirectoryCaseInsensitive,
  loadLines,
  packLines,
  publishPackArtifacts,
  readPublishedPack,
  recoverPackPublication,
} from '../scripts/pack-line.mjs'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const probeFile = fileURLToPath(new URL('../platform/probe.mjs', import.meta.url))

function tempFixture(t, prefix = 'dsh-astra-r9-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => {
    try { fs.chmodSync(base, 0o700) } catch {}
    for (const child of ['dist-lines', 'ro-dist', 'work', 'state']) {
      const p = path.join(base, child)
      try { if (fs.existsSync(p)) fs.chmodSync(p, 0o700) } catch {}
    }
    fs.rmSync(base, { recursive: true, force: true })
  })
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace, { mode: 0o755 })
  fs.mkdirSync(state, { mode: 0o700 })
  return { base, workspace, state }
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex')
}

function sha512Hex(buf) {
  return createHash('sha512').update(buf).digest('hex')
}

const defaultLinesBySlot = new Map(loadLines().map(line => [line.slot, line]))

function buildTarEntry(name, contentBuf) {
  const header = Buffer.alloc(512, 0)
  header.write(name, 0, 100, 'utf8')
  header.write('0000644\0', 100, 8, 'ascii')
  header.write('0000000\0', 108, 8, 'ascii')
  header.write('0000000\0', 116, 8, 'ascii')
  header.write(contentBuf.length.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
  header.write('00000000000\0', 136, 12, 'ascii')
  header.fill(0x20, 148, 156)
  header[156] = 0x30
  header.write('ustar\0', 257, 6, 'ascii')
  header.write('00', 263, 2, 'ascii')
  let sum = 0
  for (let i = 0; i < 512; i++) sum += header[i]
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  const padLen = (512 - (contentBuf.length % 512)) % 512
  return padLen ? Buffer.concat([header, contentBuf, Buffer.alloc(padLen, 0)]) : Buffer.concat([header, contentBuf])
}

function buildMinimalTgz(files) {
  const chunks = []
  for (const [name, content] of Object.entries(files)) {
    chunks.push(buildTarEntry(name, Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8')))
  }
  chunks.push(Buffer.alloc(1024, 0))
  return gzipSync(Buffer.concat(chunks))
}

function makeStagedPackItem(dir, { slot, version, payload, extraCompat = null, tarballOverride = null }) {
  const line = defaultLinesBySlot.get(slot)
  const rcMatch = /-rc\.(\d+)$/.exec(version)
  const updateRound = rcMatch ? Math.floor(Number.parseInt(rcMatch[1], 10) / 10) : 0
  const tarball = tarballOverride ?? `dsh-unitflow-${version}.tgz`
  const stagedTarballPath = path.join(dir, `staged-${slot}-${version}-${Math.random().toString(16).slice(2)}.tgz`)
  const pkgJson = {
    name: 'dsh-unitflow',
    version,
    os: ['linux', 'win32', 'darwin'],
    engines: { node: line.nodeRange, dsh: line.dshRange },
  }
  const embeddedCompat = {
    ...buildCompatibilityManifest(pkgJson, line, { updateRound }),
    tarball,
  }
  const markerBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, 'utf8')
  const tarEntries = {
    'package/package.json': JSON.stringify(pkgJson, null, 2) + '\n',
    'package/DSH-COMPATIBILITY.json': JSON.stringify(embeddedCompat, null, 2) + '\n',
    'package/payload.txt': markerBuf,
  }
  if (line.hostPreparation?.script) {
    tarEntries[`package/${line.hostPreparation.script.replace(/^\.\//, '')}`] = '// stub\n'
  }
  const bytesBuf = buildMinimalTgz(tarEntries)
  fs.writeFileSync(stagedTarballPath, bytesBuf)
  const sha256 = sha256Hex(bytesBuf)
  const sha512 = sha512Hex(bytesBuf)
  return {
    slot,
    branch: line.branch,
    host: line.host,
    hosts: [...line.hosts],
    tag: line.tag,
    version,
    dshRange: line.dshRange,
    tarball,
    stagedTarballPath,
    archiveBytes: bytesBuf,
    bytes: bytesBuf.length,
    sha256,
    sha512,
    compatibility: {
      ...embeddedCompat,
      ...(extraCompat ?? {}),
    },
  }
}

// ---------------------------------------------------------------------------
// 1. [DSH R9 #5 (P1) & OC R7 #19] WAL validator MUST require explicit `prior`
//    on EVERY target entry (NEVER silently unlinking existing targets!) AND
//    reject duplicate / case-colliding target entries with PACK_WAL_CORRUPT.
// ---------------------------------------------------------------------------
test('[DSH R9 #5 & OC R7 #19] WAL validator requires explicit prior on every target and rejects duplicate WAL targets without unlinking published files', t => {
  const fx = tempFixture(t, 'dsh-r9-wal-prior-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const item0 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'PRECIOUS_PUBLISHED_SLOT0_ARCHIVE' })
  const preciousBytes = item0.archiveBytes
  publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [item0],
  })
  const tgzPath = path.join(outDir, item0.tarball)
  const txPath = path.join(outDir, '.pack-tx.json')

  // 1A) Every missing / falsy / malformed `prior` MUST throw PACK_WAL_CORRUPT and preserve the existing target!
  const malformedPriors = [
    ['omitted', {}],
    ['undefined-key', { prior: undefined }],
    ['null', { prior: null }],
    ['false', { prior: false }],
    ['zero', { prior: 0 }],
    ['empty-string', { prior: '' }],
    ['string-absent', { prior: 'absent' }],
    ['array', { prior: [] }],
    ['empty-object', { prior: {} }],
    ['unknown-kind', { prior: { kind: 'dir' } }],
  ]
  for (const [label, extra] of malformedPriors) {
    const txId = `bad-prior-${label}`
    const tx = {
      schema: 1,
      txId,
      state: 'prepared',
      stageDir: `.pack-stage-${txId}`,
      backupDir: `.pack-backup-${txId}`,
      targets: [{ name: item0.tarball, ...extra }],
    }
    fs.writeFileSync(txPath, JSON.stringify(tx, null, 2) + '\n')
    assert.throws(
      () => recoverPackPublication(outDir),
      { code: 'PACK_WAL_CORRUPT' },
      `WAL with ${label} prior MUST fail closed with PACK_WAL_CORRUPT`,
    )
    assert.equal(fs.existsSync(tgzPath), true, `Existing archive MUST NOT be unlinked when prior is ${label}`)
    assert.deepEqual(fs.readFileSync(tgzPath), preciousBytes)
    assert.equal(fs.existsSync(txPath), true, '.pack-tx.json must remain intact on PACK_WAL_CORRUPT')
    fs.unlinkSync(txPath)
  }

  // 1B) Explicit `{ kind: 'absent' }` IS valid and cleanly unlinks a newly created orphan target on rollback.
  const orphanPath = path.join(outDir, 'dsh-unitflow-0.1.0-rc.1.tgz')
  fs.writeFileSync(orphanPath, 'NEW_ORPHAN_TARGET')
  const validAbsentTxId = 'valid-absent-tx'
  fs.writeFileSync(txPath, JSON.stringify({
    schema: 1,
    txId: validAbsentTxId,
    state: 'prepared',
    stageDir: `.pack-stage-${validAbsentTxId}`,
    backupDir: `.pack-backup-${validAbsentTxId}`,
    targets: [{ name: 'dsh-unitflow-0.1.0-rc.1.tgz', prior: { kind: 'absent' } }],
  }))
  const rec = recoverPackPublication(outDir)
  assert.equal(rec.recovered, true)
  assert.equal(rec.action, 'rolled-back')
  assert.equal(fs.existsSync(orphanPath), false, 'Explicit prior { kind: "absent" } must unlink newly created file')
  assert.deepEqual(fs.readFileSync(tgzPath), preciousBytes)

  // 1C) [OC R7 #19] Duplicate / contradictory target entries in WAL (both prepared and COMMITTED) MUST throw PACK_WAL_CORRUPT!
  for (const state of ['prepared', 'COMMITTED']) {
    const dupTxId = `dup-target-${state}`
    fs.writeFileSync(txPath, JSON.stringify({
      schema: 1,
      txId: dupTxId,
      state,
      stageDir: `.pack-stage-${dupTxId}`,
      backupDir: `.pack-backup-${dupTxId}`,
      targets: [
        { name: item0.tarball, prior: { kind: 'file', sha256: sha256Hex(preciousBytes), size: preciousBytes.length } },
        { name: item0.tarball, prior: { kind: 'absent' } },
      ],
    }))
    assert.throws(
      () => recoverPackPublication(outDir),
      { code: 'PACK_WAL_CORRUPT' },
      `Duplicate WAL targets (${state}) MUST throw PACK_WAL_CORRUPT`,
    )
    assert.deepEqual(fs.readFileSync(tgzPath), preciousBytes)
    fs.unlinkSync(txPath)
  }

  // 1D) Case-colliding duplicate WAL targets on a case-insensitive directory MUST throw PACK_WAL_CORRUPT!
  {
    const ciTxId = 'ci-dup-wal'
    fs.writeFileSync(txPath, JSON.stringify({
      schema: 1,
      txId: ciTxId,
      state: 'prepared',
      stageDir: `.pack-stage-${ciTxId}`,
      backupDir: `.pack-backup-${ciTxId}`,
      targets: [
        { name: 'SHA256SUMS.json', prior: { kind: 'absent' } },
        { name: 'sha256sums.json', prior: { kind: 'absent' } },
      ],
    }))
    const origLstat = fs.lstatSync
    const sumsPath = path.join(outDir, 'SHA256SUMS.json')
    const sumsStat = origLstat(sumsPath, { bigint: true })
    const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (path.basename(String(p)).toLowerCase() === 'sha256sums.json') return sumsStat
      return origLstat(p, opts)
    })
    try {
      assert.throws(() => recoverPackPublication(outDir), { code: 'PACK_WAL_CORRUPT' })
    } finally {
      spy.mock.restore()
      fs.unlinkSync(txPath)
    }
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R9 #6 (P1) & #12 (P2)] Strict commit-cleanup ordering:
//    - EIO writing COMMITTED WAL fails closed WITHOUT deleting backupDir/stageDir
//      and WITHOUT swallowing the error;
//    - EBUSY removing backupDir AFTER COMMITTED WAL leaves COMMITTED .pack-tx.json
//      intact so next recoverPackPublication() cleanly finishes removing backupDir!
// ---------------------------------------------------------------------------
test('[DSH R9 #6 & #12] Strict commit-cleanup ordering preserves backupDir on COMMITTED WAL write EIO and preserves COMMITTED WAL on backupDir EBUSY', t => {
  const fx = tempFixture(t, 'dsh-r9-commit-order-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const itemV1 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'V1_COMMIT_ORDER_ARCHIVE' })
  const v1Bytes = itemV1.archiveBytes
  publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [itemV1],
  })
  const txPath = path.join(outDir, '.pack-tx.json')

  // 2A) [#6 P1] Inject EIO when writing COMMITTED .pack-tx.json AFTER SHA256SUMS.json rename!
  //     MUST throw EIO (NEVER return success!), MUST keep backupDir & stageDir intact,
  //     and next recoverPackPublication() recovers cleanly with ZERO PACK_WAL_CORRUPT!
  {
    const itemV2 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'V2_COMMIT_WAL_EIO' })
    const origRename = fs.renameSync
    const origOpen = fs.openSync
    let sumsRenamed = false
    let injectedCommittedEio = false

    const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
      const res = origRename(from, to)
      if (path.basename(String(to)) === 'SHA256SUMS.json') sumsRenamed = true
      return res
    })
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (sumsRenamed && !injectedCommittedEio && path.basename(String(p)).startsWith('..pack-tx.json.')) {
        injectedCommittedEio = true
        throw Object.assign(new Error('EIO: failed to write COMMITTED WAL'), { code: 'EIO' })
      }
      return origOpen(p, flags, mode)
    })

    let thrown = null
    try {
      publishPackArtifacts(outDir, {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [itemV2],
      })
    } catch (err) {
      thrown = err
    } finally {
      renameSpy.mock.restore()
      openSpy.mock.restore()
    }

    assert.equal(sumsRenamed, true)
    assert.equal(injectedCommittedEio, true)
    assert.equal(thrown?.code, 'EIO', 'COMMITTED WAL write EIO MUST NOT be swallowed')
    assert.equal(fs.existsSync(txPath), true, 'WAL MUST remain on disk')
    const wal = JSON.parse(fs.readFileSync(txPath, 'utf8'))
    assert.equal(wal.state, 'prepared', 'WAL remains prepared since COMMITTED write failed before replace')
    assert.equal(fs.existsSync(path.join(outDir, wal.backupDir)), true, 'backupDir MUST NOT be deleted when COMMITTED WAL write fails!')
    assert.equal(fs.existsSync(path.join(outDir, wal.stageDir)), true, 'stageDir MUST NOT be deleted when COMMITTED WAL write fails!')

    // Because backupDir was preserved, recovery succeeds deterministically without PACK_WAL_CORRUPT!
    const rec = recoverPackPublication(outDir)
    assert.equal(rec.recovered, true)
    assert.equal(rec.action, 'rolled-back')
    assert.deepEqual(fs.readFileSync(path.join(outDir, itemV1.tarball)), v1Bytes)
    assert.equal(fs.existsSync(txPath), false)
    assert.equal(fs.existsSync(path.join(outDir, wal.backupDir)), false)
    assert.equal(fs.existsSync(path.join(outDir, wal.stageDir)), false)
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }

  // 2B) [#12 P2] Inject EBUSY on fs.rmSync(backupDir) AFTER COMMITTED WAL is persisted!
  //     MUST NOT unlink .pack-tx.json, MUST rethrow EBUSY, and next recoverPackPublication()
  //     sees COMMITTED WAL and cleanly finishes deleting backupDir + stageDir + .pack-tx.json!
  {
    const itemV3 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'V3_COMMITTED_SURVIVES_BACKUP_EBUSY' })
    const v3Bytes = itemV3.archiveBytes
    const origRm = fs.rmSync
    let ebusyInjected = false
    let txUnlinkedBeforeBackup = false

    const rmSpy = t.mock.method(fs, 'rmSync', (target, opts) => {
      const base = path.basename(String(target))
      if (base === '.pack-tx.json' && !ebusyInjected) {
        txUnlinkedBeforeBackup = true
      }
      if (!ebusyInjected && base.startsWith('.pack-backup-')) {
        ebusyInjected = true
        throw Object.assign(new Error('EBUSY: backup directory locked by scanner'), { code: 'EBUSY' })
      }
      return origRm(target, opts)
    })

    let thrown = null
    try {
      publishPackArtifacts(outDir, {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [itemV3],
      })
    } catch (err) {
      thrown = err
    } finally {
      rmSpy.mock.restore()
    }

    assert.equal(ebusyInjected, true)
    assert.equal(txUnlinkedBeforeBackup, false, '.pack-tx.json MUST NOT be unlinked before backupDir is removed!')
    assert.equal(thrown?.code, 'EBUSY')
    assert.equal(fs.existsSync(txPath), true, 'COMMITTED .pack-tx.json MUST remain on disk when rmSync(backupDir) throws EBUSY')
    const wal = JSON.parse(fs.readFileSync(txPath, 'utf8'))
    assert.equal(wal.state, 'COMMITTED')
    assert.equal(fs.existsSync(path.join(outDir, wal.backupDir)), true)
    assert.deepEqual(fs.readFileSync(path.join(outDir, itemV3.tarball)), v3Bytes)

    // Even if recoverPackPublication() hits one more EBUSY on backupDir, it STILL keeps .pack-tx.json!
    let recBusy = false
    const rmSpy2 = t.mock.method(fs, 'rmSync', (target, opts) => {
      if (!recBusy && path.basename(String(target)) === wal.backupDir) {
        recBusy = true
        throw Object.assign(new Error('EBUSY: still locked'), { code: 'EBUSY' })
      }
      return origRm(target, opts)
    })
    try {
      assert.throws(() => recoverPackPublication(outDir), { code: 'EBUSY' })
    } finally {
      rmSpy2.mock.restore()
    }
    assert.equal(recBusy, true)
    assert.equal(fs.existsSync(txPath), true, 'COMMITTED .pack-tx.json must STILL stay on disk on recovery EBUSY')

    // Once EBUSY clears, recoverPackPublication() removes backupDir + stageDir and THEN unlinks .pack-tx.json!
    const rec = recoverPackPublication(outDir)
    assert.equal(rec.recovered, true)
    assert.equal(rec.action, 'cleaned-committed')
    assert.equal(fs.existsSync(path.join(outDir, wal.backupDir)), false)
    assert.equal(fs.existsSync(path.join(outDir, wal.stageDir)), false)
    assert.equal(fs.existsSync(txPath), false)
    assert.deepEqual(fs.readFileSync(path.join(outDir, itemV3.tarball)), v3Bytes)
    const verified = readPublishedPack(outDir, { verify: true })
    assert.equal(verified.verified, true)
    assert.deepEqual(verified.archives[itemV3.tarball].data, v3Bytes)
  }
})

// ---------------------------------------------------------------------------
// 3. [DSH R9 #13 & OC R7 #5 & #18] Partial repack fails closed when a manifest
//    is missing/incomplete relative to preserved slots, when a retained archive
//    is missing (ENOENT), or when a retained archive's digest is damaged!
// ---------------------------------------------------------------------------
test('[DSH R9 #13 & OC R7 #5 & #18] Partial repack fails closed on missing/incomplete manifest, missing retained archive, or tampered retained digest', t => {
  const fx = tempFixture(t, 'dsh-r9-partial-repack-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const item0 = makeStagedPackItem(stageDir, {
    slot: 0,
    version: '0.1.0-rc.0',
    payload: 'SLOT0_RETAINED_INTEGRITY',
    extraCompat: { size: 1, sha256: '0'.repeat(64), sha512: '0'.repeat(128) },
  })
  const slot0Bytes = item0.archiveBytes
  const pub0 = publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [item0],
  })
  const savedCompat = fs.readFileSync(pub0.compatibilityPath)
  const savedSums = fs.readFileSync(pub0.manifestPath)
  const item1 = makeStagedPackItem(stageDir, { slot: 1, version: '0.1.0-rc.1', payload: 'SLOT1_PARTIAL_INCOMING' })

  // 3A) [#13] Missing DSH-COMPATIBILITY.json while slot 0 exists in SHA256SUMS.json -> PACK_MANIFEST_MISSING!
  fs.unlinkSync(pub0.compatibilityPath)
  assert.throws(
    () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item1] }),
    { code: 'PACK_MANIFEST_MISSING' },
  )
  assert.equal(fs.existsSync(path.join(outDir, item1.tarball)), false)
  fs.writeFileSync(pub0.compatibilityPath, savedCompat)

  // 3B) [#13] Incomplete DSH-COMPATIBILITY.json (missing slot 0 while SHA256SUMS.json has slot 0) -> PACK_MANIFEST_MISSING!
  fs.writeFileSync(pub0.compatibilityPath, '[]\n')
  assert.throws(
    () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item1] }),
    { code: 'PACK_MANIFEST_MISSING' },
  )
  assert.equal(fs.existsSync(path.join(outDir, item1.tarball)), false)
  fs.writeFileSync(pub0.compatibilityPath, savedCompat)

  // 3C) [#13] Missing SHA256SUMS.json while slot 0 exists in DSH-COMPATIBILITY.json -> PACK_MANIFEST_MISSING!
  fs.unlinkSync(pub0.manifestPath)
  assert.throws(
    () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item1] }),
    { code: 'PACK_MANIFEST_MISSING' },
  )
  assert.equal(fs.existsSync(path.join(outDir, item1.tarball)), false)

  // 3D) [#13] Missing BOTH manifests while unselected slot 0 .tgz sits on disk -> PACK_MANIFEST_MISSING!
  fs.unlinkSync(pub0.compatibilityPath)
  assert.throws(
    () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item1] }),
    { code: 'PACK_MANIFEST_MISSING' },
  )
  assert.equal(fs.existsSync(path.join(outDir, item1.tarball)), false)
  fs.writeFileSync(pub0.compatibilityPath, savedCompat)
  fs.writeFileSync(pub0.manifestPath, savedSums)

  // 3E) [OC R7 #18] Missing retained slot 0 archive file (ENOENT) -> MUST throw PACK_ARCHIVE_MISSING (never silently drop slot 0)!
  const slot0Path = path.join(outDir, item0.tarball)
  fs.unlinkSync(slot0Path)
  assert.throws(
    () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item1] }),
    { code: 'PACK_ARCHIVE_MISSING' },
  )
  assert.equal(fs.existsSync(path.join(outDir, item1.tarball)), false)
  assert.deepEqual(fs.readFileSync(pub0.manifestPath), savedSums)
  fs.writeFileSync(slot0Path, slot0Bytes)

  // 3F) [OC R7 #5] Damaged retained slot 0 archive OR contradictory DSH-COMPATIBILITY.json receipt -> fails closed!
  fs.writeFileSync(slot0Path, Buffer.from('DAMAGED_RETAINED_BYTES!!', 'utf8'))
  assert.throws(
    () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item1] }),
    { code: 'PACK_EXISTING_ARCHIVE_DIGEST_MISMATCH' },
  )
  assert.equal(fs.existsSync(path.join(outDir, item1.tarball)), false)
  fs.writeFileSync(slot0Path, slot0Bytes)

  // Tamper DSH-COMPATIBILITY.json receipt sha256 on retained slot 0 while SHA256SUMS.json matches disk -> PACK_INTEGRITY_MISMATCH!
  const badCompat = JSON.parse(savedCompat.toString('utf8'))
  badCompat[0].sha256 = 'a'.repeat(64)
  fs.writeFileSync(pub0.compatibilityPath, JSON.stringify(badCompat, null, 2) + '\n')
  assert.throws(
    () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item1] }),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
  fs.writeFileSync(pub0.compatibilityPath, savedCompat)

  // Healthy partial repack merges slot 0 + slot 1 with identical slot sets!
  const okMerged = publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item1] })
  assert.deepEqual(okMerged.compatibility.map(r => r.slot), [0, 1])
  assert.deepEqual(okMerged.manifest.packages.map(p => p.slot), [0, 1])
  assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
})

// ---------------------------------------------------------------------------
// 4. [DSH R9 #14, Pi R6 #11, OC R7 #17] readPublishedPack rejects duplicate
//    slots, out-of-range/negative slots, duplicate archives, mismatched slot
//    sets, unbound archive filenames, AND tampered host/dshRange/line/version!
// ---------------------------------------------------------------------------
test('[DSH R9 #14, Pi R6 #11, OC R7 #17] readPublishedPack rejects duplicates, out-of-range slots, swapped archive names, and tampered host/dshRange metadata', t => {
  const fx = tempFixture(t, 'dsh-r9-read-meta-')
  const outDir = path.join(fx.base, 'dist-lines')

  // Pack real slot 0 and slot 1 tarballs via packLines so embedded package/DSH-COMPATIBILITY.json + compat/lines.json are tested live!
  const packed = packLines({ slots: [0, 1], outDir, skipClientBuild: true })
  assert.equal(packed.ok, true)
  const initial = readPublishedPack(outDir, { verify: true })
  assert.equal(initial.verified, true)
  assert.deepEqual(initial.compatibility.map(r => r.slot), [0, 1])

  const compatPath = initial.compatibilityPath
  const sumsPath = initial.manifestPath
  const origCompatRaw = fs.readFileSync(compatPath, 'utf8')
  const origSumsRaw = fs.readFileSync(sumsPath, 'utf8')
  const restore = () => {
    fs.writeFileSync(compatPath, origCompatRaw)
    fs.writeFileSync(sumsPath, origSumsRaw)
  }

  // 4A) Duplicate slot in DSH-COMPATIBILITY.json -> PACK_INTEGRITY_MISMATCH
  {
    const c = JSON.parse(origCompatRaw)
    c.push({ ...c[0] })
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    assert.throws(() => readPublishedPack(outDir), { code: 'PACK_INTEGRITY_MISMATCH' })
    restore()
  }

  // 4B) Duplicate slot in SHA256SUMS.json -> PACK_INTEGRITY_MISMATCH
  {
    const s = JSON.parse(origSumsRaw)
    s.packages.push({ ...s.packages[0] })
    fs.writeFileSync(sumsPath, JSON.stringify(s, null, 2) + '\n')
    assert.throws(() => readPublishedPack(outDir), { code: 'PACK_INTEGRITY_MISMATCH' })
    restore()
  }

  // 4C) Negative (-1) and out-of-range (10, 99) slot numbers -> PACK_INTEGRITY_MISMATCH
  for (const badSlot of [-1, 10, 99]) {
    const c = JSON.parse(origCompatRaw)
    const s = JSON.parse(origSumsRaw)
    c[0].slot = badSlot
    s.packages[0].slot = badSlot
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    fs.writeFileSync(sumsPath, JSON.stringify(s, null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(outDir),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `Out-of-range slot ${badSlot} MUST throw PACK_INTEGRITY_MISMATCH`,
    )
    restore()
  }

  // 4D) Duplicate archive filename across slots -> PACK_INTEGRITY_MISMATCH
  {
    const s = JSON.parse(origSumsRaw)
    const c = JSON.parse(origCompatRaw)
    s.packages[1].tarball = s.packages[0].tarball
    c[1].version = c[0].version
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    fs.writeFileSync(sumsPath, JSON.stringify(s, null, 2) + '\n')
    assert.throws(() => readPublishedPack(outDir), { code: 'PACK_INTEGRITY_MISMATCH' })
    restore()
  }

  // 4E) Mismatched slot sets between DSH-COMPATIBILITY.json and SHA256SUMS.json -> PACK_INTEGRITY_MISMATCH
  {
    const c = JSON.parse(origCompatRaw).slice(0, 1)
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    assert.throws(() => readPublishedPack(outDir), { code: 'PACK_INTEGRITY_MISMATCH' })
    restore()
  }

  // 4F) [OC R7 #17] Slot-bound archive name swapped (slot 0 bound to rc.1 archive) -> PACK_INTEGRITY_MISMATCH
  {
    const c = JSON.parse(origCompatRaw)
    const s = JSON.parse(origSumsRaw)
    const t0 = s.packages[0].tarball
    const v0 = c[0].version
    s.packages[0].tarball = s.packages[1].tarball
    s.packages[0].version = s.packages[1].version
    s.packages[0].bytes = s.packages[1].bytes
    s.packages[0].sha256 = s.packages[1].sha256
    s.packages[0].sha512 = s.packages[1].sha512
    c[0].version = c[1].version
    s.packages[1].tarball = t0
    s.packages[1].version = v0
    c[1].version = v0
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    fs.writeFileSync(sumsPath, JSON.stringify(s, null, 2) + '\n')
    assert.throws(() => readPublishedPack(outDir), { code: 'PACK_INTEGRITY_MISMATCH' })
    restore()
  }

  // 4G) Tampering host or dshRange to '0.0.0' (or version/branch/line/hosts/channel) in DSH-COMPATIBILITY.json ONLY -> PACK_INTEGRITY_MISMATCH
  for (const [label, patch] of [
    ['host=0.0.0', { host: '0.0.0' }],
    ['dshRange=0.0.0', { dshRange: '0.0.0' }],
    ['version', { version: '9.9.9-rc.0' }],
    ['branch', { branch: 'tampered-branch' }],
    ['line', { line: 'tampered-line' }],
    ['hosts', { hosts: ['0.0.0'] }],
    ['channel', { channel: 'tampered-tag' }],
  ]) {
    const c = JSON.parse(origCompatRaw)
    c[0] = { ...c[0], ...patch }
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(outDir),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `Tampering ${label} in DSH-COMPATIBILITY.json MUST fail closed with PACK_INTEGRITY_MISMATCH`,
    )
    restore()
  }

  // 4H) Tampering BOTH DSH-COMPATIBILITY.json AND SHA256SUMS.json simultaneously (host='0.0.0', dshRange='0.0.0', hosts=['0.0.0']) ->
  //     MUST STILL fail closed with PACK_INTEGRITY_MISMATCH against compat/lines.json AND embedded .tgz metadata!
  {
    const c = JSON.parse(origCompatRaw)
    const s = JSON.parse(origSumsRaw)
    c[0].host = '0.0.0'
    c[0].dshRange = '0.0.0'
    c[0].hosts = ['0.0.0']
    s.packages[0].host = '0.0.0'
    s.packages[0].dshRange = '0.0.0'
    s.packages[0].hosts = ['0.0.0']
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    fs.writeFileSync(sumsPath, JSON.stringify(s, null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(outDir),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Simultaneously tampering BOTH manifests to host/dshRange 0.0.0 MUST throw PACK_INTEGRITY_MISMATCH',
    )
    restore()
  }

  // 4I) Tampering synthetic pack with explicit `lines` option -> PACK_INTEGRITY_MISMATCH
  assert.equal(readPublishedPack(outDir, { verify: true, lines: loadLines() }).verified, true)
})

// ---------------------------------------------------------------------------
// 5. [DSH R9 #15 (P2)] Read-only (EROFS / EACCES / EPERM) distributions work
//    in readPublishedPack() and recoverPackPublication() ONLY when quiescent
//    (both .pack-tx.json and .pack-manifest.lock.owner absent before & after!).
// ---------------------------------------------------------------------------
test('[DSH R9 #15] readPublishedPack and recoverPackPublication support read-only (EROFS/EACCES/EPERM) distributions when quiescent and fail closed otherwise', t => {
  const fx = tempFixture(t, 'dsh-r9-readonly-')
  const outDir = path.join(fx.base, 'ro-dist')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const item0 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'READONLY_DIST_PAYLOAD' })
  publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [item0],
  })

  // 5A) Real POSIX chmod 0o555 read-only directory (for non-root users): both recoverPackPublication & readPublishedPack succeed!
  if (process.platform !== 'win32' && typeof process.getuid === 'function' && process.getuid() !== 0) {
    fs.chmodSync(outDir, 0o555)
    try {
      const rec = recoverPackPublication(outDir)
      assert.deepEqual(rec, { recovered: false, txId: null, action: 'none' })
      const read = readPublishedPack(outDir, { verify: true })
      assert.equal(read.verified, true)
      assert.deepEqual(read.archives[item0.tarball].data, item0.archiveBytes)
    } finally {
      fs.chmodSync(outDir, 0o700)
    }
  }

  // 5B) Simulated EROFS, EACCES, EPERM on lock acquisition: quiescent succeeds!
  for (const code of ['EROFS', 'EACCES', 'EPERM']) {
    const origOpen = fs.openSync
    const spy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (path.basename(String(p)).startsWith('.pack-manifest.lock')) {
        throw Object.assign(new Error(`${code}: read-only filesystem`), { code })
      }
      return origOpen(p, flags, mode)
    })
    try {
      assert.deepEqual(recoverPackPublication(outDir), { recovered: false, txId: null, action: 'none' })
      const read = readPublishedPack(outDir, { verify: true })
      assert.equal(read.verified, true)
    } finally {
      spy.mock.restore()
    }
  }

  // 5C) Read-only lock failure + pending .pack-tx.json -> MUST fail closed (PACK_READONLY_RECOVERY_REQUIRED)!
  const txPath = path.join(outDir, '.pack-tx.json')
  fs.writeFileSync(txPath, JSON.stringify({
    schema: 1,
    txId: 'ro-pending',
    state: 'COMMITTED',
    stageDir: '.pack-stage-ro-pending',
    backupDir: '.pack-backup-ro-pending',
    targets: [],
  }))
  {
    const origOpen = fs.openSync
    const spy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (path.basename(String(p)).startsWith('.pack-manifest.lock')) {
        throw Object.assign(new Error('EROFS: read-only filesystem'), { code: 'EROFS' })
      }
      return origOpen(p, flags, mode)
    })
    try {
      assert.throws(() => recoverPackPublication(outDir), { code: 'PACK_READONLY_RECOVERY_REQUIRED' })
      assert.throws(() => readPublishedPack(outDir), { code: 'PACK_READONLY_RECOVERY_REQUIRED' })
    } finally {
      spy.mock.restore()
      fs.unlinkSync(txPath)
    }
  }

  // 5D) Read-only lock failure + .pack-manifest.lock.owner present -> MUST throw PACK_LOCK_BUSY!
  const ownerPath = path.join(outDir, '.pack-manifest.lock.owner')
  fs.writeFileSync(ownerPath, '{"token":"active-writer"}\n')
  {
    const origOpen = fs.openSync
    const spy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (path.basename(String(p)).startsWith('.pack-manifest.lock')) {
        throw Object.assign(new Error('EROFS: read-only filesystem'), { code: 'EROFS' })
      }
      return origOpen(p, flags, mode)
    })
    try {
      assert.throws(() => recoverPackPublication(outDir), { code: 'PACK_LOCK_BUSY' })
      assert.throws(() => readPublishedPack(outDir), { code: 'PACK_LOCK_BUSY' })
    } finally {
      spy.mock.restore()
      fs.unlinkSync(ownerPath)
    }
  }

  // 5E) Post-read re-verification: if .pack-manifest.lock.owner or .pack-tx.json appears DURING read-only read -> MUST fail closed!
  for (const [midFile, expectedCode] of [
    [ownerPath, 'PACK_LOCK_BUSY'],
    [txPath, 'PACK_READONLY_RECOVERY_REQUIRED'],
  ]) {
    const origOpen = fs.openSync
    const origReadFile = fs.readFileSync
    let planted = false
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (path.basename(String(p)).startsWith('.pack-manifest.lock')) {
        throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' })
      }
      return origOpen(p, flags, mode)
    })
    const readSpy = t.mock.method(fs, 'readFileSync', (p, opts) => {
      const res = origReadFile(p, opts)
      if (!planted && path.basename(String(p)) === 'SHA256SUMS.json') {
        planted = true
        fs.writeFileSync(midFile, '{"race":true}\n')
      }
      return res
    })
    try {
      assert.throws(() => readPublishedPack(outDir), { code: expectedCode })
    } finally {
      openSpy.mock.restore()
      readSpy.mock.restore()
      try { fs.unlinkSync(midFile) } catch {}
    }
    assert.equal(planted, true)
  }
})

// ---------------------------------------------------------------------------
// 6. [DSH R9 #16 (P2)] validateWalTransaction verifies tx.stageDir and
//    tx.backupDir explicitly match the exact derived names for tx.txId!
// ---------------------------------------------------------------------------
test('[DSH R9 #16] validateWalTransaction rejects WAL whose stageDir or backupDir does not match tx.txId without deleting foreign directories', t => {
  const fx = tempFixture(t, 'dsh-r9-wal-txid-')
  const outDir = path.join(fx.base, 'dist-lines')
  fs.mkdirSync(outDir, { recursive: true })

  const foreignBackup = path.join(outDir, '.pack-backup-other-tx')
  const foreignStage = path.join(outDir, '.pack-stage-other-tx')
  fs.mkdirSync(foreignBackup, { recursive: true })
  fs.mkdirSync(foreignStage, { recursive: true })
  fs.writeFileSync(path.join(foreignBackup, 'keep.txt'), 'FOREIGN_BACKUP')
  fs.writeFileSync(path.join(foreignStage, 'keep.txt'), 'FOREIGN_STAGE')

  const txPath = path.join(outDir, '.pack-tx.json')
  for (const state of ['prepared', 'COMMITTED']) {
    // Mismatched backupDir
    fs.writeFileSync(txPath, JSON.stringify({
      schema: 1,
      txId: 'this-tx',
      state,
      stageDir: '.pack-stage-this-tx',
      backupDir: '.pack-backup-other-tx',
      targets: [],
    }))
    assert.throws(() => recoverPackPublication(outDir), { code: 'PACK_WAL_CORRUPT' })
    assert.equal(fs.existsSync(path.join(foreignBackup, 'keep.txt')), true)

    // Mismatched stageDir
    fs.writeFileSync(txPath, JSON.stringify({
      schema: 1,
      txId: 'this-tx',
      state,
      stageDir: '.pack-stage-other-tx',
      backupDir: '.pack-backup-this-tx',
      targets: [],
    }))
    assert.throws(() => recoverPackPublication(outDir), { code: 'PACK_WAL_CORRUPT' })
    assert.equal(fs.existsSync(path.join(foreignStage, 'keep.txt')), true)
  }
  fs.unlinkSync(txPath)

  // Symlinked backupDir matching exact txId name MUST ALSO be rejected with PACK_WAL_CORRUPT!
  if (process.platform !== 'win32') {
    const extDir = path.join(fx.base, 'precious-ext-dir')
    fs.mkdirSync(extDir, { recursive: true })
    fs.writeFileSync(path.join(extDir, 'keep.txt'), 'DO_NOT_DELETE')
    const symBackup = path.join(outDir, '.pack-backup-sym-tx')
    fs.symlinkSync(extDir, symBackup)
    fs.writeFileSync(txPath, JSON.stringify({
      schema: 1,
      txId: 'sym-tx',
      state: 'COMMITTED',
      stageDir: '.pack-stage-sym-tx',
      backupDir: '.pack-backup-sym-tx',
      targets: [],
    }))
    assert.throws(() => recoverPackPublication(outDir), { code: 'PACK_WAL_CORRUPT' })
    assert.equal(fs.existsSync(path.join(extDir, 'keep.txt')), true)
    fs.unlinkSync(symBackup)
    fs.unlinkSync(txPath)
  }
})

// ---------------------------------------------------------------------------
// 7. [Pi R6 #6] Case-insensitive aliasing & (dev, ino) collision guard in
//    publishPackArtifacts() and readPublishedPack()!
// ---------------------------------------------------------------------------
test('[Pi R6 #6] isDirectoryCaseInsensitive and (dev, ino) checks block case-variant and hardlink archive aliasing', t => {
  const fx = tempFixture(t, 'dsh-r9-case-alias-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const item0 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'SLOT0_ORIGINAL_CASE_ALIAS' })
  const slot0Bytes = item0.archiveBytes
  publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [item0],
  })

  // 7A) Verify isDirectoryCaseInsensitive returns false on Linux ext4/tmpfs and true when opposite-case maps to same inode.
  if (process.platform === 'linux') {
    assert.equal(isDirectoryCaseInsensitive(outDir), false)
  }
  {
    const origLstat = fs.lstatSync
    const sumsStat = origLstat(path.join(outDir, 'SHA256SUMS.json'), { bigint: true })
    const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (path.basename(String(p)).toLowerCase() === 'sha256sums.json') return sumsStat
      return origLstat(p, opts)
    })
    try {
      assert.equal(isDirectoryCaseInsensitive(outDir), true)
    } finally {
      spy.mock.restore()
    }
  }

  // 7B) Case-insensitive alias between retained slot 0 archive and incoming slot 1 archive -> PACK_ALIAS_CONFLICT!
  {
    const item1Upper = makeStagedPackItem(stageDir, {
      slot: 1,
      version: '0.1.0-rc.1',
      payload: 'INCOMING_UPPER_CASE_CONFLICT',
      tarballOverride: item0.tarball.toUpperCase(),
    })
    const origLstat = fs.lstatSync
    const sumsStat = origLstat(path.join(outDir, 'SHA256SUMS.json'), { bigint: true })
    const spy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (path.basename(String(p)).toLowerCase() === 'sha256sums.json') return sumsStat
      return origLstat(p, opts)
    })
    try {
      assert.throws(
        () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item1Upper] }),
        { code: 'PACK_ALIAS_CONFLICT' },
      )
    } finally {
      spy.mock.restore()
    }
  }

  // 7C) Hardlink (shared (dev, ino)) between retained slot 0 archive and an incoming slot 1 target -> PACK_ALIAS_CONFLICT!
  {
    const slot1TargetName = 'dsh-unitflow-0.1.0-rc.1.tgz'
    const slot1Path = path.join(outDir, slot1TargetName)
    fs.linkSync(path.join(outDir, item0.tarball), slot1Path)
    const item1 = makeStagedPackItem(stageDir, { slot: 1, version: '0.1.0-rc.1', payload: 'INCOMING_SLOT1_OVERWRITE' })
    try {
      assert.throws(
        () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item1] }),
        { code: 'PACK_ALIAS_CONFLICT' },
      )
    } finally {
      fs.unlinkSync(slot1Path)
    }
  }

  // 7D) readPublishedPack rejects two slots referencing hardlinked same-inode archives -> PACK_INTEGRITY_MISMATCH!
  {
    const slot1Name = 'dsh-unitflow-0.1.0-rc.1.tgz'
    const slot1Path = path.join(outDir, slot1Name)
    fs.linkSync(path.join(outDir, item0.tarball), slot1Path)
    const sumsPath = path.join(outDir, 'SHA256SUMS.json')
    const compatPath = path.join(outDir, 'DSH-COMPATIBILITY.json')
    const origSums = fs.readFileSync(sumsPath, 'utf8')
    const origCompat = fs.readFileSync(compatPath, 'utf8')
    const s = JSON.parse(origSums)
    const c = JSON.parse(origCompat)
    s.packages.push({ ...s.packages[0], slot: 1, version: '0.1.0-rc.1', tarball: slot1Name })
    c.push({ ...c[0], slot: 1, version: '0.1.0-rc.1', tarball: slot1Name })
    fs.writeFileSync(sumsPath, JSON.stringify(s, null, 2) + '\n')
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    try {
      assert.throws(() => readPublishedPack(outDir), { code: 'PACK_INTEGRITY_MISMATCH' })
    } finally {
      fs.writeFileSync(sumsPath, origSums)
      fs.writeFileSync(compatPath, origCompat)
      fs.unlinkSync(slot1Path)
    }
  }
})

// ---------------------------------------------------------------------------
// 8. [Pi R6 #10] packLines({ check: true }) unconditionally invokes
//    readPublishedPack(out, { verify: true }) so missing BOTH manifests fails
//    closed with PACK_MANIFEST_MISSING!
// ---------------------------------------------------------------------------
test('[Pi R6 #10] packLines({ check: true }) unconditionally runs readPublishedPack and fails closed with PACK_MANIFEST_MISSING when BOTH manifests are missing', t => {
  const fx = tempFixture(t, 'dsh-r9-check-both-missing-')
  const outDir = path.join(fx.base, 'dist-lines')

  // 8A) Valid packed outDir passes packLines({ slots: [0], check: true, outDir }).
  const packed = packLines({ slots: [0], outDir, skipClientBuild: true })
  assert.equal(packed.ok, true)
  const checkOk = packLines({ slots: [0], check: true, outDir, skipClientBuild: true })
  assert.equal(checkOk.ok, true)
  assert.equal(checkOk.manifestPath, path.join(outDir, 'SHA256SUMS.json'))

  // 8B) Delete BOTH DSH-COMPATIBILITY.json AND SHA256SUMS.json (leaving .tgz behind) -> MUST throw PACK_MANIFEST_MISSING!
  fs.unlinkSync(path.join(outDir, 'DSH-COMPATIBILITY.json'))
  fs.unlinkSync(path.join(outDir, 'SHA256SUMS.json'))
  assert.throws(
    () => packLines({ slots: [0], check: true, outDir, skipClientBuild: true }),
    { code: 'PACK_MANIFEST_MISSING' },
  )

  // 8C) Brand-new empty outDir -> MUST throw PACK_MANIFEST_MISSING!
  const emptyDir = path.join(fx.base, 'empty-out')
  fs.mkdirSync(emptyDir, { recursive: true })
  assert.throws(
    () => packLines({ slots: [0], check: true, outDir: emptyDir, skipClientBuild: true }),
    { code: 'PACK_MANIFEST_MISSING' },
  )

  // 8D) Non-existent explicit outDir -> MUST throw PACK_MANIFEST_MISSING!
  const missingDir = path.join(fx.base, 'nonexistent-out')
  assert.throws(
    () => packLines({ slots: [0], check: true, outDir: missingDir, skipClientBuild: true }),
    { code: 'PACK_MANIFEST_MISSING' },
  )
})

// ---------------------------------------------------------------------------
// 9. [DSH R9 #18 (P2)] Enforce MAX_STAGED_PAYLOAD_BYTES (16 MiB) BEFORE
//    calling openSync or writing a single byte to disk!
// ---------------------------------------------------------------------------
test('[DSH R9 #18] writeLauncherPayloadFile and stageWindowsOuterPayload reject > 16 MiB payloads BEFORE openSync with ZERO cache files created', t => {
  const fx = tempFixture(t, 'dsh-r9-max-payload-')
  assert.equal(MAX_STAGED_PAYLOAD_BYTES, 16 * 1024 * 1024)
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  const listCache = () => (fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir) : [])

  // 9A) Oversized Buffer (16 MiB + 1 byte) in writeLauncherPayloadFile -> 0 openSync, 0 writeFileSync, 0 cache files!
  {
    const oversizedBuf = Buffer.alloc(MAX_STAGED_PAYLOAD_BYTES + 1, 0x41)
    let openCalls = 0
    let writeCalls = 0
    const origOpen = fs.openSync
    const origWrite = fs.writeFileSync
    const openSpy = t.mock.method(fs, 'openSync', (...args) => { openCalls++; return origOpen(...args) })
    const writeSpy = t.mock.method(fs, 'writeFileSync', (...args) => { writeCalls++; return origWrite(...args) })
    try {
      assert.throws(
        () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: oversizedBuf, extension: 'bin' }),
        err => err?.code === 'WINDOWS_PAYLOAD_TOO_LARGE' && err.limit === MAX_STAGED_PAYLOAD_BYTES,
      )
    } finally {
      openSpy.mock.restore()
      writeSpy.mock.restore()
    }
    assert.equal(openCalls, 0, 'Oversized inner Buffer MUST reject before calling fs.openSync')
    assert.equal(writeCalls, 0, 'Oversized inner Buffer MUST reject before calling fs.writeFileSync')
    assert.deepEqual(listCache(), [], 'ZERO cache files must be created for oversized inner payload')
  }

  // 9B) Oversized outer payload (> 16 MiB) in stageWindowsOuterPayload -> 0 openSync, 0 writeFileSync, 0 cache files!
  {
    const hugeArg = 'Z'.repeat(MAX_STAGED_PAYLOAD_BYTES)
    const spec = {
      version: 1,
      tier: 'mxc-processcontainer',
      mode: 'workspace-write',
      workspace: fx.workspace,
      readOnly: false,
      privateRoots: [fx.state],
      stateDirectory: fx.state,
    }
    let openCalls = 0
    let writeCalls = 0
    const origOpen = fs.openSync
    const origWrite = fs.writeFileSync
    const openSpy = t.mock.method(fs, 'openSync', (...args) => { openCalls++; return origOpen(...args) })
    const writeSpy = t.mock.method(fs, 'writeFileSync', (...args) => { writeCalls++; return origWrite(...args) })
    try {
      assert.throws(
        () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', hugeArg]),
        err => err?.code === 'WINDOWS_PAYLOAD_TOO_LARGE' && err.limit === MAX_STAGED_PAYLOAD_BYTES,
      )
    } finally {
      openSpy.mock.restore()
      writeSpy.mock.restore()
    }
    assert.equal(openCalls, 0, 'Oversized outer payload MUST reject before calling fs.openSync')
    assert.equal(writeCalls, 0, 'Oversized outer payload MUST reject before calling fs.writeFileSync')
    assert.deepEqual(listCache(), [], 'ZERO cache files must be created for oversized outer payload')
  }

  // 9C) Exact 16 MiB boundary succeeds and cleans up cleanly!
  {
    let id = null
    const exactBuf = Buffer.alloc(MAX_STAGED_PAYLOAD_BYTES, 0x42)
    const staged = writeLauncherPayloadFile({
      stateDirectory: fx.state,
      content: exactBuf,
      extension: 'bin',
      onStaged: rec => { id = rec },
    })
    assert.ok(id && id.size === BigInt(MAX_STAGED_PAYLOAD_BYTES))
    assert.equal(cleanupStagedPayloadFile(staged, id, { kind: 'inner' }).status, 'deleted')
    assert.deepEqual(listCache(), [])
  }
})

// ---------------------------------------------------------------------------
// 10. [Pi R6 #13 & OC R7 #14] stageExclusivePayloadFile never swallows
//     fstatSync EIO or returns null identity; cleans up via strict (dev, ino,
//     size, sha256) on post-write EIO, closes fd & rethrows on pre-write EIO;
//     cleanupStagedPayloadFile forgets identity on every non-retry outcome.
// ---------------------------------------------------------------------------
test('[Pi R6 #13 & OC R7 #14] stageExclusivePayloadFile fails closed on pre/post-write fstatSync EIO and cleanupStagedPayloadFile leaks zero stagedPayloadIdentities', t => {
  const fx = tempFixture(t, 'dsh-r9-fstat-eio-')
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  const listCache = () => (fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir) : [])

  // 10A) Pre-write fstatSync EIO: closes fd, performs 0 unchecked unlinks, rethrows EIO (never returns null identity)!
  {
    const origFstat = fs.fstatSync
    let fstatCalls = 0
    let unlinkCalls = 0
    const origUnlink = fs.unlinkSync
    const fstatSpy = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      fstatCalls++
      if (fstatCalls === 1) {
        throw Object.assign(new Error('EIO: pre-write fstatSync failed'), { code: 'EIO' })
      }
      return origFstat(fd, opts)
    })
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => { unlinkCalls++; return origUnlink(p) })
    try {
      assert.throws(
        () => writeLauncherPayloadFile({
          stateDirectory: fx.state,
          content: Buffer.from('PRE_WRITE_EIO'),
          extension: 'bin',
        }),
        { code: 'EIO' },
      )
    } finally {
      fstatSpy.mock.restore()
      unlinkSpy.mock.restore()
    }
    assert.equal(fstatCalls, 1, 'Pre-write fstatSync EIO must fail immediately without calling readPartialPrefixIdentity')
    assert.equal(unlinkCalls, 0, 'Pre-write fstatSync EIO must NOT perform an unchecked pathname unlink')
    // Clean up empty test file created before pre-write fstatSync threw EIO
    for (const f of listCache()) fs.rmSync(path.join(cacheDir, f), { force: true })
  }

  // 10B) Post-write fstatSync one-shot EIO: pre-write captured (dev, ino), write completed,
  //      post-write fstatSync threw EIO -> cleans up via strict (dev, ino, size, sha256) and RETHROWS EIO!
  {
    const origFstat = fs.fstatSync
    let fstatCalls = 0
    const fstatSpy = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      fstatCalls++
      if (fstatCalls === 2) {
        throw Object.assign(new Error('EIO: post-write fstatSync failed'), { code: 'EIO' })
      }
      return origFstat(fd, opts)
    })
    const spec = {
      version: 1,
      tier: 'mxc-processcontainer',
      mode: 'workspace-write',
      workspace: fx.workspace,
      readOnly: false,
      privateRoots: [fx.state],
      stateDirectory: fx.state,
    }
    try {
      assert.throws(
        () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'post-eio']),
        { code: 'EIO' },
      )
    } finally {
      fstatSpy.mock.restore()
    }
    assert.ok(fstatCalls >= 2)
    assert.deepEqual(listCache(), [], 'Post-write fstatSync EIO MUST clean up staged file via strict captured (dev, ino, size, sha256) identity')
  }

  // 10C) Post-write fstatSync persistent EIO: queues strict identity in pendingCleanupPayloads, rethrows EIO,
  //      and retryPendingStagedPayloadCleanups() deletes it once EIO clears!
  {
    const origFstat = fs.fstatSync
    let fstatCalls = 0
    let blockFstat = true
    const fstatSpy = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      fstatCalls++
      if (fstatCalls >= 2 && blockFstat) {
        throw Object.assign(new Error('EIO: persistent fstatSync failure'), { code: 'EIO' })
      }
      return origFstat(fd, opts)
    })
    try {
      assert.throws(
        () => writeLauncherPayloadFile({
          stateDirectory: fx.state,
          content: Buffer.from('PERSISTENT_POST_FSTAT_EIO'),
          extension: 'bin',
        }),
        { code: 'EIO' },
      )
      const remainingFiles = listCache()
      assert.equal(remainingFiles.length, 1)
      const stuckFile = path.join(cacheDir, remainingFiles[0])
      assert.notEqual(getStagedPayloadIdentity(stuckFile), null, 'Pending cleanup must keep strict identity until drained')

      blockFstat = false
      const drained = retryPendingStagedPayloadCleanups()
      assert.equal(drained.deleted, 1)
      assert.equal(drained.remaining, 0)
      assert.deepEqual(listCache(), [])
      assert.equal(getStagedPayloadIdentity(stuckFile), null, 'Identity must be forgotten once drained')
    } finally {
      fstatSpy.mock.restore()
      for (const f of listCache()) {
        const full = path.join(cacheDir, f)
        forgetStagedPayloadIdentity(full)
        try { fs.rmSync(full, { force: true }) } catch {}
      }
    }
  }

  // 10D) [OC R7 #14] Zero stagedPayloadIdentities leak after EVERY non-retry cleanupStagedPayloadFile outcome (deleted, missing, mismatch)!
  {
    // deleted
    let id1 = null
    const f1 = writeLauncherPayloadFile({ stateDirectory: fx.state, content: Buffer.from('DEL_1'), onStaged: r => { id1 = r } })
    assert.notEqual(getStagedPayloadIdentity(f1), null)
    assert.equal(cleanupStagedPayloadFile(f1, id1, { kind: 'inner' }).status, 'deleted')
    assert.equal(getStagedPayloadIdentity(f1), null)

    // missing
    let id2 = null
    const f2 = writeLauncherPayloadFile({ stateDirectory: fx.state, content: Buffer.from('MISS_2'), onStaged: r => { id2 = r } })
    fs.unlinkSync(f2)
    assert.notEqual(getStagedPayloadIdentity(f2), null)
    assert.equal(cleanupStagedPayloadFile(f2, id2, { kind: 'inner' }).status, 'missing')
    assert.equal(getStagedPayloadIdentity(f2), null)

    // mismatch
    let id3 = null
    const f3 = writeLauncherPayloadFile({ stateDirectory: fx.state, content: Buffer.from('MISMATCH_3'), onStaged: r => { id3 = r } })
    fs.writeFileSync(f3, Buffer.from('REPLACED_3'))
    assert.notEqual(getStagedPayloadIdentity(f3), null)
    assert.equal(cleanupStagedPayloadFile(f3, id3, { kind: 'inner' }).status, 'mismatch')
    assert.equal(getStagedPayloadIdentity(f3), null)
    fs.unlinkSync(f3)
  }
})

// ---------------------------------------------------------------------------
// 11. [Pi R6 #14 & OC R7 #11] sandbox.mjs registers retry outcomes into
//     windows.mjs's shared pendingCleanupPayloads (so discarding backend or
//     verifyLaunch EBUSY never leaks staged payloads!), and probe.mjs NEVER
//     deletes staged payloads by bare argv pathname!
// ---------------------------------------------------------------------------
test('[Pi R6 #14 & OC R7 #11] sandbox.mjs queues EBUSY outer payloads into windows.mjs shared pendingCleanupPayloads and probe.mjs removes bare-pathname argv deletion', async t => {
  const fx = tempFixture(t, 'dsh-r9-shared-retry-')
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  const listOuter = () => (fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir).filter(n => n.startsWith('outer-payload-')) : [])

  const winPolicy = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: fx.workspace,
    probeRoot: fx.state,
    directories: [fx.state],
    declaredDirectories: [fx.state],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
    readPaths: [],
    excluded: [],
  }

  // 11A) backend.close() hits EBUSY -> backend is DISCARDED -> retryPendingStagedPayloadCleanups() STILL drains & deletes it!
  {
    let backend = await resolveSandbox(winPolicy, {
      probe: async tier => {
        if (tier === 'mxc-processcontainer') return { ok: true }
        throw Error('skip')
      },
    })
    const wrapped = backend.wrap(['cmd.exe', '/c', 'echo', 'discard-backend'], winPolicy)
    const stagedPath = wrapped[3]
    assert.equal(isStagedOuterPayloadPath(stagedPath), true)
    assert.equal(fs.existsSync(stagedPath), true)

    const origUnlink = fs.unlinkSync
    let ebusy = false
    const spy = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(stagedPath)) {
        ebusy = true
        throw Object.assign(new Error('EBUSY: antivirus lock on outer payload'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      backend.close()
    } finally {
      spy.mock.restore()
    }
    assert.equal(ebusy, true)
    assert.equal(fs.existsSync(stagedPath), true)

    // Discard backend completely — NEVER call backend.close() again!
    backend = null
    const drained = retryPendingStagedPayloadCleanups()
    assert.equal(drained.deleted, 1)
    assert.equal(drained.remaining, 0)
    assert.equal(fs.existsSync(stagedPath), false, 'Shared module-level queue must delete payload even after backend is discarded')
    assert.equal(getStagedPayloadIdentity(stagedPath), null)
  }

  // 11B) verifyLaunch() finally hits EBUSY -> registers into shared pendingCleanupPayloads -> drained by next retryPendingStagedPayloadCleanups()!
  {
    const missingWorkspace = path.join(fx.base, 'nonexistent-cwd-for-verify-launch')
    const verifyPolicy = {
      ...winPolicy,
      workspace: missingWorkspace,
    }
    const origUnlink = fs.unlinkSync
    const blockedOuterFiles = new Set()
    const spy = t.mock.method(fs, 'unlinkSync', target => {
      const resolved = path.resolve(String(target))
      if (isStagedOuterPayloadPath(resolved)) {
        blockedOuterFiles.add(resolved)
        throw Object.assign(new Error('EBUSY: transient lock during verifyLaunch finally'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      await assert.rejects(
        () => resolveSandbox(verifyPolicy),
        { code: 'DIRECT_SANDBOX_UNAVAILABLE' },
      )
    } finally {
      spy.mock.restore()
    }
    assert.ok(blockedOuterFiles.size >= 1, 'verifyLaunch finally should have attempted cleanup and hit EBUSY')
    for (const f of blockedOuterFiles) {
      assert.equal(fs.existsSync(f), true)
    }
    const drained = retryPendingStagedPayloadCleanups()
    assert.equal(drained.deleted, blockedOuterFiles.size)
    assert.equal(drained.remaining, 0)
    assert.deepEqual(listOuter(), [], 'All verifyLaunch EBUSY outer payloads MUST be drained by retryPendingStagedPayloadCleanups()')
  }

  // 11C) Direct export retainPendingStagedPayloadCleanup(file, identity, 'outer') queues and is drained by next launch helper!
  {
    let rec = null
    const staged = stageWindowsOuterPayload(
      { version: 1, tier: 'mxc-processcontainer', mode: 'workspace-write', workspace: fx.workspace, readOnly: false, privateRoots: [fx.state], stateDirectory: fx.state },
      ['cmd.exe', '/c', 'echo', 'direct-retain'],
      { onStaged: r => { rec = r } },
    )
    assert.equal(retainPendingStagedPayloadCleanup(staged, rec, 'outer'), true)
    assert.equal(fs.existsSync(staged), true)
    // Next writeLauncherPayloadFile triggers retryPendingStagedPayloadCleanups() automatically!
    let innerRec = null
    const inner = writeLauncherPayloadFile({
      stateDirectory: fx.state,
      content: Buffer.from('TRIGGERS_DRAIN'),
      extension: 'bin',
      onStaged: r => { innerRec = r },
    })
    assert.equal(fs.existsSync(staged), false, 'Next staged launch MUST drain retained pending outer payload')
    assert.equal(cleanupStagedPayloadFile(inner, innerRec, { kind: 'inner' }).status, 'deleted')
  }

  // 11D) cleanupStagedOuterPayload(argv) also registers into shared pendingCleanupPayloads on EBUSY!
  {
    const vec = sandboxLaunch('mxc-processcontainer', winPolicy, ['cmd.exe', '/c', 'echo', 'argv-ebusy'])
    const stagedPath = vec[3]
    const origUnlink = fs.unlinkSync
    const spy = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(stagedPath)) {
        throw Object.assign(new Error('EBUSY: locked'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      assert.equal(cleanupStagedOuterPayload(vec), false)
    } finally {
      spy.mock.restore()
    }
    const drained = retryPendingStagedPayloadCleanups()
    assert.equal(drained.deleted, 1)
    assert.equal(fs.existsSync(stagedPath), false)
  }

  // 11E) [OC R7 #11] probe.mjs MUST NOT scan argv for --payload-file or delete staged payloads by bare pathname!
  {
    const probeSrc = fs.readFileSync(probeFile, 'utf8')
    assert.doesNotMatch(probeSrc, /cleanupStagedProbePayload/)
    assert.doesNotMatch(probeSrc, /--payload-file/)
    assert.doesNotMatch(probeSrc, /isStagedOuterPayloadPath/)

    const otherJobPayload = stageWindowsOuterPayload(
      { version: 1, tier: 'mxc-processcontainer', mode: 'workspace-write', workspace: fx.workspace, readOnly: false, privateRoots: [fx.state], stateDirectory: fx.state },
      ['cmd.exe', '/c', 'echo', 'precious-other-job'],
    )
    const origBytes = fs.readFileSync(otherJobPayload)
    const linuxPolicy = {
      platform: 'linux',
      mode: 'workspace-write',
      protect: false,
      workspace: fx.workspace,
      directories: [],
      declaredDirectories: [],
      absentDirectories: [],
      locations: [],
      privateFiles: [],
      readPaths: [],
      excluded: [],
    }
    await assert.rejects(
      () => probeConfinement(linuxPolicy, () => [process.execPath, '-e', 'process.exit(1)', '--payload-file', otherJobPayload]),
    )
    assert.equal(fs.existsSync(otherJobPayload), true, 'probeConfinement MUST NOT delete a file merely referenced by argv --payload-file!')
    assert.deepEqual(fs.readFileSync(otherJobPayload), origBytes)
    fs.unlinkSync(otherJobPayload)
    forgetStagedPayloadIdentity(otherJobPayload)
  }
})

// ---------------------------------------------------------------------------
// 12. [DSH R9 #19 (P2) & Pi R6 #7 (P1)] WindowsLauncher.cs state-file ACL
//     always includes CurrentUserSid() (with userDirectoryOnly for per-user
//     grants dir), and AcquirePathState / ReleasePathState / SweepOrphanSharedStates
//     unify & consolidate holders across BOTH adminSharedDir and userDir!
// ---------------------------------------------------------------------------
test('[DSH R9 #19 & Pi R6 #7] WindowsLauncher.cs includes CurrentUserSid in state-file ACLs and consolidates holders across adminSharedDir and userDir', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 12A) [#19] CurrentUserSid(), TrustedStateSids(string workspacePath), and BuildWorkspaceBoundStateFileSecurity!
  const currentSidFn = cs.match(/static SecurityIdentifier CurrentUserSid\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(currentSidFn, 'CurrentUserSid() must exist')
  assert.match(currentSidFn[0], /WindowsIdentity\.GetCurrent\(\)/)
  assert.match(currentSidFn[0], /identity\.User/)

  const trustedPathFn = cs.match(/static List<SecurityIdentifier> TrustedStateSids\(string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(trustedPathFn, 'TrustedStateSids(string workspacePath) must exist')
  const trustedSidFn = cs.match(/static List<SecurityIdentifier> TrustedStateSids\(SecurityIdentifier workspaceOwnerSid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(trustedSidFn, 'TrustedStateSids(SecurityIdentifier workspaceOwnerSid) must exist')
  assert.match(trustedSidFn[0], /WellKnownSidType\.LocalSystemSid/)
  assert.match(trustedSidFn[0], /WellKnownSidType\.BuiltinAdministratorsSid/)
  assert.match(trustedSidFn[0], /SecurityIdentifier currentUserSid = CurrentUserSid\(\);/)
  assert.match(trustedSidFn[0], /sids\.Add\(currentUserSid\);/)
  assert.match(trustedSidFn[0], /sids\.Add\(workspaceOwnerSid\);/)

  const fileSecFn = cs.match(/static FileSecurity BuildWorkspaceBoundStateFileSecurity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fileSecFn, 'BuildWorkspaceBoundStateFileSecurity must exist')
  assert.match(fileSecFn[0], /bool userDirectoryOnly = false/)
  assert.match(fileSecFn[0], /SecurityIdentifier currentUserSid = CurrentUserSid\(\);/)
  assert.match(fileSecFn[0], /new FileSystemAccessRule\(currentUserSid, FileSystemRights\.FullControl, AccessControlType\.Allow\)/)
  assert.match(fileSecFn[0], /if \(!userDirectoryOnly && workspaceOwnerSid != null/)
  assert.doesNotMatch(fileSecFn[0], /AuthenticatedUserSid|WorldSid|BuiltinUsersSid/)

  const saveFn = cs.match(/static void SaveSharedState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(saveFn, 'SaveSharedState must exist')
  assert.match(saveFn[0], /bool userDirectoryOnly = IsPathInUserGrantsDirectory\(file\);/)
  assert.match(saveFn[0], /BuildWorkspaceBoundStateFileSecurity\(workspaceOwnerSid, userDirectoryOnly\)/)

  // 12B) [Pi R6 #7] Multi-directory holder consolidation helpers + AcquirePathState / ReleasePathState / SweepOrphanSharedStates!
  const tryAdminFn = cs.match(/static string TryGetVerifiedAdminSharedGrantsDir\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(tryAdminFn, 'TryGetVerifiedAdminSharedGrantsDir must exist')
  assert.match(tryAdminFn[0], /CommonApplicationData/)
  assert.match(tryAdminFn[0], /EnsureDirNotReparse\(unitFlowDir\);/)
  assert.match(tryAdminFn[0], /VerifySharedGrantsDirectorySecurity\(grantsDir\);/)
  assert.doesNotMatch(tryAdminFn[0], /Directory\.CreateDirectory/, 'Read-only probe MUST NEVER create %ProgramData%\\UnitFlow\\grants')

  const collectFn = cs.match(/static List<string> CollectStateDirectories\(string primaryDirectory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(collectFn, 'CollectStateDirectories must exist')
  assert.match(collectFn[0], /addDir\(primaryDirectory\);/)
  assert.match(collectFn[0], /addDir\(TryGetVerifiedAdminSharedGrantsDir\(\)\);/)
  assert.match(collectFn[0], /addDir\(TryGetVerifiedUserGrantsDir\(\)\);/)

  const acquireFn = cs.match(/static SharedPathState AcquirePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(acquireFn, 'AcquirePathState must exist')
  assert.match(acquireFn[0], /List<string> candidateDirs = CollectStateDirectories\(sharedDirectory\);/)
  assert.match(acquireFn[0], /CombinePathStates\(canonical, loadedStates(?:, [^)]+)?\)/)
  assert.match(acquireFn[0], /if \(!String\.Equals\(CanonicalTargetPath\(loadedFiles\[i\]\), canonicalSaved, StringComparison\.Ordinal\)\)/)
  assert.match(acquireFn[0], /File\.Delete\(loadedFiles\[i\]\);/)

  const releaseFn = cs.match(/static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(releaseFn, 'ReleasePathState must exist')
  assert.match(releaseFn[0], /TryGetVerifiedAdminSharedGrantsDir\(\)/)
  assert.match(releaseFn[0], /List<string> candidateDirs = CollectStateDirectories\(sharedDirectory\);/)
  assert.match(releaseFn[0], /SharedPathState state = CombinePathStates\(canonical, loadedStates(?:, [^)]+)?\);/)
  assert.match(releaseFn[0], /if \(state\.Holders\.Count == 0\)/)
  assert.match(releaseFn[0], /RestoreSharedPathOriginals\(workspace, state\);/)

  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn, 'SweepOrphanSharedStates must exist')
  assert.match(sweepFn[0], /CollectStateDirectories\(directory\)/)
  assert.match(sweepFn[0], /CombinePathStates\(canonicalTarget, loadedStates\)/)
  assert.match(sweepFn[0], /if \(!hasUnreadableSibling && combined\.Holders\.Count == 0\)/)

  // 12C) Behavioral simulation of mid-launch %ProgramData% provisioning (Pi R6 #7) & User B cross-account state ACL (#19)!
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'

  // Simulate #19 ACL for User B running Tier 2 / read-only Tier 3 against User A's workspace:
  const buildStateAcl = ({ currentUser, workspaceOwner, userDirectoryOnly }) => {
    const acl = new Set([SYSTEM, ADMINS])
    if (currentUser) acl.add(currentUser)
    if (!userDirectoryOnly && workspaceOwner) acl.add(workspaceOwner)
    return acl
  }
  const userBInUserDirAcl = buildStateAcl({ currentUser: USER_B, workspaceOwner: USER_A, userDirectoryOnly: true })
  assert.equal(userBInUserDirAcl.has(USER_B), true, 'User B MUST have FullControl on its own state file in UserGrantsDirectory')
  assert.equal(userBInUserDirAcl.has(USER_A), false, 'User A does not need write access inside User B private LocalAppData')
  const userBInSharedDirAcl = buildStateAcl({ currentUser: USER_B, workspaceOwner: USER_A, userDirectoryOnly: false })
  assert.equal(userBInSharedDirAcl.has(USER_B), true, 'User B MUST have FullControl on its state file in ProgramData')
  assert.equal(userBInSharedDirAcl.has(USER_A), true, 'Workspace owner User A MUST ALSO have FullControl in ProgramData')

  // Simulate Pi R6 #7:
  //   1) Launch 1 (User A, writable Tier 3) starts BEFORE admin provisions %ProgramData%\UnitFlow\grants -> writes Medium original + Low active to userDir.
  //   2) Admin provisions %ProgramData%\UnitFlow\grants mid-launch!
  //   3) Launch 2 (User A, writable Tier 3) starts -> AcquirePathState consolidates userDir -> adminSharedDir WITHOUT capturing Low as OriginalLabelSddl!
  //   4) Launch 1 exits FIRST (its closure still points to userDir!) -> ReleasePathState checks adminSharedDir too, removes Launch 1, keeps Low while Launch 2 is alive!
  //   5) Launch 2 exits -> combined live holders reach 0 -> restores true Medium label and deletes state file!
  let workspaceLabel = 'S:(ML;;NW;;;ME)'
  const dirs = { adminShared: null, userA: new Map() }
  const liveProfiles = new Set()

  const collectDirs = primary => {
    const out = []
    if (primary && !out.includes(primary)) out.push(primary)
    if (dirs.adminShared && !out.includes(dirs.adminShared)) out.push(dirs.adminShared)
    if (!out.includes(dirs.userA)) out.push(dirs.userA)
    return out
  }
  const combine = states => {
    const holders = []
    const seen = new Set()
    let appliedLow = false
    let originalLabel = null
    let fromApplied = false
    for (const s of states) {
      for (const h of s.holders) {
        if (!seen.has(h)) { seen.add(h); holders.push(h) }
      }
      if (s.appliedLow) {
        appliedLow = true
        if (!fromApplied || (originalLabel.includes('LW') && !s.originalLabel.includes('LW'))) {
          originalLabel = s.originalLabel
          fromApplied = true
        }
      } else if (!fromApplied && originalLabel === null) {
        originalLabel = s.originalLabel
      }
    }
    return { holders, appliedLow, originalLabel: originalLabel ?? '' }
  }
  const acquire = (primary, profile, setLabel) => {
    const cands = collectDirs(primary)
    const loaded = []
    for (const d of cands) {
      const st = d.get('ws')
      if (st) {
        loaded.push({ dir: d, state: { ...st, holders: st.holders.filter(h => h !== profile && liveProfiles.has(h)) } })
      }
    }
    let state
    if (loaded.length === 0) {
      state = { originalLabel: workspaceLabel, appliedLow: false, holders: [] }
    } else {
      state = combine(loaded.map(x => x.state))
      if (setLabel && !state.appliedLow) state.originalLabel = workspaceLabel
    }
    liveProfiles.add(profile)
    state.holders.push(profile)
    if (setLabel) {
      state.appliedLow = true
      workspaceLabel = 'S:(ML;OICI;NW;;;LW)'
    }
    const target = dirs.adminShared ?? primary
    target.set('ws', state)
    for (const { dir } of loaded) {
      if (dir !== target) dir.delete('ws')
    }
    return state
  }
  const release = (primary, profile) => {
    liveProfiles.delete(profile)
    const cands = collectDirs(primary)
    const loaded = []
    for (const d of cands) {
      const st = d.get('ws')
      if (st) {
        loaded.push({ dir: d, state: { ...st, holders: st.holders.filter(h => h !== profile && liveProfiles.has(h)) } })
      }
    }
    if (loaded.length === 0) return
    const state = combine(loaded.map(x => x.state))
    if (state.holders.length === 0) {
      if (state.appliedLow) workspaceLabel = state.originalLabel
      for (const { dir } of loaded) dir.delete('ws')
    } else {
      const auth = loaded.find(x => x.dir === dirs.adminShared)?.dir ?? loaded[0].dir
      auth.set('ws', state)
      for (const { dir } of loaded) {
        if (dir !== auth) dir.delete('ws')
      }
    }
  }

  // Step 1: Launch 1 before admin provisioning -> userA dir
  const st1 = acquire(dirs.userA, 'launch-1', true)
  assert.equal(st1.originalLabel, 'S:(ML;;NW;;;ME)')
  assert.equal(workspaceLabel, 'S:(ML;OICI;NW;;;LW)')
  assert.equal(dirs.userA.has('ws'), true)

  // Step 2: Admin provisions %ProgramData%\UnitFlow\grants mid-launch!
  dirs.adminShared = new Map()

  // Step 3: Launch 2 acquires via adminShared -> consolidates userA -> adminShared WITHOUT capturing Low!
  const st2 = acquire(dirs.adminShared, 'launch-2', true)
  assert.equal(st2.originalLabel, 'S:(ML;;NW;;;ME)', 'Consolidation MUST preserve original Medium label, NEVER capturing Low!')
  assert.deepEqual(st2.holders, ['launch-1', 'launch-2'])
  assert.equal(dirs.userA.has('ws'), false, 'Superseded userDir state file MUST be deleted after adoption')
  assert.equal(dirs.adminShared.has('ws'), true)

  // Step 4: Launch 1 exits FIRST (its closure passes primary = userA!) -> MUST NOT restore Medium while Launch 2 runs!
  release(dirs.userA, 'launch-1')
  assert.equal(workspaceLabel, 'S:(ML;OICI;NW;;;LW)', 'Workspace MUST stay Low while Launch 2 is still alive!')
  assert.deepEqual(dirs.adminShared.get('ws').holders, ['launch-2'])

  // Step 5: Launch 2 exits -> combined live holders reach 0 -> restores Medium & deletes state file!
  release(dirs.adminShared, 'launch-2')
  assert.equal(workspaceLabel, 'S:(ML;;NW;;;ME)', 'Workspace MUST restore exact original Medium label when combined live holders reach 0!')
  assert.equal(dirs.adminShared.has('ws'), false)
  assert.equal(dirs.userA.has('ws'), false)

  // Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})
