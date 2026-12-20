// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { EventEmitter } from 'node:events'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import test from 'node:test'
import {
  cleanupStagedPayloadFile,
  forgetStagedPayloadIdentity,
  getStagedPayloadIdentity,
  isStagedInnerPayloadPath,
  isStagedOuterPayloadPath,
  retryPendingStagedPayloadCleanups,
  runStagedWindowsLauncher,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'
import {
  buildCompatibilityManifest,
  loadLines,
  publishPackArtifacts,
  readPublishedPack,
  recoverPackPublication,
} from '../scripts/pack-line.mjs'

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

function tempFixture(t, prefix = 'dsh-astra-r8-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => __ufWinSafeRm(base))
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

function makeStagedPackItem(dir, { slot, version, payload, extraCompat = null }) {
  const line = defaultLinesBySlot.get(slot)
  const rcMatch = /-rc\.(\d+)$/.exec(version)
  const updateRound = rcMatch ? Math.floor(Number.parseInt(rcMatch[1], 10) / 10) : 0
  const tarball = `dsh-unitflow-${version}.tgz`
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
// 1. [DSH R8 P1 #5] WAL rollback verifies EVERY backup file's length AND
//    SHA-256 BEFORE restoring any target; corrupted backup fails closed with
//    PACK_WAL_CORRUPT without overwriting targets or deleting the WAL!
// ---------------------------------------------------------------------------
test('[DSH R8 P1 #5] recoverPackPublication verifies backup size and SHA-256 before restoring, failing closed with PACK_WAL_CORRUPT on damaged backups', t => {
  const fx = tempFixture(t, 'dsh-r8-wal-backup-verify-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const itemV1 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'old-good' })
  const oldGood = itemV1.archiveBytes
  const oldBadSameLen = Buffer.from(oldGood)
  oldBadSameLen[oldBadSameLen.length - 1] ^= 0xff
  const oldBadWrongLen = Buffer.concat([oldGood, Buffer.from('extra-byte!', 'utf8')])
  assert.equal(oldGood.length, oldBadSameLen.length)
  assert.notDeepEqual(oldGood, oldBadSameLen)

  const first = publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [itemV1],
  })
  const tgzPath = path.join(outDir, itemV1.tarball)
  const compatPath = first.compatibilityPath
  const sumsPath = first.manifestPath
  const v1CompatBytes = fs.readFileSync(compatPath)
  const v1SumsBytes = fs.readFileSync(sumsPath)

  // Simulate an interrupted update where published targets currently hold v2 bytes.
  const publishedV2 = Buffer.from('published-v2-preserve-on-corrupt-backup', 'utf8')
  const publishedCompatV2 = Buffer.from('[{"slot":0,"marker":"v2"}]\n', 'utf8')
  const publishedSumsV2 = Buffer.from('{"schema":1,"packages":[],"marker":"v2"}\n', 'utf8')
  const txId = 'damaged-backup-tx'
  const walStageDir = `.pack-stage-${txId}`
  const walBackupDir = `.pack-backup-${txId}`
  const walStagePath = path.join(outDir, walStageDir)
  const walBackupPath = path.join(outDir, walBackupDir)
  const txPath = path.join(outDir, '.pack-tx.json')

  fs.mkdirSync(walStagePath, { recursive: true })
  fs.mkdirSync(walBackupPath, { recursive: true })
  fs.writeFileSync(tgzPath, publishedV2)
  fs.writeFileSync(compatPath, publishedCompatV2)
  fs.writeFileSync(sumsPath, publishedSumsV2)

  // Write valid backups for manifests, and a SAME-LENGTH CORRUPTED backup (`old-bad!` vs `old-good`) for the tarball!
  fs.writeFileSync(path.join(walBackupPath, itemV1.tarball), oldBadSameLen)
  fs.writeFileSync(path.join(walBackupPath, 'DSH-COMPATIBILITY.json'), v1CompatBytes)
  fs.writeFileSync(path.join(walBackupPath, 'SHA256SUMS.json'), v1SumsBytes)

  const txRecord = {
    schema: 1,
    txId,
    state: 'prepared',
    stageDir: walStageDir,
    backupDir: walBackupDir,
    targets: [
      {
        name: itemV1.tarball,
        stagedSha256: sha256Hex(publishedV2),
        stagedBytes: publishedV2.length,
        prior: { kind: 'file', sha256: sha256Hex(oldGood), size: oldGood.length },
      },
      {
        name: 'DSH-COMPATIBILITY.json',
        stagedSha256: sha256Hex(publishedCompatV2),
        stagedBytes: publishedCompatV2.length,
        prior: { kind: 'file', sha256: sha256Hex(v1CompatBytes), size: v1CompatBytes.length },
      },
      {
        name: 'SHA256SUMS.json',
        stagedSha256: sha256Hex(publishedSumsV2),
        stagedBytes: publishedSumsV2.length,
        prior: { kind: 'file', sha256: sha256Hex(v1SumsBytes), size: v1SumsBytes.length },
      },
    ],
  }
  fs.writeFileSync(txPath, JSON.stringify(txRecord, null, 2) + '\n')

  // 1A) Same-length corrupted backup (`old-bad!` vs `old-good`): MUST throw PACK_WAL_CORRUPT,
  //     MUST NOT overwrite ANY published target (neither tarball nor manifests!), and MUST keep .pack-tx.json!
  assert.throws(() => recoverPackPublication(outDir), { code: 'PACK_WAL_CORRUPT' })
  assert.deepEqual(fs.readFileSync(tgzPath), publishedV2, 'Damaged backup must NEVER overwrite published tarball')
  assert.deepEqual(fs.readFileSync(compatPath), publishedCompatV2, 'Pre-flight check must prevent partial manifest rollback')
  assert.deepEqual(fs.readFileSync(sumsPath), publishedSumsV2, 'Pre-flight check must prevent partial checksum rollback')
  assert.equal(fs.existsSync(txPath), true, '.pack-tx.json MUST remain intact on PACK_WAL_CORRUPT')
  assert.equal(fs.existsSync(walBackupPath), true, 'backupDir MUST remain intact on PACK_WAL_CORRUPT')

  // 1B) Wrong-length corrupted backup: MUST throw PACK_WAL_CORRUPT without touching targets or WAL!
  fs.writeFileSync(path.join(walBackupPath, itemV1.tarball), oldBadWrongLen)
  assert.throws(() => recoverPackPublication(outDir), { code: 'PACK_WAL_CORRUPT' })
  assert.deepEqual(fs.readFileSync(tgzPath), publishedV2)
  assert.equal(fs.existsSync(txPath), true)

  // 1C) Symlink planted as backup entry: MUST throw PACK_WAL_CORRUPT without touching targets or WAL!
  if (process.platform !== 'win32') {
    const extGood = path.join(fx.base, 'ext-good.tgz')
    fs.writeFileSync(extGood, oldGood)
    fs.unlinkSync(path.join(walBackupPath, itemV1.tarball))
    fs.symlinkSync(extGood, path.join(walBackupPath, itemV1.tarball))
    assert.throws(() => recoverPackPublication(outDir), { code: 'PACK_WAL_CORRUPT' })
    assert.deepEqual(fs.readFileSync(tgzPath), publishedV2)
    assert.equal(fs.existsSync(txPath), true)
    fs.unlinkSync(path.join(walBackupPath, itemV1.tarball))
  }

  // 1D) Once backup is repaired to genuine `old-good`, recovery succeeds cleanly!
  fs.writeFileSync(path.join(walBackupPath, itemV1.tarball), oldGood)
  const rec = recoverPackPublication(outDir)
  assert.equal(rec.recovered, true)
  assert.equal(rec.action, 'rolled-back')
  assert.deepEqual(fs.readFileSync(tgzPath), oldGood)
  assert.deepEqual(fs.readFileSync(compatPath), v1CompatBytes)
  assert.deepEqual(fs.readFileSync(sumsPath), v1SumsBytes)
  assert.equal(fs.existsSync(txPath), false)
})

// ---------------------------------------------------------------------------
// 2. [DSH R8 P2 #17] readPublishedPack NEVER returns verified: true when
//    SHA256SUMS.json or DSH-COMPATIBILITY.json is missing or 0 archives were
//    verified, and rejects contradictory receipt fields in DSH-COMPATIBILITY.json!
// ---------------------------------------------------------------------------
test('[DSH R8 P2 #17] readPublishedPack fails closed on missing manifests, 0 verified archives, and contradictory compatibility receipts', t => {
  const fx = tempFixture(t, 'dsh-r8-read-verify-')
  const missingDir = path.join(fx.base, 'does-not-exist')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // 2A) Non-existent outDir: verify !== false throws PACK_MANIFEST_MISSING; verify: false returns verified: false!
  assert.throws(() => readPublishedPack(missingDir), { code: 'PACK_MANIFEST_MISSING' })
  assert.throws(() => readPublishedPack(missingDir, { verify: true }), { code: 'PACK_MANIFEST_MISSING' })
  const unverifiedMissing = readPublishedPack(missingDir, { verify: false })
  assert.equal(unverifiedMissing.verified, false)

  // Publish a valid pack including optional receipt fields on DSH-COMPATIBILITY.json.
  const item = makeStagedPackItem(stageDir, {
    slot: 0,
    version: '0.1.0-rc.0',
    payload: 'REAL_ARCHIVE_CONTENT_FOR_R8_17',
    extraCompat: {
      // Stale caller receipt values MUST be overridden by publishPackArtifacts!
      size: 1,
      sha256: '0'.repeat(64),
      sha512: '0'.repeat(128),
    },
  })
  const realBytes = item.archiveBytes
  const pub = publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [item],
  })
  const okRead = readPublishedPack(outDir, { verify: true })
  assert.equal(okRead.verified, true)
  assert.equal(okRead.compatibility[0].size, realBytes.length)
  assert.equal(okRead.compatibility[0].sha256, sha256Hex(realBytes))
  assert.equal(okRead.compatibility[0].sha512, sha512Hex(realBytes))

  const savedCompat = fs.readFileSync(pub.compatibilityPath)
  const savedSums = fs.readFileSync(pub.manifestPath)

  // 2B) Missing SHA256SUMS.json -> MUST throw PACK_MANIFEST_MISSING (NEVER verified: true)!
  fs.unlinkSync(pub.manifestPath)
  assert.throws(() => readPublishedPack(outDir), { code: 'PACK_MANIFEST_MISSING' })
  assert.equal(readPublishedPack(outDir, { verify: false }).verified, false)
  fs.writeFileSync(pub.manifestPath, savedSums)

  // 2C) Missing DSH-COMPATIBILITY.json -> MUST throw PACK_MANIFEST_MISSING (NEVER verified: true)!
  fs.unlinkSync(pub.compatibilityPath)
  assert.throws(() => readPublishedPack(outDir), { code: 'PACK_MANIFEST_MISSING' })
  assert.equal(readPublishedPack(outDir, { verify: false }).verified, false)
  fs.writeFileSync(pub.compatibilityPath, savedCompat)

  // 2D) Empty SHA256SUMS.json (0 archives) -> MUST throw PACK_INTEGRITY_MISMATCH!
  fs.writeFileSync(pub.manifestPath, JSON.stringify({ schema: 1, package: 'dsh-unitflow', packages: [] }) + '\n')
  assert.throws(() => readPublishedPack(outDir), { code: 'PACK_INTEGRITY_MISMATCH' })
  fs.writeFileSync(pub.manifestPath, savedSums)

  // 2E) Contradictory optional receipt fields (`size`, `sha256`, `sha512`) in DSH-COMPATIBILITY.json -> PACK_INTEGRITY_MISMATCH!
  const baseCompat = JSON.parse(savedCompat.toString('utf8'))
  for (const [label, patch] of [
    ['wrong size', { size: realBytes.length + 1 }],
    ['wrong sha256', { sha256: 'f'.repeat(64) }],
    ['wrong sha512', { sha512: 'e'.repeat(128) }],
    ['wrong tarball', { tarball: 'dsh-unitflow-9.9.9-rc.0.tgz' }],
  ]) {
    const mutated = [{ ...baseCompat[0], ...patch }]
    fs.writeFileSync(pub.compatibilityPath, JSON.stringify(mutated, null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(outDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `Contradictory compatibility receipt (${label}) must throw PACK_INTEGRITY_MISMATCH`,
    )
  }
  fs.writeFileSync(pub.compatibilityPath, savedCompat)
  assert.equal(readPublishedPack(outDir).verified, true)
})

// ---------------------------------------------------------------------------
// 3. [Pi R5 #1] Once all targets are published and commit finalization begins,
//    an EIO on final syncDirectory(outDir) NEVER enters rollback or deletes
//    committed targets, and recoverPackPublication cleans up COMMITTED WAL!
// ---------------------------------------------------------------------------
test('[Pi R5 #1] Post-commit syncDirectory(outDir) EIO never rolls back or deletes committed targets and COMMITTED WAL finishes cleanup cleanly', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  const fx = tempFixture(t, 'dsh-r8-commit-finalized-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // Publish slot 0 (v1).
  const item0 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'SLOT0_V1_COMMITTED' })
  publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [item0],
  })

  // Now publish slot 1 (brand new!) + update slot 0 (v2), and inject EIO on
  // fs.fsyncSync of the outDir directory fd AFTER SHA256SUMS.json is renamed!
  const item0v2 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'SLOT0_V2_MUST_SURVIVE_POST_COMMIT_EIO' })
  const item1 = makeStagedPackItem(stageDir, { slot: 1, version: '0.1.0-rc.1', payload: 'SLOT1_NEW_MUST_NOT_BE_DELETED' })

  const origRename = fs.renameSync
  const origFsync = fs.fsyncSync
  const origFstat = fs.fstatSync
  let sumsRenamed = false
  let eioInjected = false

  const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (path.basename(String(to)) === 'SHA256SUMS.json') {
      sumsRenamed = true
    }
    return res
  })
  const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
    if (sumsRenamed && !eioInjected && origFstat(fd).isDirectory()) {
      eioInjected = true
      throw Object.assign(new Error('EIO: post-commit directory fsync failed'), { code: 'EIO' })
    }
    return origFsync(fd)
  })

  let thrown = null
  try {
    publishPackArtifacts(outDir, {
      packageName: 'dsh-unitflow',
      updateRound: 0,
      stagedItems: [item0v2, item1],
    })
  } catch (err) {
    thrown = err
  } finally {
    renameSpy.mock.restore()
    fsyncSpy.mock.restore()
  }

  assert.equal(sumsRenamed, true)
  assert.equal(eioInjected, true)
  assert.equal(thrown?.code, 'EIO')
  assert.equal(thrown?.rollbackErrors, undefined, 'Post-commit EIO MUST NOT enter rollback')

  // BOTH committed targets MUST remain intact with the NEW v2/slot1 bytes!
  assert.deepEqual(fs.readFileSync(path.join(outDir, item0v2.tarball)), item0v2.archiveBytes)
  assert.deepEqual(fs.readFileSync(path.join(outDir, item1.tarball)), item1.archiveBytes)
  const walPath = path.join(outDir, '.pack-tx.json')
  assert.equal(fs.existsSync(walPath), true, 'WAL should remain in COMMITTED state until recovery completes cleanup')
  const wal = JSON.parse(fs.readFileSync(walPath, 'utf8'))
  assert.equal(wal.state, 'COMMITTED')

  // Next recoverPackPublication MUST ONLY clean up WAL-listed stage/backup dirs while keeping ALL committed targets!
  const rec = recoverPackPublication(outDir)
  assert.equal(rec.recovered, true)
  assert.equal(rec.action, 'cleaned-committed')
  assert.equal(fs.existsSync(walPath), false)
  assert.equal(fs.existsSync(path.join(outDir, wal.stageDir)), false)
  assert.equal(fs.existsSync(path.join(outDir, wal.backupDir)), false)

  const verified = readPublishedPack(outDir, { verify: true })
  assert.equal(verified.verified, true)
  assert.deepEqual(verified.manifest.packages.map(p => p.slot), [0, 1])
  assert.deepEqual(verified.archives[item0v2.tarball].data, item0v2.archiveBytes)
  assert.deepEqual(verified.archives[item1.tarball].data, item1.archiveBytes)
})

// ---------------------------------------------------------------------------
// 4. [Pi R5 #2] No-WAL recovery and readPublishedPack NEVER sweep unrelated
//    files/directories by loose name pattern!
// ---------------------------------------------------------------------------
test('[Pi R5 #2] recoverPackPublication and readPublishedPack preserve unrelated .pack-backup-* and .*.tmp files when no WAL names them', t => {
  const fx = tempFixture(t, 'dsh-r8-no-pattern-sweep-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const item0 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'HEALTHY_PACK' })
  publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [item0],
  })

  // Plant unrelated files/dirs matching old loose sweep patterns!
  const unrelatedBackupDir = path.join(outDir, '.pack-backup-user-precious')
  const unrelatedStageDir = path.join(outDir, '.pack-stage-user-precious')
  const unrelatedSymTmp = path.join(outDir, '.pack-sym-11111111-2222-4333-8444-555555555555.tmp')
  const unrelatedTxTmp = path.join(outDir, '..pack-tx.json.11111111-2222-4333-8444-555555555555.tmp')
  const unrelatedManifestTmp = path.join(outDir, '.SHA256SUMS.json.11111111-2222-4333-8444-555555555555.tmp')
  fs.mkdirSync(unrelatedBackupDir, { recursive: true })
  fs.writeFileSync(path.join(unrelatedBackupDir, 'keep.txt'), 'PRECIOUS_BACKUP')
  fs.mkdirSync(unrelatedStageDir, { recursive: true })
  fs.writeFileSync(path.join(unrelatedStageDir, 'keep.txt'), 'PRECIOUS_STAGE')
  fs.writeFileSync(unrelatedSymTmp, 'KEEP_SYM_TMP')
  fs.writeFileSync(unrelatedTxTmp, 'KEEP_TX_TMP')
  fs.writeFileSync(unrelatedManifestTmp, 'KEEP_MANIFEST_TMP')

  // 4A) Without .pack-tx.json: neither recoverPackPublication nor readPublishedPack deletes anything!
  const recNone = recoverPackPublication(outDir)
  assert.deepEqual(recNone, { recovered: false, txId: null, action: 'none' })
  const readRes = readPublishedPack(outDir, { verify: true })
  assert.equal(readRes.verified, true)
  assert.equal(readRes.recovery.action, 'none')
  for (const keep of [unrelatedBackupDir, unrelatedStageDir, unrelatedSymTmp, unrelatedTxTmp, unrelatedManifestTmp]) {
    assert.equal(fs.existsSync(keep), true, `Unrelated path MUST NOT be deleted without WAL: ${path.basename(keep)}`)
  }

  // 4B) Even when a validated COMMITTED .pack-tx.json IS cleaned up, ONLY its exact listed dirs are deleted!
  const walStage = path.join(outDir, '.pack-stage-exact-tx')
  const walBackup = path.join(outDir, '.pack-backup-exact-tx')
  fs.mkdirSync(walStage, { recursive: true })
  fs.mkdirSync(walBackup, { recursive: true })
  fs.writeFileSync(path.join(outDir, '.pack-tx.json'), JSON.stringify({
    schema: 1,
    txId: 'exact-tx',
    state: 'COMMITTED',
    stageDir: '.pack-stage-exact-tx',
    backupDir: '.pack-backup-exact-tx',
    targets: [],
  }))
  const recExact = recoverPackPublication(outDir)
  assert.equal(recExact.recovered, true)
  assert.equal(recExact.action, 'cleaned-committed')
  assert.equal(fs.existsSync(walStage), false)
  assert.equal(fs.existsSync(walBackup), false)
  for (const keep of [unrelatedBackupDir, unrelatedStageDir, unrelatedSymTmp, unrelatedTxTmp, unrelatedManifestTmp]) {
    assert.equal(fs.existsSync(keep), true, `Unrelated path MUST NOT be swept during exact WAL cleanup: ${path.basename(keep)}`)
  }
})

// ---------------------------------------------------------------------------
// 5. [Pi R5 #12-pack] Preserve full POSIX mode bits 0o7777 (e.g. 0o2755)
//    across pack snapshot, WAL validation, copy-backup fallback, and rollback!
// ---------------------------------------------------------------------------
test('[Pi R5 #12-pack] publishPackArtifacts & recoverPackPublication preserve full POSIX 0o7777 mode bits (0o2755) and reject out-of-range WAL modes', t => {
  if (process.platform === 'win32') return
  const fx = tempFixture(t, 'dsh-r8-posix-mode-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const itemV1 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'MODE_2755_ARCHIVE_V1' })
  const v1Bytes = itemV1.archiveBytes
  publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [itemV1],
  })
  const tgzPath = path.join(outDir, itemV1.tarball)
  fs.chmodSync(tgzPath, 0o2755)
  const expectedMode = fs.lstatSync(tgzPath).mode & 0o7777
  assert.equal(expectedMode, 0o2755, 'Host temp filesystem should retain 0o2755 special bit on owned file')

  // Force fs.linkSync to fall back to copy backup (EXDEV) AND fail SHA256SUMS.json rename to trigger rollback!
  const itemV2 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'MODE_V2_WILL_ROLL_BACK' })
  const origRename = fs.renameSync
  const linkSpy = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(new Error('EXDEV: cross-device link'), { code: 'EXDEV' })
  })
  const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
    if (path.basename(String(to)) === 'SHA256SUMS.json') {
      throw Object.assign(new Error('EIO: simulated manifest failure'), { code: 'EIO' })
    }
    return origRename(from, to)
  })
  try {
    assert.throws(
      () => publishPackArtifacts(outDir, {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [itemV2],
      }),
      { code: 'EIO' },
    )
  } finally {
    linkSpy.mock.restore()
    renameSpy.mock.restore()
  }

  assert.deepEqual(fs.readFileSync(tgzPath), v1Bytes)
  assert.equal(fs.lstatSync(tgzPath).mode & 0o7777, 0o2755, 'Rollback MUST restore full 0o2755 POSIX mode bits')

  // WAL validation must reject prior.mode > 0o7777 or < 0 with PACK_WAL_CORRUPT!
  for (const badMode of [-1, 0o10000, '0755']) {
    fs.writeFileSync(path.join(outDir, '.pack-tx.json'), JSON.stringify({
      schema: 1,
      txId: 'bad-mode-tx',
      state: 'prepared',
      stageDir: '.pack-stage-bad-mode-tx',
      backupDir: '.pack-backup-bad-mode-tx',
      targets: [{
        name: itemV1.tarball,
        prior: { kind: 'file', sha256: sha256Hex(v1Bytes), size: v1Bytes.length, mode: badMode },
      }],
    }))
    assert.throws(() => recoverPackPublication(outDir), { code: 'PACK_WAL_CORRUPT' })
    fs.unlinkSync(path.join(outDir, '.pack-tx.json'))
  }
})

// ---------------------------------------------------------------------------
// 6. [OC R6 #19] Fail closed (PACK_SYMLINK_ARCHIVE_UNSUPPORTED) if a retained
//    (unselected) slot archive is a symlink, while preserving incoming-target
//    symlink rollback!
// ---------------------------------------------------------------------------
test('[OC R6 #19] publishPackArtifacts rejects symlinked retained-slot archives with PACK_SYMLINK_ARCHIVE_UNSUPPORTED', t => {
  if (process.platform === 'win32') return
  const fx = tempFixture(t, 'dsh-r8-symlink-retained-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const item0 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'SLOT0_RETAINED_BYTES' })
  const slot0Bytes = item0.archiveBytes
  publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [item0],
  })

  // Replace retained slot 0 archive with a symlink pointing to an external file with identical bytes.
  const external = path.join(fx.base, 'aliased-slot0.tgz')
  fs.writeFileSync(external, slot0Bytes)
  const slot0Path = path.join(outDir, item0.tarball)
  fs.unlinkSync(slot0Path)
  fs.symlinkSync(external, slot0Path)

  // Publishing unselected slot 1 MUST fail closed with PACK_SYMLINK_ARCHIVE_UNSUPPORTED!
  const item1 = makeStagedPackItem(stageDir, { slot: 1, version: '0.1.0-rc.1', payload: 'SLOT1_INCOMING' })
  assert.throws(
    () => publishPackArtifacts(outDir, {
      packageName: 'dsh-unitflow',
      updateRound: 0,
      stagedItems: [item1],
    }),
    { code: 'PACK_SYMLINK_ARCHIVE_UNSUPPORTED' },
  )
  assert.equal(fs.existsSync(path.join(outDir, item1.tarball)), false)
  assert.equal(fs.lstatSync(slot0Path).isSymbolicLink(), true)
})

// ---------------------------------------------------------------------------
// 7. [OC R6 #20] Malformed / falsy .pack-tx.json (`null`, `false`, `0`, `""`,
//    `[]`, empty, truncated) MUST fail closed with PACK_WAL_CORRUPT WITHOUT
//    deleting any backup or staging directory!
// ---------------------------------------------------------------------------
test('[OC R6 #20] Malformed or falsy .pack-tx.json throws PACK_WAL_CORRUPT without deleting backup/staging dirs', t => {
  const fx = tempFixture(t, 'dsh-r8-malformed-wal-')
  const outDir = path.join(fx.base, 'dist-lines')
  fs.mkdirSync(outDir, { recursive: true })

  const keepBackup = path.join(outDir, '.pack-backup-keep')
  const keepStage = path.join(outDir, '.pack-stage-keep')
  fs.mkdirSync(keepBackup, { recursive: true })
  fs.mkdirSync(keepStage, { recursive: true })
  fs.writeFileSync(path.join(keepBackup, 'a.tgz'), 'KEEP')

  const txPath = path.join(outDir, '.pack-tx.json')
  for (const raw of ['null', 'false', '0', '""', '[]', '', '{"schema":1']) {
    fs.writeFileSync(txPath, raw, 'utf8')
    assert.throws(
      () => recoverPackPublication(outDir),
      { code: 'PACK_WAL_CORRUPT' },
      `recoverPackPublication must reject malformed WAL ${JSON.stringify(raw)} with PACK_WAL_CORRUPT`,
    )
    assert.throws(
      () => readPublishedPack(outDir),
      { code: 'PACK_WAL_CORRUPT' },
      `readPublishedPack must reject malformed WAL ${JSON.stringify(raw)} with PACK_WAL_CORRUPT`,
    )
    assert.equal(fs.existsSync(txPath), true, `.pack-tx.json must remain intact for ${JSON.stringify(raw)}`)
    assert.equal(fs.existsSync(keepBackup), true, `backupDir must remain intact for ${JSON.stringify(raw)}`)
    assert.equal(fs.existsSync(keepStage), true, `stageDir must remain intact for ${JSON.stringify(raw)}`)
  }
})

// ---------------------------------------------------------------------------
// 8. [DSH R8 P2 #18 & OC R6 #17] Staging catch blocks ONLY use strict
//    identity-bound cleanup (NEVER unchecked pathname unlink), preserving
//    replacement files and executing ZERO rmSync/unlinkSync if openSync fails!
// ---------------------------------------------------------------------------
test('[DSH R8 P2 #18 & OC R6 #17] Staging errors preserve replacement files via identity-bound cleanup and perform zero unlink/rmSync when openSync fails', t => {
  const fx = tempFixture(t, 'dsh-r8-staging-catch-')
  const winSrc = fs.readFileSync(native('windows.mjs'), 'utf8')
  assert.doesNotMatch(winSrc, /unlinkPartialCreatedFile/, 'Unchecked pathname unlink helper MUST be removed')
  assert.doesNotMatch(winSrc, /fs\.readFileSync\(fd\)/, 'Unbounded fs.readFileSync(fd) MUST NOT be used')

  // 8A) If the staged file is replaced right after closeSync(fd) (before post-close check),
  //     writeLauncherPayloadFile throws AND preserves the replacement file!
  {
    const origLstat = fs.lstatSync
    let replacedPath = null
    const replacementBytes = Buffer.from('ATTACKER_OR_OTHER_JOB_REPLACEMENT_PAYLOAD', 'utf8')
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const target = String(p)
      if (!replacedPath && isStagedInnerPayloadPath(target)) {
        replacedPath = target
        // Replace atomically with a new inode & different content right before post-close lstat!
        const tmp = target + '.swap'
        fs.writeFileSync(tmp, replacementBytes, { mode: 0o600 })
        fs.renameSync(tmp, target)
      }
      return origLstat(p, opts)
    })
    try {
      assert.throws(
        () => writeLauncherPayloadFile({
          stateDirectory: fx.state,
          content: Buffer.from('ORIGINAL_INNER_PAYLOAD'),
          extension: 'bin',
        }),
        /identity changed|digest mismatch/,
      )
    } finally {
      lstatSpy.mock.restore()
    }
    assert.ok(replacedPath, 'Spy should have intercepted staged inner payload path')
    assert.equal(fs.existsSync(replacedPath), true, 'Replacement file MUST NOT be deleted by staging catch block!')
    assert.deepEqual(fs.readFileSync(replacedPath), replacementBytes)
    fs.unlinkSync(replacedPath)
  }

  // 8B) Same test for stageWindowsOuterPayload with in-place SAME-INODE overwrite right after closeSync(fd)!
  {
    const origLstat = fs.lstatSync
    let replacedPath = null
    const replacementBytes = Buffer.from('{"replacement":"same-inode-preserve-me"}', 'utf8')
    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const target = String(p)
      if (!replacedPath && isStagedOuterPayloadPath(target)) {
        replacedPath = target
        const wfd = fs.openSync(target, 'r+'); fs.ftruncateSync(wfd, 0)
        try { fs.writeFileSync(wfd, replacementBytes) } finally { fs.closeSync(wfd) }
      }
      return origLstat(p, opts)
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
        () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'hi']),
        /identity changed|digest mismatch/,
      )
    } finally {
      lstatSpy.mock.restore()
    }
    assert.ok(replacedPath)
    assert.equal(fs.existsSync(replacedPath), true, 'In-place replacement file MUST NOT be deleted by outer staging catch block!')
    assert.deepEqual(fs.readFileSync(replacedPath), replacementBytes)
    fs.unlinkSync(replacedPath)
  }

  // 8C) If onStaged throws while OUR untouched staged file is still there, identity matches and cleans up cleanly!
  {
    let capturedFile = null
    assert.throws(
      () => writeLauncherPayloadFile({
        stateDirectory: fx.state,
        content: Buffer.from('CLEAN_OWNED_ON_CALLBACK_ERR'),
        extension: 'bin',
        onStaged: rec => {
          capturedFile = rec.file
          throw new Error('onStaged callback failed')
        },
      }),
      /onStaged callback failed/,
    )
    assert.ok(capturedFile)
    assert.equal(fs.existsSync(capturedFile), false, 'Untouched owned staged file SHOULD be cleaned up when onStaged throws')
  }

  // 8D) [OC R6 #17] If openSync(O_CREAT | O_EXCL) fails (EEXIST / EACCES) before creating fd,
  //     execute ZERO fs.rmSync and ZERO fs.unlinkSync calls!
  for (const errCode of ['EEXIST', 'EACCES']) {
    let rmCalls = 0
    let unlinkCalls = 0
    const openSpy = t.mock.method(fs, 'openSync', () => {
      throw Object.assign(new Error(`${errCode}: cannot open exclusive`), { code: errCode })
    })
    const rmSpy = t.mock.method(fs, 'rmSync', () => { rmCalls++ })
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', () => { unlinkCalls++ })
    try {
      assert.throws(
        () => writeLauncherPayloadFile({
          stateDirectory: fx.state,
          content: Buffer.from('NEVER_CREATED'),
          extension: 'bin',
        }),
        { code: errCode },
      )
    } finally {
      openSpy.mock.restore()
      rmSpy.mock.restore()
      unlinkSpy.mock.restore()
    }
    assert.equal(rmCalls, 0, `openSync ${errCode} must invoke 0 fs.rmSync calls`)
    assert.equal(unlinkCalls, 0, `openSync ${errCode} must invoke 0 fs.unlinkSync calls`)
  }
})

// ---------------------------------------------------------------------------
// 9. [DSH R8 P2 #19] cleanupStagedPayloadFile checks st.size !== expected.size
//    BEFORE reading any bytes (zero read calls!) and bounds reads to size + 1
//    via fs.readSync loop (returning mismatch, NEVER retry, if file grows)!
// ---------------------------------------------------------------------------
test('[DSH R8 P2 #19] cleanupStagedPayloadFile short-circuits on size mismatch with 0 reads and uses bounded size+1 readSync loop', t => {
  const fx = tempFixture(t, 'dsh-r8-size-shortcircuit-')

  // 9A) File grows in-place on SAME (dev, ino) before cleanup -> 0 readSync & 0 readFileSync calls!
  {
    let identity = null
    const file = writeLauncherPayloadFile({
      stateDirectory: fx.state,
      content: Buffer.from('SMALL_PAYLOAD_16'),
      extension: 'bin',
      onStaged: rec => { identity = rec },
    })
    const hugeReplacement = Buffer.alloc(64 * 1024, 0x42)
    const wfd = fs.openSync(file, 'r+'); fs.ftruncateSync(wfd, 0)
    try { fs.writeFileSync(wfd, hugeReplacement) } finally { fs.closeSync(wfd) }

    let readSyncCalls = 0
    let readFileSyncCalls = 0
    const origReadSync = fs.readSync
    const origReadFileSync = fs.readFileSync
    const readSpy = t.mock.method(fs, 'readSync', (...args) => { readSyncCalls++; return origReadSync(...args) })
    const readFileSpy = t.mock.method(fs, 'readFileSync', (...args) => { readFileSyncCalls++; return origReadFileSync(...args) })
    try {
      const outcome = cleanupStagedPayloadFile(file, identity, { kind: 'inner' })
      assert.deepEqual(outcome, { status: 'mismatch', removed: false })
    } finally {
      readSpy.mock.restore()
      readFileSpy.mock.restore()
    }
    assert.equal(readSyncCalls, 0, 'Size mismatch MUST short-circuit with 0 fs.readSync calls')
    assert.equal(readFileSyncCalls, 0, 'Size mismatch MUST short-circuit with 0 fs.readFileSync calls')
    assert.equal(fs.existsSync(file), true)
    fs.unlinkSync(file)
  }

  // 9B) Race between lstatSync and fstatSync: lstatSync reports old size, fstatSync sees grown size ->
  //     fstatSync check STILL short-circuits BEFORE reading ANY bytes!
  {
    let identity = null
    const file = writeLauncherPayloadFile({
      stateDirectory: fx.state,
      content: Buffer.from('ORIG_12BYTES'),
      extension: 'bin',
      onStaged: rec => { identity = rec },
    })
    const origLstat = fs.lstatSync
    const origReadSync = fs.readSync
    const origReadFileSync = fs.readFileSync
    let readSyncCalls = 0
    let readFileSyncCalls = 0
    let grewAfterLstat = false

    const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const st = origLstat(p, opts)
      if (!grewAfterLstat && path.resolve(String(p)) === path.resolve(file)) {
        grewAfterLstat = true
        // Append extra bytes AFTER lstatSync already captured the old size!
        fs.appendFileSync(file, 'APPENDED_AFTER_LSTAT')
      }
      return st
    })
    const readSpy = t.mock.method(fs, 'readSync', (...args) => { readSyncCalls++; return origReadSync(...args) })
    const readFileSpy = t.mock.method(fs, 'readFileSync', (...args) => { readFileSyncCalls++; return origReadFileSync(...args) })
    try {
      const outcome = cleanupStagedPayloadFile(file, identity, { kind: 'inner' })
      assert.deepEqual(outcome, { status: 'mismatch', removed: false })
    } finally {
      lstatSpy.mock.restore()
      readSpy.mock.restore()
      readFileSpy.mock.restore()
    }
    assert.equal(grewAfterLstat, true)
    assert.equal(readSyncCalls, 0, 'fstatSync size mismatch MUST short-circuit with 0 fs.readSync calls')
    assert.equal(readFileSyncCalls, 0, 'fstatSync size mismatch MUST short-circuit with 0 fs.readFileSync calls')
    assert.equal(fs.existsSync(file), true)
    fs.unlinkSync(file)
  }

  // 9C) File grows DURING readSync (after fstatSync saw expected size) -> bounded read reads at most
  //     expectedSize + 1 bytes and returns { status: 'mismatch', removed: false } (NEVER 'retry')!
  {
    let identity = null
    const payload = Buffer.from('EXACT_10_B')
    const file = writeLauncherPayloadFile({
      stateDirectory: fx.state,
      content: payload,
      extension: 'bin',
      onStaged: rec => { identity = rec },
    })
    const origFstat = fs.fstatSync
    const origReadSync = fs.readSync
    let totalBytesRequested = 0
    let appendedAfterFstat = false

    const fstatSpy = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      const st = origFstat(fd, opts)
      const stack = new Error().stack ?? ''
      if (!appendedAfterFstat && st.dev === identity.dev && st.ino === identity.ino && stack.includes('cleanupStagedPayloadFile') && !stack.includes('openNoFollow')) {
        appendedAfterFstat = true
        // Grow file by 8 KiB AFTER cleanupStagedPayloadFile's fstatSync already saw size === 10n!
        fs.appendFileSync(file, Buffer.alloc(8192, 0x58))
      }
      return st
    })
    const readSpy = t.mock.method(fs, 'readSync', (fd, buf, offset, length, position) => {
      totalBytesRequested += length
      return origReadSync(fd, buf, offset, length, position)
    })
    try {
      const outcome = cleanupStagedPayloadFile(file, identity, { kind: 'inner' })
      assert.deepEqual(outcome, { status: 'mismatch', removed: false })
    } finally {
      fstatSpy.mock.restore()
      readSpy.mock.restore()
    }
    assert.equal(appendedAfterFstat, true)
    assert.equal(totalBytesRequested, payload.length + 1, 'Bounded read MUST read at most expectedSize + 1 bytes')
    assert.equal(fs.existsSync(file), true)
    fs.unlinkSync(file)
  }
})

// ---------------------------------------------------------------------------
// 10. [Pi R5 #14] runStagedWindowsLauncher performs bounded EBUSY retries,
//     retains still-busy payloads in pendingCleanupPayloads (without calling
//     forgetStagedPayloadIdentity), and cleans them on retryPendingStagedPayloadCleanups!
// ---------------------------------------------------------------------------
test('[Pi R5 #14] runStagedWindowsLauncher retries transient EBUSY and retains persistent EBUSY payloads for retryPendingStagedPayloadCleanups', async t => {
  const fx = tempFixture(t, 'dsh-r8-ebusy-queue-')

  const makeFailingSpawn = (exitCode = 125) => () => {
    const child = new EventEmitter()
    queueMicrotask(() => {
      child.emit('spawn')
      child.emit('close', exitCode)
    })
    return child
  }

  // 10A) Transient EBUSY on first 2 unlinkSync attempts -> succeeds on 3rd attempt within bounded retries!
  {
    let identity = null
    const file = writeLauncherPayloadFile({
      stateDirectory: fx.state,
      content: Buffer.from('TRANSIENT_EBUSY_INNER'),
      extension: 'bin',
      onStaged: rec => { identity = rec },
    })
    const origUnlink = fs.unlinkSync
    let failCount = 0
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(file) && failCount < 2) {
        failCount++
        throw Object.assign(new Error('EBUSY: busy handle'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      const code = await runStagedWindowsLauncher({
        launchVector: ['dummy.exe'],
        env: {},
        payloadFile: file,
        payloadIdentity: identity,
        spawn: makeFailingSpawn(125),
        retryAttempts: 3,
        retryDelayMs: 1,
      })
      assert.equal(code, 125)
    } finally {
      unlinkSpy.mock.restore()
    }
    assert.equal(failCount, 2)
    assert.equal(fs.existsSync(file), false, 'Transient EBUSY must be deleted within bounded retries')
    assert.equal(getStagedPayloadIdentity(file), null, 'Identity must be forgotten once deleted')
  }

  // 10B) Persistent EBUSY exhausting bounded retries -> retains identity & queues in pendingCleanupPayloads;
  //      subsequent retryPendingStagedPayloadCleanups() deletes it once EBUSY clears!
  {
    let identity = null
    const file = writeLauncherPayloadFile({
      stateDirectory: fx.state,
      content: Buffer.from('PERSISTENT_EBUSY_INNER'),
      extension: 'bin',
      onStaged: rec => { identity = rec },
    })
    const origUnlink = fs.unlinkSync
    let blocked = true
    let attempts = 0
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(file)) {
        attempts++
        if (blocked) throw Object.assign(new Error('EBUSY: antivirus scanner lock'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      const code = await runStagedWindowsLauncher({
        launchVector: ['dummy.exe'],
        env: {},
        payloadFile: file,
        payloadIdentity: identity,
        spawn: makeFailingSpawn(125),
        retryAttempts: 2,
        retryDelayMs: 1,
      })
      assert.equal(code, 125)
      assert.equal(attempts, 3, 'Initial attempt + 2 bounded retries = 3 attempts')
      assert.equal(fs.existsSync(file), true)
      assert.notEqual(getStagedPayloadIdentity(file), null, 'Identity MUST NOT be forgotten while cleanup is pending retry')

      // Still blocked -> retryPendingStagedPayloadCleanups reports remaining: 1 and keeps identity!
      const stillBusy = retryPendingStagedPayloadCleanups()
      assert.equal(stillBusy.remaining, 1)
      assert.equal(stillBusy.deleted, 0)
      assert.notEqual(getStagedPayloadIdentity(file), null)

      // Unblock -> retryPendingStagedPayloadCleanups deletes file and forgets identity!
      blocked = false
      const drained = retryPendingStagedPayloadCleanups()
      assert.equal(drained.deleted, 1)
      assert.equal(drained.remaining, 0)
      assert.equal(fs.existsSync(file), false)
      assert.equal(getStagedPayloadIdentity(file), null)
    } finally {
      unlinkSpy.mock.restore()
      forgetStagedPayloadIdentity(file)
      try { fs.rmSync(file, { force: true }) } catch {}
    }
  }
})

// ---------------------------------------------------------------------------
// 11. [OC R6 #16] platform/native/mxc.mjs keeps full validated identity and
//     calls strict cleanupStagedPayloadFile (preserving replacement files)!
// ---------------------------------------------------------------------------
test('[OC R6 #16] mxc.mjs uses full validated identity and cleanupStagedPayloadFile, preserving replacement files', t => {
  const fx = tempFixture(t, 'dsh-r8-mxc-identity-')
  const mxcSrc = fs.readFileSync(native('mxc.mjs'), 'utf8')
  assert.match(mxcSrc, /import \{ cleanupStagedPayloadFile, readWindowsOuterPayload \} from '\.\/windows\.mjs'/)
  assert.doesNotMatch(mxcSrc, /outerPayloadOwned/)
  assert.doesNotMatch(mxcSrc, /fs\.rmSync\(outerPayloadFile/)
  assert.equal(
    (mxcSrc.match(/cleanupStagedPayloadFile\(outerPayloadFile, outerPayloadIdentity, \{ kind: 'outer' \}\)/g) || []).length,
    2,
    'mxc.mjs must call strict cleanupStagedPayloadFile in BOTH initial removal and finally',
  )

  // Live behavioral test: overwrite outer payload in-place with replacement bytes right after validation
  // (intercepted before unlinkSync) -> mxc.mjs detects SHA-256 mismatch and PRESERVES the replacement!
  const spec = {
    version: 1,
    tier: 'mxc-processcontainer',
    mode: 'workspace-write',
    workspace: fx.workspace,
    readOnly: false,
    privateRoots: [fx.state],
    stateDirectory: fx.state,
  }
  const staged = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'ok'])
  const replacementText = '{"replacement":"KEEP_MXC_REPLACEMENT_INTACT"}'
  const hook = [
    "import fs from 'node:fs';",
    `const target = ${JSON.stringify(path.resolve(staged))};`,
    "const origClose = fs.closeSync;",
    "let swapped = false;",
    "fs.closeSync = function(fd) {",
    "  const r = origClose.call(this, fd);",
    "  if (!swapped && fs.existsSync(target)) {",
    "    swapped = true;",
    `    const wfd = fs.openSync(target, 'r+'); fs.ftruncateSync(wfd, 0);`,
    `    try { fs.writeFileSync(wfd, ${JSON.stringify(replacementText)}); } finally { origClose.call(fs, wfd); }`,
    "  }",
    "  return r;",
    "};",
  ].join('\n')

  const res = spawnSync(
    process.execPath,
    ['--import', 'data:text/javascript,' + encodeURIComponent(hook), native('mxc.mjs'), '--payload-file', staged],
    { encoding: 'utf8' },
  )
  assert.equal(res.status, 125)
  assert.equal(fs.existsSync(staged), true, 'mxc.mjs MUST preserve replacement file on SHA-256/size mismatch!')
  assert.equal(fs.readFileSync(staged, 'utf8'), replacementText)
  fs.unlinkSync(staged)
})

// ---------------------------------------------------------------------------
// 12. [DSH R8 P2 #20 == Pi R5 #15] Multi-user safe Windows ACL grants dir:
//     standard users NEVER create %ProgramData%\UnitFlow\grants; admin-owned
//     shared dir is used by all users when present; non-admin installs &
//     squatted %ProgramData% safely route Tier 2, read-only Tier 3, and
//     self-owned writable Tier 3 to verified per-user UserGrantsDirectory(),
//     and fail closed ONLY for cross-account writable Restricted-Token workspaces!
// ---------------------------------------------------------------------------
test('[DSH R8 P2 #20 / Pi R5 #15] WindowsLauncher.cs implements multi-user safe grants directory selection and verified per-user grants ACL', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) IsCurrentProcessAdminOrSystem checks LocalSystemSid and WindowsBuiltInRole.Administrator.
  const isAdminFn = cs.match(/static bool IsCurrentProcessAdminOrSystem\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(isAdminFn, 'IsCurrentProcessAdminOrSystem must exist')
  assert.match(isAdminFn[0], /WellKnownSidType\.LocalSystemSid/)
  assert.match(isAdminFn[0], /WindowsBuiltInRole\.Administrator/)

  // 2) VerifySharedGrantsDirectorySecurity requires owner strictly in { LocalSystemSid, BuiltinAdministratorsSid }.
  const verifySharedFn = cs.match(/static void VerifySharedGrantsDirectorySecurity\(string grantsDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifySharedFn, 'VerifySharedGrantsDirectorySecurity must exist')
  assert.match(verifySharedFn[0], /dirOwner\.IsWellKnown\(WellKnownSidType\.LocalSystemSid\) \|\|\s*dirOwner\.IsWellKnown\(WellKnownSidType\.BuiltinAdministratorsSid\);/)
  assert.doesNotMatch(verifySharedFn[0], /currentUserSid/, 'Machine-wide %ProgramData% dir must NEVER trust a standard user owner')

  // 3) BuildUserGrantsDirSecurity + VerifyUserGrantsDirectorySecurity + hardened UserGrantsDirectory.
  const buildUserSecFn = cs.match(/static DirectorySecurity BuildUserGrantsDirSecurity\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(buildUserSecFn, 'BuildUserGrantsDirSecurity must exist')
  assert.match(buildUserSecFn[0], /ds\.SetAccessRuleProtection\(true, false\);/)
  assert.match(buildUserSecFn[0], /WellKnownSidType\.LocalSystemSid/)
  assert.match(buildUserSecFn[0], /WellKnownSidType\.BuiltinAdministratorsSid/)
  assert.match(buildUserSecFn[0], /currentUserSid/)
  assert.doesNotMatch(buildUserSecFn[0], /AuthenticatedUserSid|WorldSid|BuiltinUsersSid/)

  const verifyUserFn = cs.match(/static void VerifyUserGrantsDirectorySecurity\(string dir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyUserFn, 'VerifyUserGrantsDirectorySecurity must exist')
  assert.match(verifyUserFn[0], /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(verifyUserFn[0], /if \(daclPtr == IntPtr\.Zero\)/)
  assert.match(verifyUserFn[0], /dirOwner\.IsWellKnown\(WellKnownSidType\.LocalSystemSid\) \|\|\s*dirOwner\.IsWellKnown\(WellKnownSidType\.BuiltinAdministratorsSid\) \|\|\s*\(currentUserSid != null && dirOwner\.Equals\(currentUserSid\)\);/)
  assert.match(verifyUserFn[0], /SHARED_DIR_NON_ADMIN_MUTATE_MASK/)

  const userDirFn = cs.match(/static string UserGrantsDirectory\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(userDirFn, 'UserGrantsDirectory must exist')
  assert.match(userDirFn[0], /Directory\.CreateDirectory\(dir, BuildUserGrantsDirSecurity\(\)\);/)
  assert.match(userDirFn[0], /VerifyUserGrantsDirectorySecurity\(dir\);/)

  // 4) EnsureSharedGrantsDir refuses to create %ProgramData%\UnitFlow\grants when !IsCurrentProcessAdminOrSystem().
  const ensureFn = cs.match(/static string EnsureSharedGrantsDir\(string baseDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(ensureFn, 'EnsureSharedGrantsDir must exist')
  assert.match(ensureFn[0], /if \(Directory\.Exists\(grantsDir\)\)[\s\S]*VerifySharedGrantsDirectorySecurity\(grantsDir\);/)
  assert.match(ensureFn[0], /if \(!IsCurrentProcessAdminOrSystem\(\)\)[\s\S]*throw new IOException/)
  assert.match(ensureFn[0], /BuildStickySharedGrantsDirSecurity\(\)/)
  assert.match(ensureFn[0], /ds\.SetOwner\(ownerSid\);/)

  // 5) SharedGrantsDirectory(string workspacePath, bool needsIntegrityLabelLock) called from Provision with setLabel = !app && !readOnly.
  //    [Superseded by R10 #16 & R11 #15]: per-user fallback is ONLY permitted for strictly single-user self-owned workspaces; ALL cross-account and shared multi-user launches fail closed without admin-provisioned %ProgramData%.
  const sharedFn = cs.match(/static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sharedFn, 'SharedGrantsDirectory(string workspacePath, bool needsIntegrityLabelLock) must exist')
  assert.match(sharedFn[0], /return EnsureSharedGrantsDir\(programData\);/)
  assert.doesNotMatch(sharedFn[0], /if \(!needsIntegrityLabelLock\)\s*\{\s*return UserGrantsDirectory\(\);/)
  assert.match(sharedFn[0], /SecurityIdentifier workspaceOwner = GetOwnerSid\(workspacePath\);/)
  assert.match(sharedFn[0], /if \(workspaceOwner != null && currentUserSid != null && workspaceOwner\.Equals\(currentUserSid\) &&[\s\S]*IsStrictlySingleUserWorkspace\(workspacePath, currentUserSid\)\)[\s\S]*return UserGrantsDirectory\(\);/)
  assert.match(sharedFn[0], /Cross-account writable Restricted-Token workspace requires an administrator-provisioned/)
  assert.match(sharedFn[0], /Cross-account sandbox workspace requires an administrator-provisioned/)

  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn, 'Provision must exist')
  assert.match(provFn[0], /bool setLabel = !app && !readOnly;\s*string sharedDirectory = SharedGrantsDirectory\(workspace, setLabel\);/)

  // Exhaustive behavioral decision matrix model verifying multi-user scenarios!
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const ALICE = 'S-1-5-21-100-200-300-1001'
  const BOB = 'S-1-5-21-100-200-300-1002'

  const simulateGrantsDir = ({ programDataState, currentUser, isAdmin, workspaceOwner, app, readOnly }) => {
    const isAdminOwned = sid => sid === SYSTEM || sid === ADMINS
    let createdProgramData = false

    const ensureShared = () => {
      if (programDataState.exists) {
        if (!isAdminOwned(programDataState.owner)) throw new Error('untrusted non-admin owner')
        return 'PROGRAMDATA'
      }
      if (!isAdmin) throw new Error('not admin-provisioned')
      createdProgramData = true
      programDataState.exists = true
      programDataState.owner = currentUser === SYSTEM ? SYSTEM : ADMINS
      return 'PROGRAMDATA'
    }

    try {
      return { dir: ensureShared(), createdProgramData }
    } catch {
      if (workspaceOwner != null && workspaceOwner === currentUser) {
        return { dir: `USER:${currentUser}`, createdProgramData }
      }
      throw new Error('CROSS_ACCOUNT_REQUIRES_ADMIN_PROVISIONING')
    }
  }

  // Scenario A: Fresh non-admin install — Alice runs Tier 2 & Tier 3 first; Bob runs Tier 2 & Tier 3 second!
  // Alice MUST NOT create %ProgramData%\UnitFlow\grants, and Bob MUST succeed on BOTH fallback tiers!
  const freshState = { exists: false, owner: null }
  assert.deepEqual(
    simulateGrantsDir({ programDataState: freshState, currentUser: ALICE, isAdmin: false, workspaceOwner: ALICE, app: true, readOnly: false }),
    { dir: `USER:${ALICE}`, createdProgramData: false },
  )
  assert.equal(freshState.exists, false, 'Standard user A MUST NOT create %ProgramData%\\UnitFlow\\grants')
  assert.deepEqual(
    simulateGrantsDir({ programDataState: freshState, currentUser: ALICE, isAdmin: false, workspaceOwner: ALICE, app: false, readOnly: false }),
    { dir: `USER:${ALICE}`, createdProgramData: false },
  )
  assert.equal(freshState.exists, false)
  assert.deepEqual(
    simulateGrantsDir({ programDataState: freshState, currentUser: BOB, isAdmin: false, workspaceOwner: BOB, app: true, readOnly: false }),
    { dir: `USER:${BOB}`, createdProgramData: false },
  )
  assert.deepEqual(
    simulateGrantsDir({ programDataState: freshState, currentUser: BOB, isAdmin: false, workspaceOwner: BOB, app: false, readOnly: true }),
    { dir: `USER:${BOB}`, createdProgramData: false },
  )
  assert.deepEqual(
    simulateGrantsDir({ programDataState: freshState, currentUser: BOB, isAdmin: false, workspaceOwner: BOB, app: false, readOnly: false }),
    { dir: `USER:${BOB}`, createdProgramData: false },
  )
  // ALL cross-account launches (writable Tier 3, read-only Tier 3, AND Tier 2 LPAC) without admin provisioning MUST fail closed!
  assert.throws(
    () => simulateGrantsDir({ programDataState: freshState, currentUser: BOB, isAdmin: false, workspaceOwner: ALICE, app: false, readOnly: false }),
    /CROSS_ACCOUNT_REQUIRES_ADMIN_PROVISIONING/,
  )
  assert.throws(
    () => simulateGrantsDir({ programDataState: freshState, currentUser: BOB, isAdmin: false, workspaceOwner: ALICE, app: false, readOnly: true }),
    /CROSS_ACCOUNT_REQUIRES_ADMIN_PROVISIONING/,
  )
  assert.throws(
    () => simulateGrantsDir({ programDataState: freshState, currentUser: BOB, isAdmin: false, workspaceOwner: ALICE, app: true, readOnly: false }),
    /CROSS_ACCOUNT_REQUIRES_ADMIN_PROVISIONING/,
  )

  // Scenario B: Malicious Alice manually squatted %ProgramData%\UnitFlow\grants -> Bob is NEVER DoS'd for Tier 2/RO/self-owned Tier 3,
  //             and cross-account writable Tier 3 fails closed instead of trusting Alice's squatted dir!
  const squattedState = { exists: true, owner: ALICE }
  assert.deepEqual(
    simulateGrantsDir({ programDataState: squattedState, currentUser: BOB, isAdmin: false, workspaceOwner: BOB, app: false, readOnly: false }),
    { dir: `USER:${BOB}`, createdProgramData: false },
  )
  assert.throws(
    () => simulateGrantsDir({ programDataState: squattedState, currentUser: BOB, isAdmin: false, workspaceOwner: ALICE, app: false, readOnly: false }),
    /CROSS_ACCOUNT_REQUIRES_ADMIN_PROVISIONING/,
  )

  // Scenario C: Admin/SYSTEM provisions %ProgramData%\UnitFlow\grants -> ALL users & cross-account writable Tier 3 share PROGRAMDATA!
  const adminProvisioned = { exists: false, owner: null }
  assert.deepEqual(
    simulateGrantsDir({ programDataState: adminProvisioned, currentUser: ADMINS, isAdmin: true, workspaceOwner: ADMINS, app: false, readOnly: false }),
    { dir: 'PROGRAMDATA', createdProgramData: true },
  )
  assert.equal(adminProvisioned.owner, ADMINS)
  assert.deepEqual(
    simulateGrantsDir({ programDataState: adminProvisioned, currentUser: ALICE, isAdmin: false, workspaceOwner: ALICE, app: false, readOnly: false }),
    { dir: 'PROGRAMDATA', createdProgramData: false },
  )
  assert.deepEqual(
    simulateGrantsDir({ programDataState: adminProvisioned, currentUser: BOB, isAdmin: false, workspaceOwner: ALICE, app: false, readOnly: false }),
    { dir: 'PROGRAMDATA', createdProgramData: false },
  )

  // Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})
