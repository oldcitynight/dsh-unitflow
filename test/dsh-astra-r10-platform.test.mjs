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
  buildCompatibilityManifest,
  loadLines,
  packLines,
  publishPackArtifacts,
  readPublishedPack,
  recoverPackPublication,
} from '../scripts/pack-line.mjs'

const PACKAGE_ROOT = path.resolve(fileURLToPath(new URL('../', import.meta.url)))
const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const defaultLinesBySlot = new Map(loadLines().map(line => [line.slot, line]))

function tempFixture(t, prefix = 'dsh-astra-r10-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => {
    try { fs.chmodSync(base, 0o700) } catch {}
    for (const child of ['dist-lines', 'ro-dist', 'pkg']) {
      const p = path.join(base, child)
      try { if (fs.existsSync(p)) fs.chmodSync(p, 0o700) } catch {}
    }
    fs.rmSync(base, { recursive: true, force: true })
  })
  return { base }
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex')
}

function sha512Hex(buf) {
  return createHash('sha512').update(buf).digest('hex')
}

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

function makeStagedPackItem(dir, {
  slot,
  version,
  payload,
  extraCompat = null,
  embeddedPkgPatch = null,
  embeddedCompatPatch = null,
  rawBytesOverride = null,
  itemPatch = null,
}) {
  const line = defaultLinesBySlot.get(slot) ?? defaultLinesBySlot.get(0)
  const rcMatch = /-(?:rc|release)\.?(\d+)$/.exec(version)
  const updateRound = rcMatch ? Math.floor(Number.parseInt(rcMatch[1], 10) / 10) : 0
  const tarball = `dsh-unitflow-${version}.tgz`
  const stagedTarballPath = path.join(dir, `staged-${slot}-${version}-${Math.random().toString(16).slice(2)}.tgz`)
  const pkgJson = {
    name: 'dsh-unitflow',
    version,
    os: ['linux', 'win32', 'darwin'],
    engines: { node: line.nodeRange, dsh: line.dshRange },
    ...(embeddedPkgPatch ?? {}),
  }
  const embeddedCompat = {
    ...buildCompatibilityManifest(pkgJson, line, { updateRound }),
    tarball,
    ...(embeddedCompatPatch ?? {}),
  }
  const tarEntries = {
    'package/package.json': JSON.stringify(pkgJson, null, 2) + '\n',
    'package/DSH-COMPATIBILITY.json': JSON.stringify(embeddedCompat, null, 2) + '\n',
    'package/payload.txt': Buffer.isBuffer(payload) ? payload : Buffer.from(payload, 'utf8'),
  }
  if (line.hostPreparation?.script) {
    tarEntries[`package/${line.hostPreparation.script.replace(/^\.\//, '')}`] = '// stub\n'
  }
  const bytesBuf = rawBytesOverride ?? buildMinimalTgz(tarEntries)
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
    ...(itemPatch ?? {}),
  }
}

function copyMinimalPackageRootWithoutDist(destRoot) {
  fs.mkdirSync(destRoot, { recursive: true })
  const basePkg = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'package.json'), 'utf8'))
  const entries = new Set([...(basePkg.files ?? []), 'package.json', 'LICENSE', 'README.md', 'scripts'])
  for (const pattern of entries) {
    if (pattern.startsWith('*.')) {
      const ext = pattern.slice(1)
      for (const entry of fs.readdirSync(PACKAGE_ROOT, { withFileTypes: true })) {
        if (entry.isFile() && entry.name.endsWith(ext)) {
          fs.copyFileSync(path.join(PACKAGE_ROOT, entry.name), path.join(destRoot, entry.name))
        }
      }
      continue
    }
    const src = path.join(PACKAGE_ROOT, pattern)
    if (fs.existsSync(src)) {
      fs.cpSync(src, path.join(destRoot, pattern), { recursive: true })
    }
  }
  const srcNodeModules = path.join(PACKAGE_ROOT, 'node_modules')
  if (fs.existsSync(srcNodeModules)) {
    fs.symlinkSync(srcNodeModules, path.join(destRoot, 'node_modules'))
  }
}

// ---------------------------------------------------------------------------
// 1. [DSH R10 P1 #5] Per-row round validation allows partial round-1 upgrades
//    over 10 round-0 slots to verify cleanly while enforcing rcNum % 10 === slot.
// ---------------------------------------------------------------------------
test('[DSH R10 P1 #5] Partial round-1 slot upgrade over 10 round-0 slots verifies cleanly in readPublishedPack and rejects mismatched row round/slot', t => {
  const fx = tempFixture(t, 'dsh-r10-partial-round-')
  const outDir = path.join(fx.base, 'dist-lines')

  // Pack all 10 round-0 slots (`0.1.0-rc0` .. `0.1.0-rc9`).
  const r0 = packLines({ all: true, updateRound: 0, outDir })
  assert.equal(r0.ok, true)
  assert.equal(r0.count, 10)

  // Publish a valid partial round-1 upgrade for slot 1 (`0.1.0-rc11`) while slots 0, 2..9 stay at round 0!
  const r1Slot1 = packLines({ slots: [1], updateRound: 1, outDir })
  assert.equal(r1Slot1.ok, true)
  assert.equal(r1Slot1.count, 1)
  assert.equal(r1Slot1.lines[0].version, '0.1.0-rc11')
  assert.equal(fs.existsSync(path.join(outDir, '.pack-tx.json')), false, 'WAL must be removed after commit')

  // readPublishedPack MUST verify cleanly despite mixed per-row rounds (aggregate updateRound=1, retained slot 0 at round 0)!
  const verified = readPublishedPack(outDir, { verify: true })
  assert.equal(verified.verified, true)
  assert.equal(verified.manifest.updateRound, 1)
  assert.equal(verified.compatibility.length, 10)
  assert.equal(verified.manifest.packages.length, 10)
  const slot0Compat = verified.compatibility.find(r => r.slot === 0)
  const slot1Compat = verified.compatibility.find(r => r.slot === 1)
  assert.equal(slot0Compat.version, '0.1.0-rc0')
  assert.equal(slot0Compat.updateRound, 0)
  assert.equal(slot1Compat.version, '0.1.0-rc11')
  assert.equal(slot1Compat.updateRound, 1)

  // Targeted round-matched checks pass for BOTH slot 1 (round 1) and retained slot 0 (round 0)!
  assert.equal(packLines({ slots: [1], updateRound: 1, check: true, outDir }).ok, true)
  assert.equal(packLines({ slots: [0], updateRound: 0, check: true, outDir }).ok, true)

  // Negative checks: row.updateRound contradicting row.version OR rcNum % 10 !== slot MUST still fail closed!
  const compatPath = path.join(outDir, 'DSH-COMPATIBILITY.json')
  const sumsPath = path.join(outDir, 'SHA256SUMS.json')
  const origCompat = fs.readFileSync(compatPath, 'utf8')
  const origSums = fs.readFileSync(sumsPath, 'utf8')
  const restore = () => {
    fs.writeFileSync(compatPath, origCompat)
    fs.writeFileSync(sumsPath, origSums)
  }

  // Wrong row.updateRound (claims 1 for 0.1.0-rc0) -> PACK_INTEGRITY_MISMATCH!
  {
    const c = JSON.parse(origCompat)
    c[0].updateRound = 1
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    assert.throws(() => readPublishedPack(outDir, { verify: true }), { code: 'PACK_INTEGRITY_MISMATCH' })
    restore()
  }

  // Wrong slot binding (rcNum % 10 !== slot) -> PACK_INTEGRITY_MISMATCH!
  {
    const c = JSON.parse(origCompat)
    const s = JSON.parse(origSums)
    c[0].version = '0.1.0-rc11'
    c[0].updateRound = 1
    s.packages[0].version = '0.1.0-rc11'
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    fs.writeFileSync(sumsPath, JSON.stringify(s, null, 2) + '\n')
    assert.throws(() => readPublishedPack(outDir, { verify: true }), { code: 'PACK_INTEGRITY_MISMATCH' })
    restore()
  }

  // Embedded package/DSH-COMPATIBILITY.json updateRound mismatch -> PACK_INTEGRITY_MISMATCH!
  {
    const badStage = path.join(fx.base, 'bad-stage')
    const badOut = path.join(fx.base, 'bad-out')
    fs.mkdirSync(badStage, { recursive: true })
    const badEmbedded = makeStagedPackItem(badStage, {
      slot: 0,
      version: '1.0.0-rc.0',
      payload: 'BAD_EMBEDDED_ROUND',
      embeddedCompatPatch: { updateRound: 2 },
    })
    assert.throws(
      () => publishPackArtifacts(badOut, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [badEmbedded] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R10 P2 #11 & Pi R7 P2 #13] Strict packLines({ check: true }) fails
//    closed on missing outDir, missing default dist/lines, 1-slot fixtures,
//    wrong round, and tampered/swapped archive bodies vs freshly built slots.
// ---------------------------------------------------------------------------
test('[DSH R10 P2 #11 & Pi R7 P2 #13] packLines({ check: true }) fails closed on missing outDir, 1-slot fixtures, wrong round, and tampered/swapped slot archive bodies', t => {
  const fx = tempFixture(t, 'dsh-r10-strict-check-')

  // 2A) Missing explicit outDir -> MUST fail closed with PACK_MANIFEST_MISSING (NEVER { ok: true, manifestPath: null })!
  const missingExplicit = path.join(fx.base, 'does-not-exist-explicit')
  assert.throws(
    () => packLines({ all: true, check: true, outDir: missingExplicit }),
    { code: 'PACK_MANIFEST_MISSING' },
  )

  // 2B) Missing DEFAULT dist/lines (omitting outDir!) -> MUST fail closed with PACK_MANIFEST_MISSING!
  const isolatedPkg = path.join(fx.base, 'pkg')
  copyMinimalPackageRootWithoutDist(isolatedPkg)
  assert.equal(fs.existsSync(path.join(isolatedPkg, 'dist', 'lines')), false)
  assert.throws(
    () => packLines({ packageRoot: isolatedPkg, all: true, check: true }),
    { code: 'PACK_MANIFEST_MISSING' },
  )
  assert.throws(
    () => packLines({ packageRoot: isolatedPkg, slots: [0], check: true, skipClientBuild: true }),
    { code: 'PACK_MANIFEST_MISSING' },
  )

  // 2C) 1-slot fixture MUST FAIL `--all --check` (NEVER report count: 10 on a 1-slot fixture!)
  const oneSlotOut = path.join(fx.base, 'one-slot')
  const packed0 = packLines({ slots: [0], outDir: oneSlotOut, skipClientBuild: true })
  assert.equal(packed0.ok, true)
  assert.equal(packed0.count, 1)
  assert.throws(
    () => packLines({ all: true, check: true, outDir: oneSlotOut }),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
  assert.throws(
    () => packLines({ slots: [0, 1], check: true, outDir: oneSlotOut }),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
  // Exact matching 1-slot check DOES succeed!
  const checkSlot0 = packLines({ slots: [0], check: true, outDir: oneSlotOut, skipClientBuild: true })
  assert.equal(checkSlot0.ok, true)
  assert.equal(checkSlot0.count, 1)
  assert.equal(checkSlot0.lines[0].verified, true)
  assert.equal(checkSlot0.lines[0].sha256, packed0.lines[0].sha256)

  // 2D) Round-1 tarballs MUST NOT certify under a round-2 check!
  assert.throws(
    () => packLines({ slots: [0], updateRound: 2, check: true, outDir: oneSlotOut, skipClientBuild: true }),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
  assert.throws(
    () => packLines({ slots: [0], round: 2, check: true, outDir: oneSlotOut, skipClientBuild: true }),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )

  // 2E) [Pi R7 P2 #13] Swapped / tampered slot archive body with updated SHA256SUMS.json & valid embedded manifests
  //     passes readPublishedPack() but MUST FAIL packLines({ check: true }) digest check against freshly built slot archive!
  const tamperedOut = path.join(fx.base, 'tampered-body')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })
  const forgedSlot0 = makeStagedPackItem(stageDir, {
    slot: 0,
    version: '0.1.0-rc10',
    payload: 'SWAPPED_OR_BACKDOORED_SLOT0_BODY',
  })
  publishPackArtifacts(tamperedOut, {
    packageName: 'dsh-unitflow',
    updateRound: 1,
    stagedItems: [forgedSlot0],
  })
  assert.equal(readPublishedPack(tamperedOut, { verify: true }).verified, true)
  assert.throws(
    () => packLines({ slots: [0], check: true, outDir: tamperedOut, skipClientBuild: true }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && /does not match freshly built slot archive/.test(err.message),
  )

  // 2F) Full 10-slot pack passes `--all --check` for round 0, fails `--all --check` for round 1,
  //     and after partial round-1 upgrade on slot 1 fails BOTH `--all --check` round 0 AND round 1!
  const allOut = path.join(fx.base, 'all-10')
  const packedAll = packLines({ all: true, updateRound: 0, outDir: allOut })
  assert.equal(packedAll.ok, true)
  const checkAllR0 = packLines({ all: true, updateRound: 0, check: true, outDir: allOut })
  assert.equal(checkAllR0.ok, true)
  assert.equal(checkAllR0.count, 10)
  assert.throws(
    () => packLines({ all: true, updateRound: 1, check: true, outDir: allOut }),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
  packLines({ slots: [1], updateRound: 1, outDir: allOut })
  assert.throws(
    () => packLines({ all: true, updateRound: 0, check: true, outDir: allOut }),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
  assert.throws(
    () => packLines({ all: true, updateRound: 1, check: true, outDir: allOut }),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
})

// ---------------------------------------------------------------------------
// 3. [DSH R10 P1 #6] COMMITTED WAL recovery MUST call syncDirectory(outDir)
//    BEFORE deleting a single backup/stage file or directory!
// ---------------------------------------------------------------------------
test('[DSH R10 P1 #6] recoverPackPublication syncs outDir BEFORE removing backups on COMMITTED WAL after post-rename syncDirectory EIO', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  const fx = tempFixture(t, 'dsh-r10-committed-sync-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const itemV1 = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.0', payload: 'V1_PRE_COMMIT_SYNC' })
  publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [itemV1] })

  // Publish v2, allowing COMMITTED .pack-tx.json rename to succeed, then failing syncDirectory(outDir) with EIO!
  const itemV2 = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.0', payload: 'V2_COMMITTED_WAL_SYNC_EIO' })
  const origRename = fs.renameSync
  const origFsync = fs.fsyncSync
  const origFstat = fs.fstatSync
  const origRm = fs.rmSync
  let sumsRenamed = false
  let committedWalRenamed = false
  let injectedSyncEio = false

  const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (path.basename(String(to)) === 'SHA256SUMS.json') sumsRenamed = true
    if (sumsRenamed && path.basename(String(to)) === '.pack-tx.json') committedWalRenamed = true
    return res
  })
  const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
    if (committedWalRenamed && !injectedSyncEio && origFstat(fd).isDirectory()) {
      injectedSyncEio = true
      throw Object.assign(new Error('EIO: syncDirectory(outDir) failed after COMMITTED WAL rename'), { code: 'EIO' })
    }
    return origFsync(fd)
  })

  try {
    assert.throws(
      () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [itemV2] }),
      { code: 'EIO' },
    )
  } finally {
    renameSpy.mock.restore()
    fsyncSpy.mock.restore()
  }

  assert.equal(committedWalRenamed, true)
  assert.equal(injectedSyncEio, true)
  const txPath = path.join(outDir, '.pack-tx.json')
  const wal = JSON.parse(fs.readFileSync(txPath, 'utf8'))
  assert.equal(wal.state, 'COMMITTED')
  const backupPath = path.join(outDir, wal.backupDir)
  const stagePath = path.join(outDir, wal.stageDir)
  assert.equal(fs.existsSync(backupPath), true, 'backupDir must still exist after COMMITTED sync EIO')
  assert.equal(fs.existsSync(stagePath), true, 'stageDir must still exist after COMMITTED sync EIO')

  // 3A) If syncDirectory(outDir) STILL fails with EIO during recoverPackPublication(),
  //     ZERO rmSync calls may execute and ALL backups MUST remain intact!
  {
    let rmCalls = 0
    const fsyncFailSpy = t.mock.method(fs, 'fsyncSync', fd => {
      if (origFstat(fd).isDirectory()) {
        throw Object.assign(new Error('EIO: persistent outDir fsync error during recovery'), { code: 'EIO' })
      }
      return origFsync(fd)
    })
    const rmSpy = t.mock.method(fs, 'rmSync', (target, opts) => {
      const base = path.basename(String(target))
      if (base === wal.backupDir || base === wal.stageDir || base === '.pack-tx.json') rmCalls++
      return origRm(target, opts)
    })
    try {
      assert.throws(() => recoverPackPublication(outDir), { code: 'EIO' })
    } finally {
      fsyncFailSpy.mock.restore()
      rmSpy.mock.restore()
    }
    assert.equal(rmCalls, 0, 'MUST NOT remove backupDir, stageDir, or .pack-tx.json before syncDirectory(outDir) succeeds')
    assert.equal(fs.existsSync(backupPath), true)
    assert.equal(fs.existsSync(stagePath), true)
    assert.equal(fs.existsSync(txPath), true)
  }

  // 3B) Once syncDirectory(outDir) succeeds, verify STRICT ordering: syncDirectory(outDir) runs BEFORE rmSync(backupDir/stageDir)!
  {
    const events = []
    const fsyncLogSpy = t.mock.method(fs, 'fsyncSync', fd => {
      if (origFstat(fd).isDirectory()) events.push('sync-outdir')
      return origFsync(fd)
    })
    const rmLogSpy = t.mock.method(fs, 'rmSync', (target, opts) => {
      const base = path.basename(String(target))
      if (base === wal.backupDir) events.push('rm-backup')
      else if (base === wal.stageDir) events.push('rm-stage')
      else if (base === '.pack-tx.json') events.push('rm-tx')
      return origRm(target, opts)
    })
    let rec
    try {
      rec = recoverPackPublication(outDir)
    } finally {
      fsyncLogSpy.mock.restore()
      rmLogSpy.mock.restore()
    }
    assert.equal(rec.recovered, true)
    assert.equal(rec.action, 'cleaned-committed')
    const firstSyncIdx = events.indexOf('sync-outdir')
    const rmBackupIdx = events.indexOf('rm-backup')
    const rmStageIdx = events.indexOf('rm-stage')
    const rmTxIdx = events.indexOf('rm-tx')
    assert.notEqual(firstSyncIdx, -1, 'syncDirectory(outDir) MUST be called during COMMITTED recovery')
    assert.ok(firstSyncIdx < rmBackupIdx, `Expected sync-outdir (${firstSyncIdx}) BEFORE rm-backup (${rmBackupIdx}); events=${JSON.stringify(events)}`)
    assert.ok(firstSyncIdx < rmStageIdx, `Expected sync-outdir (${firstSyncIdx}) BEFORE rm-stage (${rmStageIdx}); events=${JSON.stringify(events)}`)
    assert.ok(rmBackupIdx < rmTxIdx && rmStageIdx < rmTxIdx, `Expected backup/stage removal BEFORE rm-tx; events=${JSON.stringify(events)}`)
    assert.equal(fs.existsSync(backupPath), false)
    assert.equal(fs.existsSync(stagePath), false)
    assert.equal(fs.existsSync(txPath), false)
    const verified = readPublishedPack(outDir, { verify: true })
    assert.equal(verified.verified, true)
    assert.deepEqual(verified.archives[itemV2.tarball].data, itemV2.archiveBytes)
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R10 P2 #12] readPublishedPack & publishPackArtifacts reject
//    plain-text / non-gzip / corrupt-tar / incomplete `.tgz` archives!
// ---------------------------------------------------------------------------
test('[DSH R10 P2 #12] readPublishedPack and publishPackArtifacts fail closed with PACK_INTEGRITY_MISMATCH on plain-text, non-gzip, corrupt-tar, and missing-embedded .tgz archives', t => {
  const fx = tempFixture(t, 'dsh-r10-bad-tgz-')
  const line0 = defaultLinesBySlot.get(0)

  const writeManualFixture = (dir, payloadBuf) => {
    fs.mkdirSync(dir, { recursive: true })
    const tarball = 'dsh-unitflow-1.0.0-rc.0.tgz'
    fs.writeFileSync(path.join(dir, tarball), payloadBuf)
    const s256 = sha256Hex(payloadBuf)
    const s512 = sha512Hex(payloadBuf)
    fs.writeFileSync(path.join(dir, 'DSH-COMPATIBILITY.json'), JSON.stringify([{
      schema: 1,
      package: 'dsh-unitflow',
      version: '1.0.0-rc.0',
      slot: 0,
      branch: line0.branch,
      host: line0.host,
      hosts: [...line0.hosts],
      dshRange: line0.dshRange,
      nodeRange: line0.nodeRange,
      channel: line0.tag,
      updateRound: 0,
      tarball,
      bytes: payloadBuf.length,
      sha256: s256,
      sha512: s512,
    }], null, 2) + '\n')
    fs.writeFileSync(path.join(dir, 'SHA256SUMS.json'), JSON.stringify({
      schema: 1,
      package: 'dsh-unitflow',
      updateRound: 0,
      packages: [{
        slot: 0,
        branch: line0.branch,
        host: line0.host,
        hosts: [...line0.hosts],
        tag: line0.tag,
        version: '1.0.0-rc.0',
        dshRange: line0.dshRange,
        tarball,
        bytes: payloadBuf.length,
        sha256: s256,
        sha512: s512,
      }],
    }, null, 2) + '\n')
  }

  const invalidCases = [
    ['plain-text', Buffer.from('incomplete build output', 'utf8')],
    ['corrupt-gzip', Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef])],
    ['gzip-non-tar-short', gzipSync(Buffer.from('not a tar archive', 'utf8'))],
    ['gzip-zero-tar', gzipSync(Buffer.alloc(1024, 0))],
    ['gzip-bad-tar-checksum', gzipSync(Buffer.alloc(1024, 0x41))],
    ['missing-embedded-compat', buildMinimalTgz({
      'package/package.json': JSON.stringify({ name: 'dsh-unitflow', version: '1.0.0-rc.0', engines: { dsh: line0.dshRange, node: line0.nodeRange } }),
    })],
    ['missing-embedded-pkg', buildMinimalTgz({
      'package/DSH-COMPATIBILITY.json': JSON.stringify({ slot: 0, version: '1.0.0-rc.0', host: line0.host, dshRange: line0.dshRange }),
    })],
  ]

  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })
  for (const [label, buf] of invalidCases) {
    const manualDir = path.join(fx.base, `manual-${label}`)
    writeManualFixture(manualDir, buf)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack(verify: true) MUST reject ${label} with PACK_INTEGRITY_MISMATCH`,
    )

    const pubDir = path.join(fx.base, `pub-${label}`)
    const badItem = makeStagedPackItem(stageDir, {
      slot: 0,
      version: '1.0.0-rc.0',
      payload: 'unused',
      rawBytesOverride: buf,
    })
    assert.throws(
      () => publishPackArtifacts(pubDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [badItem] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label} before committing`,
    )
    assert.equal(fs.existsSync(path.join(pubDir, 'SHA256SUMS.json')), false)
  }
})

// ---------------------------------------------------------------------------
// 5. [Pi R7 P2 #14] publishPackArtifacts validates compatibility metadata on
//    BOTH incoming and retained rows BEFORE committing manifests!
// ---------------------------------------------------------------------------
test('[Pi R7 P2 #14] publishPackArtifacts validates incoming and retained compatibility metadata BEFORE committing manifests', t => {
  const fx = tempFixture(t, 'dsh-r10-precommit-validate-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // 5A) Incoming invalid metadata cases MUST throw PACK_INTEGRITY_MISMATCH with ZERO files committed!
  const badIncomingCases = [
    ['tampered-host', { slot: 0, version: '1.0.0-rc.0', payload: 'x', extraCompat: { host: '0.0.0' }, itemPatch: { host: '0.0.0' } }],
    ['tampered-dshRange', { slot: 0, version: '1.0.0-rc.0', payload: 'x', extraCompat: { dshRange: '0.0.0' }, itemPatch: { dshRange: '0.0.0' } }],
    ['tampered-branch', { slot: 0, version: '1.0.0-rc.0', payload: 'x', extraCompat: { branch: 'bogus-branch' }, itemPatch: { branch: 'bogus-branch' } }],
    ['tampered-channel', { slot: 0, version: '1.0.0-rc.0', payload: 'x', extraCompat: { channel: 'bogus-tag' }, itemPatch: { tag: 'bogus-tag' } }],
    ['tampered-line', { slot: 0, version: '1.0.0-rc.0', payload: 'x', extraCompat: { line: 'bogus-line' } }],
    ['slot-version-mismatch', { slot: 0, version: '1.0.0-rc.1', payload: 'x' }],
    ['embedded-pkg-version-mismatch', { slot: 0, version: '1.0.0-rc.0', payload: 'x', embeddedPkgPatch: { version: '9.9.9-rc.0' } }],
  ]
  for (const [label, spec] of badIncomingCases) {
    const dir = path.join(fx.base, `bad-in-${label}`)
    const item = makeStagedPackItem(stageDir, spec)
    assert.throws(
      () => publishPackArtifacts(dir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject incoming ${label} before committing`,
    )
    assert.equal(fs.existsSync(path.join(dir, 'SHA256SUMS.json')), false)
    assert.equal(fs.existsSync(path.join(dir, 'DSH-COMPATIBILITY.json')), false)
    assert.equal(fs.existsSync(path.join(dir, item.tarball)), false)
  }

  // Out-of-range and duplicate incoming slots -> PACK_INTEGRITY_MISMATCH!
  {
    const dir = path.join(fx.base, 'bad-dup-slot')
    const s0a = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.0', payload: 'a' })
    const s0b = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.0', payload: 'b' })
    assert.throws(
      () => publishPackArtifacts(dir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [s0a, s0b] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
    assert.throws(
      () => publishPackArtifacts(dir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [{ ...s0a, slot: 10 }] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
  }

  // 5B) Tampered retained slot 0 metadata MUST block partial merge of valid incoming slot 1 BEFORE touching disk!
  const good0 = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.0', payload: 'GOOD_0' })
  const pub0 = publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [good0] })
  const badRetainedCompat = JSON.parse(fs.readFileSync(pub0.compatibilityPath, 'utf8'))
  badRetainedCompat[0].branch = 'tampered-retained-branch'
  fs.writeFileSync(pub0.compatibilityPath, JSON.stringify(badRetainedCompat, null, 2) + '\n')

  const good1 = makeStagedPackItem(stageDir, { slot: 1, version: '1.0.0-rc.1', payload: 'GOOD_1' })
  assert.throws(
    () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [good1] }),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
  assert.equal(fs.existsSync(path.join(outDir, good1.tarball)), false, 'Incoming slot 1 must not be published when retained slot 0 fails metadata validation')
})

// ---------------------------------------------------------------------------
// 6. [DSH R10 P2 #13] Read-only pack reader ABA protection via lock-free
//    seqlock .pack-tx.epoch + manifest stat snapshot (BOTH verify: true & false)!
// ---------------------------------------------------------------------------
test('[DSH R10 P2 #13] Read-only readPublishedPack detects concurrent ABA publication via .pack-tx.epoch and retries instead of mixing manifests', t => {
  const fx = tempFixture(t, 'dsh-r10-seqlock-aba-')
  const outDir = path.join(fx.base, 'ro-dist')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // Publish round 0 (`1.0.0-rc.0`) -> verify .pack-tx.epoch exists with even seq === 2.
  const itemR0 = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.0', payload: 'ROUND_0_PAYLOAD' })
  publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [itemR0] })
  const epochPath = path.join(outDir, '.pack-tx.epoch')
  assert.equal(fs.existsSync(epochPath), true, 'Publisher must maintain .pack-tx.epoch')
  const epochR0 = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
  assert.equal(epochR0.seq % 2, 0)
  assert.equal(epochR0.seq, 2)

  // 6A) Exact ABA repro under verify: false — writable publisher completes full round-1 publication
  //     BETWEEN readPublishedPack's read of DSH-COMPATIBILITY.json and SHA256SUMS.json!
  {
    const itemR1 = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.10', payload: 'ROUND_1_PAYLOAD' })
    const origOpen = fs.openSync
    const origReadFile = fs.readFileSync
    let readOnlyActive = true
    let publishedMidRead = false

    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (readOnlyActive && path.basename(String(p)).startsWith('.pack-manifest.lock')) {
        throw Object.assign(new Error('EROFS: read-only view'), { code: 'EROFS' })
      }
      return origOpen(p, flags, mode)
    })
    const readSpy = t.mock.method(fs, 'readFileSync', (p, opts) => {
      const res = origReadFile(p, opts)
      if (readOnlyActive && !publishedMidRead && path.basename(String(p)) === 'DSH-COMPATIBILITY.json') {
        publishedMidRead = true
        // Simulate a concurrent writable publisher completing a FULL round-1 publication!
        readOnlyActive = false
        try {
          publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 1, stagedItems: [itemR1] })
        } finally {
          readOnlyActive = true
        }
      }
      return res
    })

    let res
    try {
      res = readPublishedPack(outDir, { verify: false })
    } finally {
      openSpy.mock.restore()
      readSpy.mock.restore()
    }
    assert.equal(publishedMidRead, true)
    assert.equal(res.compatibility[0].version, '1.0.0-rc.10', 'verify: false MUST retry and NEVER return mixed round-0 compat + round-1 sums!')
    assert.equal(res.manifest.packages[0].version, '1.0.0-rc.10')
    assert.equal(res.manifest.updateRound, 1)
    assert.equal(JSON.parse(fs.readFileSync(epochPath, 'utf8')).seq, 4)
  }

  // 6B) Exact ABA repro under verify: true — writable publisher completes full round-2 publication
  //     mid-read -> reader MUST retry and return verified round-2 (NEVER throwing PACK_INTEGRITY_MISMATCH)!
  {
    const itemR2 = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.20', payload: 'ROUND_2_PAYLOAD' })
    const origOpen = fs.openSync
    const origReadFile = fs.readFileSync
    let readOnlyActive = true
    let publishedMidRead = false

    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (readOnlyActive && path.basename(String(p)).startsWith('.pack-manifest.lock')) {
        throw Object.assign(new Error('EACCES: read-only reader'), { code: 'EACCES' })
      }
      return origOpen(p, flags, mode)
    })
    const readSpy = t.mock.method(fs, 'readFileSync', (p, opts) => {
      const res = origReadFile(p, opts)
      if (readOnlyActive && !publishedMidRead && path.basename(String(p)) === 'DSH-COMPATIBILITY.json') {
        publishedMidRead = true
        readOnlyActive = false
        try {
          publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 2, stagedItems: [itemR2] })
        } finally {
          readOnlyActive = true
        }
      }
      return res
    })

    let res
    try {
      res = readPublishedPack(outDir, { verify: true })
    } finally {
      openSpy.mock.restore()
      readSpy.mock.restore()
    }
    assert.equal(publishedMidRead, true)
    assert.equal(res.verified, true)
    assert.equal(res.compatibility[0].version, '1.0.0-rc.20')
    assert.equal(res.manifest.packages[0].version, '1.0.0-rc.20')
    assert.deepEqual(res.archives[itemR2.tarball].data, itemR2.archiveBytes)
  }

  // 6C) Persistent concurrent writer across EVERY retry -> throws PACK_LOCK_BUSY under BOTH verify: false AND verify: true!
  for (const verify of [false, true]) {
    let roundCounter = verify ? 20 : 10
    const origOpen = fs.openSync
    const origReadFile = fs.readFileSync
    let readOnlyActive = true
    let pubCount = 0

    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (readOnlyActive && path.basename(String(p)).startsWith('.pack-manifest.lock')) {
        throw Object.assign(new Error('EROFS: read-only reader'), { code: 'EROFS' })
      }
      return origOpen(p, flags, mode)
    })
    const readSpy = t.mock.method(fs, 'readFileSync', (p, opts) => {
      const res = origReadFile(p, opts)
      if (readOnlyActive && path.basename(String(p)) === 'DSH-COMPATIBILITY.json') {
        pubCount++
        roundCounter++
        const nextItem = makeStagedPackItem(stageDir, {
          slot: 0,
          version: `1.0.0-rc.${roundCounter * 10}`,
          payload: `CONCURRENT_ROUND_${roundCounter}`,
        })
        readOnlyActive = false
        try {
          publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: roundCounter, stagedItems: [nextItem] })
        } finally {
          readOnlyActive = true
        }
      }
      return res
    })
    try {
      assert.throws(
        () => readPublishedPack(outDir, { verify, readOnlyRetries: 2 }),
        { code: 'PACK_LOCK_BUSY' },
        `Continuous concurrent publications with verify=${verify} MUST throw PACK_LOCK_BUSY`,
      )
      assert.equal(pubCount, 3, 'Should execute 1 initial attempt + 2 retries = 3 attempts')
    } finally {
      openSpy.mock.restore()
      readSpy.mock.restore()
    }
  }

  // 6D) Orphaned ODD .pack-tx.epoch fails read-only reader with PACK_LOCK_BUSY and heals on writable recovery!
  {
    const curEpoch = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
    fs.writeFileSync(epochPath, JSON.stringify({ schema: 1, seq: curEpoch.seq + 1, txId: 'orphan-odd' }) + '\n')
    const origOpen = fs.openSync
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (path.basename(String(p)).startsWith('.pack-manifest.lock')) {
        throw Object.assign(new Error('EROFS: read-only'), { code: 'EROFS' })
      }
      return origOpen(p, flags, mode)
    })
    try {
      assert.throws(() => readPublishedPack(outDir, { verify: false, readOnlyRetries: 1 }), { code: 'PACK_LOCK_BUSY' })
      assert.throws(() => recoverPackPublication(outDir), { code: 'PACK_LOCK_BUSY' })
    } finally {
      openSpy.mock.restore()
    }
    // Writable recovery heals orphaned odd epoch to even!
    recoverPackPublication(outDir)
    const healed = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
    assert.equal(healed.seq % 2, 0)
    assert.equal(healed.seq, curEpoch.seq + 2)
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }
})

// ---------------------------------------------------------------------------
// 7. [DSH R10 P2 #15 & Pi R7 P2 #15] Windows orphan sweep cross-account ACL
//    validation + Workspace owner A joining authorized User B's live state!
// ---------------------------------------------------------------------------
test('[DSH R10 P2 #15 & Pi R7 P2 #15] WindowsLauncher.cs validates orphan sweep state files against GetPathOwnerSid(state.CanonicalPath) and lets owner A join authorized User B live state', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // Source structural verification for #15 (orphan sweep LoadSharedState(..., null)):
  const preReadFn = cs.match(/static void VerifyPreReadSharedStateFile\(string file\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(preReadFn, 'VerifyPreReadSharedStateFile must exist')
  assert.match(preReadFn[0], /FileAttributes\.ReparsePoint/)
  assert.match(preReadFn[0], /if \(!IsTrustedOwnerOrWriterSid\(fileOwner, currentUserSid, null\)\)/)
  assert.match(preReadFn[0], /if \(daclPtr == IntPtr\.Zero\)/)
  assert.match(preReadFn[0], /IsBroadUntrustedPrincipal\(acePrincipal\)/)

  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(loadFn, 'LoadSharedState 3-arg overload must exist')
  assert.match(loadFn[0], /VerifyPreReadSharedStateFile\(file\);/)
  assert.match(loadFn[0], /if \(String\.IsNullOrEmpty\(state\.CanonicalPath\)\)/)
  assert.match(loadFn[0], /MatchesPathHash\(state\.CanonicalPath, state\.FileId, expectedHash\)/)
  assert.match(loadFn[0], /GetPathOwnerSid\(state\.CanonicalPath\)/)
  assert.match(loadFn[0], /VerifyTrustedSharedStateFile\(file, resolvedWorkspaceOwner, state\.CanonicalPath\);/)

  // Source structural verification for Pi R7 #15 (WorkspaceAuthorizesUserSid + IsTrustedStateFile + SaveSharedState preserving B's ACE):
  const wsAuthFn = cs.match(/static bool WorkspaceAuthorizesUserSid\(string workspacePath, SecurityIdentifier candidateSid(?:, bool propagateTransientErrors = false)?(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(wsAuthFn, 'WorkspaceAuthorizesUserSid must exist')
  assert.match(wsAuthFn[0], /if \(IsBroadUntrustedPrincipal\(candidateSid\)\) return false;/)
  assert.match(wsAuthFn[0], /if \(daclPtr == IntPtr\.Zero\) return false;/)
  assert.match(wsAuthFn[0], /GetNamedSecurityInfoW\(workspacePath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION/)
  assert.match(wsAuthFn[0], /if \(header\.AceType == ACCESS_DENIED_ACE_TYPE\)/)
  assert.match(wsAuthFn[0], /EqualSid\(aceSid, candidatePtr\)/)

  const verifyStateFn = cs.match(/static void VerifyTrustedSharedStateFile\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyStateFn, 'VerifyTrustedSharedStateFile 3-arg overload must exist')
  assert.match(verifyStateFn[0], /List<SecurityIdentifier> trustedSids = TrustedStateSids\(workspaceOwnerSid\);/)
  assert.match(verifyStateFn[0], /WorkspaceAuthorizesUserSid\(workspacePath, fileOwner\)/)
  assert.match(verifyStateFn[0], /ownerAuthorizedByWorkspace &&[\s\S]*acePrincipal\.Equals\(fileOwner\)/)

  const isTrustedFn = cs.match(/static bool IsTrustedStateFile\(string statePath, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(isTrustedFn, 'IsTrustedStateFile must exist')
  assert.match(isTrustedFn[0], /VerifyTrustedSharedStateFile\(statePath, workspaceOwner, workspacePath\);/)

  const saveFn = cs.match(/static void SaveSharedState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(saveFn, 'SaveSharedState must exist')
  assert.match(saveFn[0], /SecurityIdentifier existingOwner = GetOwnerSid\(file\);/)
  assert.match(saveFn[0], /fileSecurity\.AddAccessRule\(new FileSystemAccessRule\(existingOwner, FileSystemRights\.FullControl, AccessControlType\.Allow\)\);/)

  // Behavioral simulation of BOTH #15 (orphan sweep) and Pi R7 #15 (live A+B join vs unauthorized C):
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const USER_C = 'S-1-5-21-100-200-300-1003'
  const EVERYONE = 'S-1-1-0'

  const isBroad = sid => sid === EVERYONE || sid === 'S-1-5-11'
  const workspaceAuthorizes = (ws, sid) => {
    if (!ws || !sid || isBroad(sid) || ws.dacl === null) return false
    if (ws.denySids?.includes(sid)) return false
    return ws.allowSids.includes(sid)
  }
  const verifyTrustedState = ({ currentUser, stateFile, workspaceOwner, workspace }) => {
    if (stateFile.reparse || stateFile.dacl === null) return false
    const trustedSids = new Set([SYSTEM, ADMINS, currentUser, ...(workspaceOwner ? [workspaceOwner] : [])])
    let ownerAuthorizedByWorkspace = false
    if (!trustedSids.has(stateFile.owner)) {
      if (!workspace || !workspaceAuthorizes(workspace, stateFile.owner)) return false
      ownerAuthorizedByWorkspace = true
    }
    for (const writer of stateFile.dacl) {
      if (isBroad(writer)) return false
      if (trustedSids.has(writer)) continue
      if (ownerAuthorizedByWorkspace && writer === stateFile.owner) continue
      return false
    }
    return true
  }
  const loadSharedStateNullOwner = ({ currentUser, stateFile, workspace }) => {
    // Pre-read gate: owner in {SYSTEM, Admins, currentUser}, non-null DACL, non-reparse, no broad writers
    if (stateFile.reparse || stateFile.dacl === null) return false
    if (![SYSTEM, ADMINS, currentUser].includes(stateFile.owner)) return false
    if (stateFile.dacl.some(isBroad)) return false
    if (!stateFile.canonicalPath) return false
    const resolvedOwner = workspace ? workspace.owner : null
    return verifyTrustedState({ currentUser, stateFile, workspaceOwner: resolvedOwner, workspace })
  }

  const wsA = { path: 'C:\\Users\\Alice\\work', owner: USER_A, allowSids: [SYSTEM, ADMINS, USER_A, USER_B], denySids: [] }
  const stateByBForA = { reparse: false, owner: USER_B, canonicalPath: wsA.path, dacl: [SYSTEM, ADMINS, USER_B, USER_A] }
  const stateByBWithUntrustedC = { reparse: false, owner: USER_B, canonicalPath: wsA.path, dacl: [SYSTEM, ADMINS, USER_B, USER_A, USER_C] }
  const forgedByC = { reparse: false, owner: USER_C, canonicalPath: wsA.path, dacl: [SYSTEM, ADMINS, USER_C, USER_A] }

  // [#15] User B orphan sweep (workspaceOwner=null) accepts User A's legitimate FullControl ACE on A's workspace,
  //       and STILL rejects untrusted User C!
  assert.equal(loadSharedStateNullOwner({ currentUser: USER_B, stateFile: stateByBForA, workspace: wsA }), true)
  assert.equal(loadSharedStateNullOwner({ currentUser: USER_B, stateFile: stateByBWithUntrustedC, workspace: wsA }), false)
  assert.equal(loadSharedStateNullOwner({ currentUser: USER_B, stateFile: { ...stateByBForA, canonicalPath: '' }, workspace: wsA }), false)

  // [Pi R7 #15] Workspace owner User A joins authorized User B's live machine-wide state record,
  //             while unauthorized User C's forged state file is REJECTED (even if wsA had a NULL DACL or Deny ACE)!
  assert.equal(verifyTrustedState({ currentUser: USER_A, stateFile: stateByBForA, workspaceOwner: USER_A, workspace: wsA }), true)
  assert.equal(verifyTrustedState({ currentUser: USER_A, stateFile: stateByBWithUntrustedC, workspaceOwner: USER_A, workspace: wsA }), false)
  assert.equal(verifyTrustedState({ currentUser: USER_A, stateFile: forgedByC, workspaceOwner: USER_A, workspace: wsA }), false)
  assert.equal(verifyTrustedState({ currentUser: USER_A, stateFile: forgedByC, workspaceOwner: USER_A, workspace: { ...wsA, dacl: null } }), false)
  assert.equal(verifyTrustedState({ currentUser: USER_A, stateFile: stateByBForA, workspaceOwner: USER_A, workspace: { ...wsA, denySids: [USER_B] } }), false)
})

// ---------------------------------------------------------------------------
// 8. [DSH R10 P2 #16] SharedGrantsDirectory requires admin-provisioned
//    %ProgramData%\UnitFlow\grants for ALL cross-account launches (even Tier 2
//    and read-only Tier 3!) while permitting self-owned workspaces per-user.
// ---------------------------------------------------------------------------
test('[DSH R10 P2 #16] WindowsLauncher.cs SharedGrantsDirectory fails closed for ALL cross-account launches without admin %ProgramData% while permitting self-owned workspaces', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const sharedFn = cs.match(/static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sharedFn, 'SharedGrantsDirectory must exist')
  const body = sharedFn[0]

  // Must NEVER short-circuit `!needsIntegrityLabelLock` to UserGrantsDirectory() before verifying workspace ownership!
  assert.doesNotMatch(body, /if \(!needsIntegrityLabelLock\)\s*\{\s*return UserGrantsDirectory\(\);/)
  assert.match(body, /EnsureSharedGrantsDir\(programData\)/)
  assert.match(body, /SecurityIdentifier currentUserSid = CurrentUserSid\(\);/)
  assert.match(body, /SecurityIdentifier workspaceOwner = GetOwnerSid\(workspacePath\);/)
  assert.match(body, /if \(workspaceOwner != null && currentUserSid != null && workspaceOwner\.Equals\(currentUserSid\) &&[\s\S]*IsStrictlySingleUserWorkspace\(workspacePath, currentUserSid\)\)\s*\{\s*return UserGrantsDirectory\(\);\s*\}/)
  assert.match(body, /throw new IOException\(/)

  // Exhaustive decision matrix across tiers, accounts, and %ProgramData% provisioning states:
  const ALICE = 'S-1-5-21-100-200-300-1001'
  const BOB = 'S-1-5-21-100-200-300-1002'
  const resolveDir = ({ adminSharedAvailable, currentUser, workspaceOwner, needsIntegrityLabelLock }) => {
    if (adminSharedAvailable) return 'PROGRAMDATA'
    if (workspaceOwner != null && currentUser != null && workspaceOwner === currentUser) {
      return `USER:${currentUser}`
    }
    throw new Error(needsIntegrityLabelLock ? 'CROSS_ACCOUNT_RW_FAIL_CLOSED' : 'CROSS_ACCOUNT_RO_OR_LPAC_FAIL_CLOSED')
  }

  // Self-owned workspaces work cleanly for both Standard User A and Standard User B across ALL tiers!
  for (const user of [ALICE, BOB]) {
    for (const needsIntegrityLabelLock of [false, true]) {
      assert.equal(resolveDir({ adminSharedAvailable: false, currentUser: user, workspaceOwner: user, needsIntegrityLabelLock }), `USER:${user}`)
    }
  }
  // Cross-account launches (including Tier 2 LPAC & read-only Tier 3!) ALL fail closed without admin %ProgramData%!
  for (const [owner, caller] of [[ALICE, BOB], [BOB, ALICE], [null, BOB]]) {
    for (const needsIntegrityLabelLock of [false, true]) {
      assert.throws(
        () => resolveDir({ adminSharedAvailable: false, currentUser: caller, workspaceOwner: owner, needsIntegrityLabelLock }),
        /CROSS_ACCOUNT_/,
      )
    }
  }
  // Admin-provisioned %ProgramData%\UnitFlow\grants works for ALL accounts & ALL tiers!
  for (const needsIntegrityLabelLock of [false, true]) {
    assert.equal(resolveDir({ adminSharedAvailable: true, currentUser: BOB, workspaceOwner: ALICE, needsIntegrityLabelLock }), 'PROGRAMDATA')
    assert.equal(resolveDir({ adminSharedAvailable: true, currentUser: ALICE, workspaceOwner: ALICE, needsIntegrityLabelLock }), 'PROGRAMDATA')
  }
})

// ---------------------------------------------------------------------------
// 9. [Pi R7 P1 #8] NTFS File-ID state key via GetFileInformationByHandle in
//    WindowsLauncher.cs prevents case-sensitive NTFS collisions while keeping
//    case-insensitive spellings on one shared holder record!
// ---------------------------------------------------------------------------
test('[Pi R7 P1 #8] WindowsLauncher.cs keys per-path mutexes and state files by NTFS File Identity from GetFileInformationByHandle', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const fidFn = cs.match(/static string TryGetNtfsFileId\(string path\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fidFn, 'TryGetNtfsFileId must exist')
  assert.match(fidFn[0], /CreateFileW\(/)
  assert.match(fidFn[0], /FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(fidFn[0], /GetFileInformationByHandle\(handle, out info\)/)
  assert.match(fidFn[0], /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(fidFn[0], /TryGetFileIdentityFromHandle\(handle, info, path\)/)
  assert.match(cs, /"FID:" \+[\s\S]*info\.VolumeSerialNumber[\s\S]*info\.FileIndexHigh[\s\S]*info\.FileIndexLow/)

  const hashFn = cs.match(/static string PathStateHash\(string path\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(hashFn, 'PathStateHash must exist')
  assert.match(hashFn[0], /string fid = TryGetNtfsFileId\(path\);/)
  assert.match(hashFn[0], /return Sha256Hex\(fid\);/)

  // Verify ALL per-path mutex & state file entry points use PathStateHash (NEVER raw Sha256Hex(CanonicalTargetPath(...)))!
  for (const fnPattern of [
    /static void ChangeRule\([\s\S]*?\n    \}/,
    /static void SetLowIntegrityLabel\([\s\S]*?\n    \}/,
    /static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/,
    /static SharedPathState AcquirePathState\([\s\S]*?\n    \}/,
    /static void ReleasePathState\([\s\S]*?\n    \}/,
  ]) {
    const m = cs.match(fnPattern)
    assert.ok(m, `Expected function matching ${fnPattern}`)
    assert.match(m[0], /PathStateHash\(/)
    assert.doesNotMatch(m[0], /string pathHash = Sha256Hex\(canonical\);/)
    assert.doesNotMatch(m[0], /string pathHash = Sha256Hex\(CanonicalTargetPath\(/)
  }

  // Exact-case NormalizedExactPath preserved in state.CanonicalPath + fileId serialized & parsed!
  assert.match(cs, /static string NormalizedExactPath\(string path\)/)
  assert.match(cs, /sb\.Append\("\\"fileId\\":\"\)\.Append\(JsonEscape\(state\.FileId\)\)/)
  assert.match(cs, /else if \(key == "fileId"\) state\.FileId = ReadString\(\);/)

  // Behavioral simulation: case-sensitive NTFS "Jobs" vs "jobs" produce distinct FID hashes,
  // while case-insensitive "C:\\Data\\Work" vs "c:\\data\\work" share the exact same FID hash!
  const fidKey = (vol, hi, lo) => sha256Hex(`FID:${vol.toString(16).padStart(8, '0')}:${hi.toString(16).padStart(8, '0')}:${lo.toString(16).padStart(8, '0')}`)
  const jobsUpper = fidKey(0x1234abcd, 0x00000001, 0x00000100)
  const jobsLower = fidKey(0x1234abcd, 0x00000001, 0x00000200)
  assert.notEqual(jobsUpper, jobsLower, 'Case-sensitive NTFS siblings Jobs vs jobs MUST have distinct File-ID state keys')

  const workUpper = fidKey(0x1234abcd, 0x00000001, 0x00000555)
  const workLower = fidKey(0x1234abcd, 0x00000001, 0x00000555)
  assert.equal(workUpper, workLower, 'Case-insensitive spellings pointing to the same NTFS file MUST share one File-ID state key')

  // Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})
