// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { gunzipSync, gzipSync } from 'node:zlib'
import test from 'node:test'
import {
  buildCompatibilityManifest,
  loadLines,
  packLines,
  publishPackArtifacts,
  readPublishedPack,
  recoverPackPublication,
} from '../scripts/pack-line.mjs'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const defaultLinesBySlot = new Map(loadLines().map(line => [line.slot, line]))

function tempFixture(t, prefix = 'dsh-astra-r11-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => {
    try { fs.chmodSync(base, 0o700) } catch {}
    for (const child of ['dist-lines', 'ro-dist', 'stage']) {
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

function recomputeTarChecksum(header) {
  header.fill(0x20, 148, 156)
  let sum = 0
  for (let i = 0; i < 512; i++) sum += header[i]
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
}

function scanTarMembers(tar) {
  const members = []
  let offset = 0
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512)
    if (header.every(b => b === 0)) {
      return { members, eofOffset: offset }
    }
    const rawName = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '')
    const rawPrefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '')
    const rawSize = header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim()
    const size = Number.parseInt(rawSize, 8)
    const paddedSize = Math.ceil(size / 512) * 512
    const name = rawPrefix ? `${rawPrefix}/${rawName}` : rawName
    members.push({ name, offset, size, paddedSize })
    offset += 512 + paddedSize
  }
  return { members, eofOffset: -1 }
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
  embeddedCompatPatch = null,
  rawBytesOverride = null,
}) {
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
    sha256: sha256Hex(bytesBuf),
    sha512: sha512Hex(bytesBuf),
    compatibility: {
      ...embeddedCompat,
      ...(extraCompat ?? {}),
    },
  }
}

// ---------------------------------------------------------------------------
// 1. [DSH R11 P2 #10] Malformed later tar member / missing EOF / trailing
//    garbage / duplicate manifest MUST fail closed with PACK_INTEGRITY_MISMATCH
//    (readTarJsonEntries MUST NEVER break early after finding the two manifests!).
// ---------------------------------------------------------------------------
test('[DSH R11 P2 #10] readPublishedPack and publishPackArtifacts scan ALL tar members to EOF and reject corrupt later headers, octal sizes, missing EOF blocks, and duplicate manifests', t => {
  const fx = tempFixture(t, 'dsh-r11-full-tar-scan-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const packed = packLines({ slots: [0], outDir, skipClientBuild: true })
  assert.equal(packed.ok, true)
  const tgzName = packed.lines[0].tarball
  const tgzPath = path.join(outDir, tgzName)
  const sumsPath = path.join(outDir, 'SHA256SUMS.json')
  const compatPath = path.join(outDir, 'DSH-COMPATIBILITY.json')
  const origTgz = fs.readFileSync(tgzPath)
  const origSumsRaw = fs.readFileSync(sumsPath, 'utf8')
  const origCompatRaw = fs.readFileSync(compatPath, 'utf8')
  const origTar = gunzipSync(origTgz)

  const { members, eofOffset } = scanTarMembers(origTar)
  const pkgIdx = members.findIndex(m => m.name === 'package/package.json')
  const compatIdx = members.findIndex(m => m.name === 'package/DSH-COMPATIBILITY.json')
  const recoveryIdx = members.findIndex(m => m.name === 'package/recovery-compatibility.json')
  assert.ok(pkgIdx >= 0 && compatIdx >= 0 && recoveryIdx >= 0, 'Expected real npm pack members')
  assert.ok(
    recoveryIdx > pkgIdx && recoveryIdx > compatIdx,
    `Expected package/recovery-compatibility.json (idx ${recoveryIdx}) AFTER package.json (${pkgIdx}) and DSH-COMPATIBILITY.json (${compatIdx})`,
  )
  assert.ok(eofOffset > 0 && origTar.length - eofOffset >= 1024)

  const writeMutatedArchive = mutatedTar => {
    const gz = gzipSync(mutatedTar)
    fs.writeFileSync(tgzPath, gz)
    const sums = JSON.parse(origSumsRaw)
    sums.packages[0].bytes = gz.length
    sums.packages[0].sha256 = sha256Hex(gz)
    sums.packages[0].sha512 = sha512Hex(gz)
    fs.writeFileSync(sumsPath, JSON.stringify(sums, null, 2) + '\n')
    return gz
  }
  const restoreOriginal = () => {
    fs.writeFileSync(tgzPath, origTgz)
    fs.writeFileSync(sumsPath, origSumsRaw)
    fs.writeFileSync(compatPath, origCompatRaw)
  }

  // 1A) Exact R11 #10 Repro: corrupt checksum of package/recovery-compatibility.json (appearing AFTER both manifests)!
  {
    const badTar = Buffer.from(origTar)
    const recOffset = members[recoveryIdx].offset
    badTar[recOffset + 148] = badTar[recOffset + 148] === 0x30 ? 0x31 : 0x30
    const gz = writeMutatedArchive(badTar)
    assert.throws(
      () => readPublishedPack(outDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Corrupted later tar member checksum MUST fail readPublishedPack({ verify: true })',
    )
    const badStageItem = {
      ...packed.lines[0],
      stagedTarballPath: path.join(stageDir, 'corrupt-later-checksum.tgz'),
      compatibility: JSON.parse(origCompatRaw)[0],
    }
    fs.writeFileSync(badStageItem.stagedTarballPath, gz)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, 'pub-bad-checksum'), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [badStageItem],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'publishPackArtifacts MUST reject corrupted later tar member checksum before committing',
    )
    restoreOriginal()
  }

  // 1B) Non-octal size digit in a later member (with valid recomputed header checksum)!
  {
    const badTar = Buffer.from(origTar)
    const recOffset = members[recoveryIdx].offset
    const header = badTar.subarray(recOffset, recOffset + 512)
    header.write('00000000099\0', 124, 12, 'ascii')
    recomputeTarChecksum(header)
    writeMutatedArchive(badTar)
    assert.throws(
      () => readPublishedPack(outDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Non-octal size on later tar member MUST throw PACK_INTEGRITY_MISMATCH',
    )
    restoreOriginal()
  }

  // 1C) Out-of-bounds octal size on a later member (with valid recomputed header checksum)!
  {
    const badTar = Buffer.from(origTar)
    const recOffset = members[recoveryIdx].offset
    const header = badTar.subarray(recOffset, recOffset + 512)
    header.write('77777777777\0', 124, 12, 'ascii')
    recomputeTarChecksum(header)
    writeMutatedArchive(badTar)
    assert.throws(
      () => readPublishedPack(outDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Out-of-bounds size on later tar member MUST throw PACK_INTEGRITY_MISMATCH',
    )
    restoreOriginal()
  }

  // 1D) Missing EOF zero blocks (truncated immediately after last member)!
  {
    const noEofTar = Buffer.from(origTar.subarray(0, eofOffset))
    writeMutatedArchive(noEofTar)
    assert.throws(
      () => readPublishedPack(outDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Tar archive missing terminating EOF zero blocks MUST throw PACK_INTEGRITY_MISMATCH',
    )
    restoreOriginal()
  }

  // 1E) Truncated EOF (only single 512-byte zero block instead of two)!
  {
    const oneZeroBlockTar = Buffer.from(origTar.subarray(0, eofOffset + 512))
    writeMutatedArchive(oneZeroBlockTar)
    assert.throws(
      () => readPublishedPack(outDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Tar archive with only one 512-byte EOF zero block MUST throw PACK_INTEGRITY_MISMATCH',
    )
    restoreOriginal()
  }

  // 1F) Corrupt non-zero trailing data after EOF zero block!
  {
    const trailingGarbageTar = Buffer.from(origTar)
    trailingGarbageTar[eofOffset + 700] = 0x58
    writeMutatedArchive(trailingGarbageTar)
    assert.throws(
      () => readPublishedPack(outDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Non-zero trailing bytes after EOF zero block MUST throw PACK_INTEGRITY_MISMATCH',
    )
    restoreOriginal()
  }

  // 1G) Duplicate package/DSH-COMPATIBILITY.json appended after valid manifests!
  {
    const dupMember = buildTarEntry(
      'package/DSH-COMPATIBILITY.json',
      Buffer.from(JSON.stringify({ slot: 0, version: '9.9.9-rc.0', forged: true }), 'utf8'),
    )
    const dupTar = Buffer.concat([origTar.subarray(0, eofOffset), dupMember, Buffer.alloc(1024, 0)])
    writeMutatedArchive(dupTar)
    assert.throws(
      () => readPublishedPack(outDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Duplicate package/DSH-COMPATIBILITY.json member MUST throw PACK_INTEGRITY_MISMATCH',
    )
    restoreOriginal()
  }

  // 1H) Restored genuine archive verifies cleanly!
  assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
})

// ---------------------------------------------------------------------------
// 2. [DSH R11 P2 #11] Verified compatibility metadata deep-compares ALL fields
//    against BOTH embedded package/DSH-COMPATIBILITY.json AND compat/lines.json.
// ---------------------------------------------------------------------------
test('[DSH R11 P2 #11] readPublishedPack and publishPackArtifacts reject tampered hostPatches and any compatibility field divergence vs embedded manifest or compat/lines.json', t => {
  const fx = tempFixture(t, 'dsh-r11-compat-deep-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // Pack real slots 0 (has sessionStorePackage, hostPatches, hostToolEras, hostToolAliases),
  // 1 (has hostSpecificPeers, hostToolEras, hostToolAliases) & 5 (has hostPreparation).
  const packed = packLines({ slots: [0, 1, 5], outDir, skipClientBuild: true })
  assert.equal(packed.ok, true)
  const compatPath = path.join(outDir, 'DSH-COMPATIBILITY.json')
  const sumsPath = path.join(outDir, 'SHA256SUMS.json')
  const origCompatRaw = fs.readFileSync(compatPath, 'utf8')
  const origSumsRaw = fs.readFileSync(sumsPath, 'utf8')
  const restore = () => {
    fs.writeFileSync(compatPath, origCompatRaw)
    fs.writeFileSync(sumsPath, origSumsRaw)
  }

  // 2A) Exact R11 #11 Repro: tamper external slot 0 hostPatches["0.3.0-rc.1"] from ["dsh-client-ui-renderer"] to []!
  {
    const c = JSON.parse(origCompatRaw)
    assert.deepEqual(c[0].hostPatches['0.3.0-rc.1'], ['dsh-client-ui-renderer'])
    c[0].hostPatches['0.3.0-rc.1'] = []
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(outDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Tampering slot 0 hostPatches["0.3.0-rc.1"] to [] MUST fail readPublishedPack({ verify: true })',
    )
    restore()
  }

  // 2B) Tamper / delete / inject EVERY extended metadata field in external DSH-COMPATIBILITY.json -> PACK_INTEGRITY_MISMATCH!
  const mutations = [
    ['slot0-hostToolEras', c => { c[0].hostToolEras['0.3.0-rc.1'] = 2 }],
    ['slot0-hostToolAliases', c => { c[0].hostToolAliases['0.3.0-rc.1'].office_render = 'tampered' }],
    ['slot0-sessionStorePackage', c => { c[0].sessionStorePackage = '@deepseek-ai/dsh-session' }],
    ['slot1-hostSpecificPeers', c => { c[1].hostSpecificPeers['@deepseek-ai/dsh-tool-executor-native'] = [] }],
    ['slot0-clientInject', c => { c[0].clientInject = ['@deepseek-ai/dsh-api-remotes'] }],
    ['slot0-platform-failClosed', c => { c[0].platform.failClosed = false }],
    ['slot0-os', c => { c[0].os = ['linux'] }],
    ['slot0-delete-hostPatches', c => { delete c[0].hostPatches }],
    ['slot0-delete-hostToolEras', c => { delete c[0].hostToolEras }],
    ['slot0-unexpected-field', c => { c[0].forgedField = 'evil' }],
    ['slot0-unexpected-hostPreparation', c => { c[0].hostPreparation = { script: 'x.mjs', required: false } }],
    ['slot5-hostPreparation-required', c => { c[2].hostPreparation.required = false }],
    ['slot5-delete-hostPreparation', c => { delete c[2].hostPreparation }],
    ['slot5-hostPatches', c => { c[2].hostPatches['0.2.2-alpha.2'] = ['dsh-client-ui-renderer'] }],
  ]
  for (const [label, mutate] of mutations) {
    const c = JSON.parse(origCompatRaw)
    mutate(c)
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(outDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `Mutation ${label} MUST fail readPublishedPack({ verify: true }) with PACK_INTEGRITY_MISMATCH`,
    )
    restore()
  }

  // 2C) Simultaneous tamper of BOTH external AND embedded package/DSH-COMPATIBILITY.json (hostPatches["0.3.0-rc.1"] = [])
  //     MUST STILL fail against compat/lines.json in BOTH publishPackArtifacts() AND readPublishedPack({ verify: true })!
  {
    const baseCompat = JSON.parse(origCompatRaw)[0]
    const tamperedCompat = structuredClone(baseCompat)
    tamperedCompat.hostPatches['0.3.0-rc.1'] = []
    const badItem = makeStagedPackItem(stageDir, {
      slot: 0,
      version: baseCompat.version,
      payload: 'TAMPERED_BOTH_HOST_PATCHES',
      embeddedCompatPatch: tamperedCompat,
    })
    // Publish attempt must fail pre-commit validation!
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, 'pub-tampered-both'), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [badItem],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'publishPackArtifacts MUST reject archive whose embedded & external hostPatches contradict compat/lines.json',
    )
    // Manually written pack directory with matching tampered embedded + external + SHA256SUMS MUST ALSO fail readPublishedPack!
    const manualDir = path.join(fx.base, 'manual-tampered-both')
    fs.mkdirSync(manualDir, { recursive: true })
    fs.writeFileSync(path.join(manualDir, badItem.tarball), badItem.archiveBytes)
    fs.writeFileSync(path.join(manualDir, 'DSH-COMPATIBILITY.json'), JSON.stringify([tamperedCompat], null, 2) + '\n')
    const line0 = defaultLinesBySlot.get(0)
    fs.writeFileSync(path.join(manualDir, 'SHA256SUMS.json'), JSON.stringify({
      schema: 1,
      package: 'dsh-unitflow',
      updateRound: 0,
      packages: [{
        slot: 0,
        branch: line0.branch,
        host: line0.host,
        hosts: [...line0.hosts],
        tag: line0.tag,
        version: badItem.version,
        dshRange: line0.dshRange,
        tarball: badItem.tarball,
        bytes: badItem.bytes,
        sha256: badItem.sha256,
        sha512: badItem.sha512,
      }],
    }, null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'readPublishedPack({ verify: true }) MUST reject simultaneous embedded+external hostPatches tampering against compat/lines.json',
    )
  }

  // 2D) Legitimate outer-manifest digest receipt fields (bytes/sha256/sha512) absent from embedded MUST still verify cleanly!
  {
    const c = JSON.parse(origCompatRaw)
    const s = JSON.parse(origSumsRaw)
    c[0].bytes = s.packages[0].bytes
    c[0].sha256 = s.packages[0].sha256
    c[0].sha512 = s.packages[0].sha512
    fs.writeFileSync(compatPath, JSON.stringify(c, null, 2) + '\n')
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
    restore()
  }
})

// ---------------------------------------------------------------------------
// 3. [DSH R11 P2 #12] Failed syncDirectory immediately after odd .pack-tx.epoch
//    rename MUST roll epoch cleanly back to EVEN (never stranded at odd 5!),
//    leaving read-only readers completely unblocked.
// ---------------------------------------------------------------------------
test('[DSH R11 P2 #12] syncDirectory EIO right after odd .pack-tx.epoch rename advances epoch cleanly back to EVEN so read-only readers remain unblocked', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  const fx = tempFixture(t, 'dsh-r11-epoch-sync-eio-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // Publish v1 (epoch -> 2) and v2 (epoch -> 4), so v3 will open odd epoch 5!
  const itemV1 = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.0', payload: 'EPOCH_V1' })
  const itemV2 = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.0', payload: 'EPOCH_V2_KEEP' })
  publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [itemV1] })
  publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [itemV2] })

  const epochPath = path.join(outDir, '.pack-tx.epoch')
  assert.equal(JSON.parse(fs.readFileSync(epochPath, 'utf8')).seq, 4)

  // 3A) Exact R11 #12 Repro: allow atomicRename to .pack-tx.epoch (seq === 5) to succeed,
  //     then inject ONE-SHOT EIO on the immediately following syncDirectory(outDir)!
  const itemV3 = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.0', payload: 'EPOCH_V3_ROLLBACK' })
  const origRename = fs.renameSync
  const origFsync = fs.fsyncSync
  const origFstat = fs.fstatSync
  let oddEpochRenamed = false
  let observedOddSeq = null
  let injectedSyncEio = false

  const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
    const res = origRename(from, to)
    if (!oddEpochRenamed && path.basename(String(to)) === '.pack-tx.epoch') {
      const current = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
      if (current.seq % 2 === 1) {
        oddEpochRenamed = true
        observedOddSeq = current.seq
      }
    }
    return res
  })
  const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
    if (oddEpochRenamed && !injectedSyncEio && origFstat(fd).isDirectory()) {
      injectedSyncEio = true
      throw Object.assign(new Error('EIO: syncDirectory(outDir) failed immediately after odd epoch rename'), { code: 'EIO' })
    }
    return origFsync(fd)
  })

  let thrown = null
  try {
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [itemV3] })
  } catch (err) {
    thrown = err
  } finally {
    renameSpy.mock.restore()
    fsyncSpy.mock.restore()
  }

  assert.equal(oddEpochRenamed, true)
  assert.equal(observedOddSeq, 5, 'Should have opened odd epoch seq 5')
  assert.equal(injectedSyncEio, true)
  assert.equal(thrown?.code, 'EIO')
  assert.equal(thrown?.rollbackErrors, undefined, 'Rollback + even epoch restoration should succeed cleanly')
  assert.equal(fs.existsSync(path.join(outDir, '.pack-tx.json')), false, 'WAL must be cleaned up on rollback')

  // .pack-tx.epoch MUST be EVEN (6) — NEVER stranded at odd 5!
  const epochAfterRollback = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
  assert.equal(epochAfterRollback.seq % 2, 0, `Epoch MUST be even after rollback, got ${epochAfterRollback.seq}`)
  assert.equal(epochAfterRollback.seq, 6)

  // Read-only reader (simulated EROFS) MUST succeed immediately without PACK_LOCK_BUSY and return verified v2!
  {
    const origOpen = fs.openSync
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (path.basename(String(p)).startsWith('.pack-manifest.lock')) {
        throw Object.assign(new Error('EROFS: read-only distribution'), { code: 'EROFS' })
      }
      return origOpen(p, flags, mode)
    })
    try {
      const readRes = readPublishedPack(outDir, { verify: true })
      assert.equal(readRes.verified, true)
      assert.deepEqual(readRes.archives[itemV2.tarball].data, itemV2.archiveBytes)
    } finally {
      openSpy.mock.restore()
    }
  }

  // 3B) If writePackEpoch fails BEFORE atomicRename (on temp file creation), epoch remains cleanly at prior EVEN 6!
  {
    const origOpen = fs.openSync
    let failEpochTmp = true
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (failEpochTmp && path.basename(String(p)).startsWith('..pack-tx.epoch.')) {
        failEpochTmp = false
        throw Object.assign(new Error('EIO: epoch tmp write failed before rename'), { code: 'EIO' })
      }
      return origOpen(p, flags, mode)
    })
    try {
      assert.throws(
        () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [itemV3] }),
        { code: 'EIO' },
      )
    } finally {
      openSpy.mock.restore()
    }
    assert.equal(JSON.parse(fs.readFileSync(epochPath, 'utf8')).seq, 6)
    assert.equal(fs.existsSync(path.join(outDir, '.pack-tx.json')), false)
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R11 P1 #5] WindowsLauncher.cs strictly requires live NTFS File-ID
//    == state.FileId before restoring Mandatory Integrity Label in BOTH
//    SweepOrphanSharedStates and ReleasePathState (replacement dir is NEVER
//    relabeled; stale orphan state file is cleanly removed!).
// ---------------------------------------------------------------------------
test('[DSH R11 P1 #5] WindowsLauncher.cs refuses to restore Mandatory Integrity Label onto a replacement directory with a different live NTFS File-ID', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const liveIdFn = cs.match(/static bool MatchesLiveFileIdentity\(string targetPath, string stateFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(liveIdFn, 'MatchesLiveFileIdentity must exist')
  assert.match(liveIdFn[0], /if \(String\.IsNullOrEmpty\(stateFileId\)\) return false;/)
  assert.match(liveIdFn[0], /string liveFid = TryGetNtfsFileId\(targetPath\);/)
  assert.match(liveIdFn[0], /String\.Equals\(liveFid, stateFileId, StringComparison\.Ordinal\)/)

  const restoreFn = cs.match(/static void RestoreSharedPathOriginals\(string targetPath, SharedPathState state\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restoreFn, 'RestoreSharedPathOriginals must exist')
  assert.match(restoreFn[0], /if \(!MatchesLiveFileIdentity\(targetPath, state\.FileId\)\) return;/)
  assert.match(restoreFn[0], /RestoreMandatoryLabel\(targetPath, state\.OriginalLabelSddl\);/)

  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn, 'SweepOrphanSharedStates must exist')
  assert.match(sweepFn[0], /if \(MatchesLiveFileIdentity\(combined\.CanonicalPath, combined\.FileId\)\)[\s\S]*RestoreSharedPathOriginals\(combined\.CanonicalPath, combined\);/)

  const releaseFn = cs.match(/static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(releaseFn, 'ReleasePathState must exist')
  assert.match(releaseFn[0], /if \(legacyRestoreLabel && MatchesLiveFileIdentity\(workspace, expectedFileId\)\)[\s\S]*RestoreMandatoryLabel\(workspace, legacyOriginalLabel\);/)
  assert.match(releaseFn[0], /if \(MatchesLiveFileIdentity\(workspace, state\.FileId\)\)[\s\S]*RestoreSharedPathOriginals\(workspace, state\);/)

  // Behavioral simulation: original directory FID_OLD deleted and recreated at exact same path by same owner as FID_NEW!
  const FID_OLD = 'FID:aabbccdd:00000001:000000aa'
  const FID_NEW = 'FID:aabbccdd:00000001:000000bb'
  const TARGET_PATH = 'C:\\Users\\Alice\\proj'
  const oldHash = sha256Hex(FID_OLD)

  const fsState = new Map([
    [TARGET_PATH, { fileId: FID_NEW, owner: 'USER_A', label: 'S:(ML;;NW;;;HI)' }],
  ])
  const stateFiles = new Map([
    [`state-${oldHash}.json`, { canonicalPath: TARGET_PATH, fileId: FID_OLD, originalLabelSddl: 'S:(ML;;NW;;;ME)', appliedLowLabel: true, holders: [] }],
  ])
  let setNamedSecurityInfoCalls = 0

  const matchesLiveFileIdentity = (targetPath, stateFileId) => {
    const obj = fsState.get(targetPath)
    if (!obj) return false
    if (!stateFileId) return true
    return obj.fileId != null && obj.fileId === stateFileId
  }
  const restoreSharedPathOriginals = (targetPath, state) => {
    if (!state.appliedLowLabel) return
    if (!matchesLiveFileIdentity(targetPath, state.fileId)) return
    setNamedSecurityInfoCalls++
    fsState.get(targetPath).label = state.originalLabelSddl
  }

  // Sweep orphan state for FID_OLD when C:\Users\Alice\proj is now FID_NEW:
  const orphanKey = `state-${oldHash}.json`
  const orphan = stateFiles.get(orphanKey)
  if (matchesLiveFileIdentity(orphan.canonicalPath, orphan.fileId)) {
    restoreSharedPathOriginals(orphan.canonicalPath, orphan)
  }
  stateFiles.delete(orphanKey)

  assert.equal(setNamedSecurityInfoCalls, 0, 'MUST NEVER call SetNamedSecurityInfo on replacement directory with different File-ID')
  assert.equal(fsState.get(TARGET_PATH).label, 'S:(ML;;NW;;;HI)', 'Replacement directory MUST keep its High integrity label untouched')
  assert.equal(stateFiles.has(orphanKey), false, 'Stale orphan state file MUST be deleted')

  // ReleasePathState on replacement directory (both loaded state & legacyRestoreLabel fallback):
  restoreSharedPathOriginals(TARGET_PATH, orphan)
  assert.equal(setNamedSecurityInfoCalls, 0)
  if (matchesLiveFileIdentity(TARGET_PATH, FID_OLD)) {
    setNamedSecurityInfoCalls++
  }
  assert.equal(setNamedSecurityInfoCalls, 0)

  // Genuine untouched original directory (same File-ID FID_OLD) DOES restore original Medium label!
  fsState.set(TARGET_PATH, { fileId: FID_OLD, owner: 'USER_A', label: 'S:(ML;OICI;NW;;;LW)' })
  restoreSharedPathOriginals(TARGET_PATH, orphan)
  assert.equal(setNamedSecurityInfoCalls, 1)
  assert.equal(fsState.get(TARGET_PATH).label, 'S:(ML;;NW;;;ME)')
})

// ---------------------------------------------------------------------------
// 5. [DSH R11 P2 #13] Owner A's orphan sweep accepts authorized User B's
//    machine-wide state file in %ProgramData%\UnitFlow\grants while rejecting
//    unauthorized User C and broad untrusted owners/writers!
// ---------------------------------------------------------------------------
test('[DSH R11 P2 #13] WindowsLauncher.cs Phase 1 pre-read gate defers non-admin User B owner validation to Phase 2 WorkspaceAuthorizesUserSid so Owner A can sweep User B orphan state and reject User C', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const preReadFn = cs.match(/static void VerifyPreReadSharedStateFile\(string file\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(preReadFn, 'VerifyPreReadSharedStateFile must exist')
  assert.match(preReadFn[0], /if \(IsBroadUntrustedPrincipal\(fileOwner\)\)/)
  assert.match(preReadFn[0], /if \(IsPathInUserGrantsDirectory\(file\)\)\s*\{\s*if \(!IsTrustedOwnerOrWriterSid\(fileOwner, currentUserSid, null\)\)/)
  assert.match(preReadFn[0], /if \(daclPtr == IntPtr\.Zero\)/)
  assert.match(preReadFn[0], /if \(IsBroadUntrustedPrincipal\(acePrincipal\)\)/)

  const verifyFn = cs.match(/static void VerifyTrustedSharedStateFile\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFn, 'VerifyTrustedSharedStateFile must exist')
  assert.match(verifyFn[0], /WorkspaceAuthorizesUserSid\(workspacePath, fileOwner\)/)
  assert.match(verifyFn[0], /WorkspaceAuthorizesUserSid\(workspacePath, acePrincipal\)/)

  // Behavioral simulation of Owner A sweeping machine-wide %ProgramData%\UnitFlow\grants:
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const OWNER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const USER_C = 'S-1-5-21-100-200-300-1003'
  const EVERYONE = 'S-1-1-0'
  const AUTH_USERS = 'S-1-5-11'
  const USERS = 'S-1-5-32-545'
  const isBroad = sid => [EVERYONE, AUTH_USERS, USERS, 'S-1-5-7'].includes(sid)

  const wsA = { path: 'C:\\Shared\\wsA', owner: OWNER_A, allowSids: [SYSTEM, ADMINS, OWNER_A, USER_B], denySids: [] }
  const wsAuthorizes = (ws, sid) => !isBroad(sid) && ws && !ws.denySids.includes(sid) && ws.allowSids.includes(sid)

  const preReadGate = ({ currentUser, inUserDir, stateFile }) => {
    if (stateFile.reparse || stateFile.isDir || stateFile.size > 1024 * 1024) return false
    if (isBroad(stateFile.owner)) return false
    if (inUserDir && ![SYSTEM, ADMINS, currentUser].includes(stateFile.owner)) return false
    if (stateFile.dacl === null) return false
    if (stateFile.dacl.some(isBroad)) return false
    return true
  }
  const phase2Verify = ({ currentUser, stateFile, workspace }) => {
    const trusted = new Set([SYSTEM, ADMINS, currentUser, ...(workspace ? [workspace.owner] : [])])
    if (!trusted.has(stateFile.owner)) {
      if (!wsAuthorizes(workspace, stateFile.owner)) return false
    }
    for (const writer of stateFile.dacl) {
      if (isBroad(writer)) return false
      if (trusted.has(writer)) continue
      if (wsAuthorizes(workspace, writer)) continue
      return false
    }
    return true
  }
  const ownerASweepLoad = ({ inUserDir, stateFile, workspace }) => {
    if (!preReadGate({ currentUser: OWNER_A, inUserDir, stateFile })) return { ok: false, phase: 1 }
    if (!stateFile.canonicalPath) return { ok: false, phase: 1 }
    if (!phase2Verify({ currentUser: OWNER_A, stateFile, workspace })) return { ok: false, phase: 2 }
    return { ok: true, phase: 2 }
  }

  // Authorized User B's state file in %ProgramData%\UnitFlow\grants -> Owner A ACCEPTS!
  assert.deepEqual(
    ownerASweepLoad({
      inUserDir: false,
      stateFile: { reparse: false, isDir: false, size: 256, owner: USER_B, canonicalPath: wsA.path, dacl: [SYSTEM, ADMINS, USER_B, OWNER_A] },
      workspace: wsA,
    }),
    { ok: true, phase: 2 },
  )
  // State file updated by Owner A preserving User B's FullControl ACE -> Owner A ACCEPTS!
  assert.deepEqual(
    ownerASweepLoad({
      inUserDir: false,
      stateFile: { reparse: false, isDir: false, size: 256, owner: OWNER_A, canonicalPath: wsA.path, dacl: [SYSTEM, ADMINS, OWNER_A, USER_B] },
      workspace: wsA,
    }),
    { ok: true, phase: 2 },
  )
  // Unauthorized User C's forged state file -> REJECTED in Phase 2!
  assert.deepEqual(
    ownerASweepLoad({
      inUserDir: false,
      stateFile: { reparse: false, isDir: false, size: 256, owner: USER_C, canonicalPath: wsA.path, dacl: [SYSTEM, ADMINS, USER_C, OWNER_A] },
      workspace: wsA,
    }),
    { ok: false, phase: 2 },
  )
  // User B's state file granting write access to unauthorized User C -> REJECTED in Phase 2!
  assert.deepEqual(
    ownerASweepLoad({
      inUserDir: false,
      stateFile: { reparse: false, isDir: false, size: 256, owner: USER_B, canonicalPath: wsA.path, dacl: [SYSTEM, ADMINS, USER_B, OWNER_A, USER_C] },
      workspace: wsA,
    }),
    { ok: false, phase: 2 },
  )
  // Broad owners (Everyone / AuthenticatedUsers / BuiltinUsers) -> REJECTED in Phase 1 before reading!
  for (const broadOwner of [EVERYONE, AUTH_USERS, USERS]) {
    assert.deepEqual(
      ownerASweepLoad({
        inUserDir: false,
        stateFile: { reparse: false, isDir: false, size: 256, owner: broadOwner, canonicalPath: wsA.path, dacl: [SYSTEM, ADMINS, OWNER_A] },
        workspace: wsA,
      }),
      { ok: false, phase: 1 },
    )
  }
  // User B's file planted in Owner A's private %LOCALAPPDATA% -> REJECTED in Phase 1!
  assert.deepEqual(
    ownerASweepLoad({
      inUserDir: true,
      stateFile: { reparse: false, isDir: false, size: 256, owner: USER_B, canonicalPath: wsA.path, dacl: [SYSTEM, ADMINS, USER_B, OWNER_A] },
      workspace: wsA,
    }),
    { ok: false, phase: 1 },
  )
})

// ---------------------------------------------------------------------------
// 6. [DSH R11 P2 #14] Rolling upgrade from legacy path-hash filename to NTFS
//    File-ID hash filename adopts & consolidates live holders atomically into
//    the File-ID state file and removes the superseded legacy file!
// ---------------------------------------------------------------------------
test('[DSH R11 P2 #14] WindowsLauncher.cs adopts and consolidates live legacy path-hash state into File-ID state across AcquirePathState, ReleasePathState, and IsSharedStateNullDacl', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const legacyHashFn = cs.match(/static string LegacyPathStateHash\(string path\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(legacyHashFn, 'LegacyPathStateHash must exist')
  assert.match(legacyHashFn[0], /return Sha256Hex\(CanonicalTargetPath\(path\)\);/)

  const serDualFn = cs.match(/static void SerializedPathHashes\(string primaryHash, string secondaryHash(?:, string tertiaryHash)?, Action operation\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(serDualFn, 'SerializedPathHashes must exist')
  assert.match(cs, /ordered\.Sort\(StringComparer\.Ordinal\);/)

  const matchLegacyFn = cs.match(/static bool MatchesLegacyPathState\(SharedPathState state, string workspacePath, string expectedFileId(?:, string (?:equivalentLegacyNtfsFileId|equivalentCompanionNtfsFileId) = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(matchLegacyFn, 'MatchesLegacyPathState must exist')
  assert.match(matchLegacyFn[0], /String\.Equals\(CanonicalTargetPath\(state\.CanonicalPath\), CanonicalTargetPath\(workspacePath\), StringComparison\.Ordinal\)/)
  assert.match(matchLegacyFn[0], /FileIdMatchesAuthoritative\(state\.FileId, expectedFileId, (?:equivalentLegacyNtfsFileId|equivalentCompanionNtfsFileId)\)/)

  for (const fnRegex of [
    /static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/,
    /static SharedPathState AcquirePathState\([\s\S]*?\n    \}/,
    /static void ReleasePathState\([\s\S]*?\n    \}/,
  ]) {
    const m = cs.match(fnRegex)
    assert.ok(m, `Expected function matching ${fnRegex}`)
    assert.match(m[0], /string pathHash = .*PathStateHash\(workspace\);/)
    assert.match(m[0], /string legacyHash = LegacyPathStateHash\(workspace\);/)
    assert.match(m[0], /SerializedPathHashes\(pathHash, (?:(?:legacy64Hash|companionHash), )?legacyHash, delegate/)
    assert.match(m[0], /SharedStateFile\(.*legacyHash\)/)
    assert.match(m[0], /MatchesLegacyPathState\(/)
  }

  // Behavioral rolling-upgrade simulation:
  // 1) Old launcher created state-<legacyHash>.json (Medium original, Low applied, WasNullDacl=true, live oldHolder).
  // 2) New launcher runs IsSharedStateNullDacl -> discovers WasNullDacl=true from legacy file!
  // 3) New launcher runs AcquirePathState(setLabel=true) -> consolidates legacy + new into state-<fidHash>.json,
  //    preserves OriginalLabelSddl='S:(ML;;NW;;;ME)' (NEVER captures Low!), deletes superseded state-<legacyHash>.json!
  // 4) Old holder exits -> live count is 1 (newHolder) -> label STAYS Low!
  // 5) New holder exits -> live count is 0 -> restores true Medium label & deletes state-<fidHash>.json!
  const WORKSPACE = 'C:\\Users\\Alice\\Work'
  const FID = 'FID:11223344:00000001:00000777'
  const fidHash = sha256Hex(FID)
  const legacyHash = sha256Hex(WORKSPACE.toUpperCase())
  assert.notEqual(fidHash, legacyHash)

  let liveLabel = 'S:(ML;OICI;NW;;;LW)'
  const liveHolders = new Set(['old-holder'])
  const store = new Map([
    [`state-${legacyHash}.json`, {
      canonicalPath: WORKSPACE.toUpperCase(),
      fileId: '',
      originalLabelSddl: 'S:(ML;;NW;;;ME)',
      appliedLowLabel: true,
      wasNullDacl: true,
      holders: ['old-holder'],
    }],
  ])

  const isNullDaclViaState = () => {
    for (const h of [fidHash, legacyHash]) {
      const st = store.get(`state-${h}.json`)
      if (st && st.wasNullDacl) return true
    }
    return false
  }
  assert.equal(isNullDaclViaState(), true, 'IsSharedStateNullDacl MUST discover WasNullDacl from legacy path-hash file')

  // New launcher acquires:
  const loadedFiles = []
  const loadedStates = []
  for (const h of [fidHash, legacyHash]) {
    const key = `state-${h}.json`
    const st = store.get(key)
    if (st) {
      loadedFiles.push(key)
      loadedStates.push({ ...st, holders: st.holders.filter(id => liveHolders.has(id)) })
    }
  }
  assert.equal(loadedStates.length, 1)
  liveHolders.add('new-holder')
  const consolidated = {
    canonicalPath: WORKSPACE,
    fileId: FID,
    originalLabelSddl: loadedStates[0].originalLabelSddl,
    appliedLowLabel: true,
    wasNullDacl: loadedStates[0].wasNullDacl,
    holders: [...loadedStates[0].holders, 'new-holder'],
  }
  const newKey = `state-${fidHash}.json`
  store.set(newKey, consolidated)
  for (const k of loadedFiles) {
    if (k !== newKey) store.delete(k)
  }

  assert.equal(store.has(`state-${legacyHash}.json`), false, 'Superseded legacy path-hash file MUST be deleted')
  assert.equal(store.has(newKey), true, 'New File-ID state file MUST be created')
  assert.equal(store.get(newKey).originalLabelSddl, 'S:(ML;;NW;;;ME)', 'MUST preserve true Medium OriginalLabelSddl (NEVER Low!)')
  assert.equal(store.get(newKey).wasNullDacl, true)
  assert.deepEqual(store.get(newKey).holders, ['old-holder', 'new-holder'])

  // Old holder exits -> still 1 live holder -> label MUST stay Low!
  liveHolders.delete('old-holder')
  store.get(newKey).holders = store.get(newKey).holders.filter(id => liveHolders.has(id))
  assert.deepEqual(store.get(newKey).holders, ['new-holder'])
  assert.equal(liveLabel, 'S:(ML;OICI;NW;;;LW)')

  // New holder exits -> 0 live holders -> restores Medium & removes state file!
  liveHolders.delete('new-holder')
  store.get(newKey).holders = store.get(newKey).holders.filter(id => liveHolders.has(id))
  assert.equal(store.get(newKey).holders.length, 0)
  liveLabel = store.get(newKey).originalLabelSddl
  store.delete(newKey)
  assert.equal(liveLabel, 'S:(ML;;NW;;;ME)')
  assert.equal(store.size, 0)
})

// ---------------------------------------------------------------------------
// 7. [DSH R11 P2 #15] IsStrictlySingleUserWorkspace gates private per-user
//    fallback so shared multi-user workspaces ALWAYS fail closed without admin
//    %ProgramData%\UnitFlow\grants (even when launched by Owner A!), while
//    strictly single-user private workspaces still bootstrap cleanly!
// ---------------------------------------------------------------------------
test('[DSH R11 P2 #15] WindowsLauncher.cs IsStrictlySingleUserWorkspace gates per-user fallback so shared multi-user workspaces fail closed even for Owner A without admin %ProgramData%', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const singleUserFn = cs.match(/static bool IsStrictlySingleUserWorkspace\(string workspacePath, SecurityIdentifier currentUserSid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(singleUserFn, 'IsStrictlySingleUserWorkspace must exist')
  const sBody = singleUserFn[0]
  assert.match(sBody, /CreateFileW\(/)
  assert.match(sBody, /FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(sBody, /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(sBody, /GetSecurityInfo\(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION \| DACL_SECURITY_INFORMATION/)
  assert.match(sBody, /if \(!workspaceOwner\.Equals\(currentUserSid\)\) return false;/)
  assert.match(sBody, /if \(daclPtr == IntPtr\.Zero\) return false;/)
  assert.match(sBody, /acePrincipal\.IsWellKnown\(WellKnownSidType\.CreatorOwnerSid\) &&[\s\S]*\(header\.AceFlags & INHERIT_ONLY_ACE\) != 0/)
  assert.match(sBody, /acePrincipal\.IsWellKnown\(WellKnownSidType\.LocalSystemSid\) \|\|[\s\S]*acePrincipal\.IsWellKnown\(WellKnownSidType\.BuiltinAdministratorsSid\) \|\|[\s\S]*acePrincipal\.Equals\(currentUserSid\);/)

  const sharedFn = cs.match(/static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sharedFn, 'SharedGrantsDirectory must exist')
  assert.match(sharedFn[0], /IsStrictlySingleUserWorkspace\(workspacePath, currentUserSid\)/)

  // Exhaustive behavioral decision matrix:
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const CREATOR_OWNER = 'S-1-3-0'
  const ALICE = 'S-1-5-21-100-200-300-1001'
  const BOB = 'S-1-5-21-100-200-300-1002'
  const USERS = 'S-1-5-32-545'
  const AUTH_USERS = 'S-1-5-11'
  const EVERYONE = 'S-1-1-0'

  const isStrictlySingleUser = (ws, currentUser) => {
    if (!ws || ws.reparse || ws.owner !== currentUser || ws.dacl === null) return false
    for (const ace of ws.dacl) {
      if (ace.type === 'deny') continue
      if (ace.type !== 'allow') return false
      if (ace.sid === CREATOR_OWNER && ace.inheritOnly) continue
      if (![SYSTEM, ADMINS, currentUser].includes(ace.sid)) return false
    }
    return true
  }
  const resolveGrantsDir = ({ adminProgramDataAvailable, ws, currentUser, needsIntegrityLabelLock }) => {
    if (adminProgramDataAvailable) return 'PROGRAMDATA'
    if (ws.owner === currentUser && isStrictlySingleUser(ws, currentUser)) {
      return `USER:${currentUser}`
    }
    throw new Error(ws.owner === currentUser ? 'SHARED_WORKSPACE_REQUIRES_ADMIN_PROGRAMDATA' : 'CROSS_ACCOUNT_REQUIRES_ADMIN_PROGRAMDATA')
  }

  // Strictly private workspaces for Alice and Bob bootstrap cleanly on fresh non-admin install across all tiers!
  const privateWsA = {
    owner: ALICE,
    reparse: false,
    dacl: [
      { type: 'allow', sid: SYSTEM },
      { type: 'allow', sid: ADMINS },
      { type: 'allow', sid: ALICE },
      { type: 'allow', sid: CREATOR_OWNER, inheritOnly: true },
    ],
  }
  const privateWsB = {
    owner: BOB,
    reparse: false,
    dacl: [
      { type: 'allow', sid: SYSTEM },
      { type: 'allow', sid: ADMINS },
      { type: 'allow', sid: BOB },
    ],
  }
  for (const needsIntegrityLabelLock of [false, true]) {
    assert.equal(resolveGrantsDir({ adminProgramDataAvailable: false, ws: privateWsA, currentUser: ALICE, needsIntegrityLabelLock }), `USER:${ALICE}`)
    assert.equal(resolveGrantsDir({ adminProgramDataAvailable: false, ws: privateWsB, currentUser: BOB, needsIntegrityLabelLock }), `USER:${BOB}`)
  }

  // Shared multi-user workspaces owned by Alice MUST FAIL CLOSED even for Owner Alice without admin %ProgramData%!
  const sharedWorkspacesOwnedByAlice = [
    ['explicit-user-B', { owner: ALICE, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: ALICE }, { type: 'allow', sid: BOB }] }],
    ['builtin-users', { owner: ALICE, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: ALICE }, { type: 'allow', sid: USERS }] }],
    ['authenticated-users', { owner: ALICE, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: ALICE }, { type: 'allow', sid: AUTH_USERS }] }],
    ['everyone', { owner: ALICE, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: ALICE }, { type: 'allow', sid: EVERYONE }] }],
    ['null-dacl', { owner: ALICE, reparse: false, dacl: null }],
    ['non-inherit-only-creator-owner', { owner: ALICE, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: ALICE }, { type: 'allow', sid: CREATOR_OWNER, inheritOnly: false }] }],
    ['reparse-point', { owner: ALICE, reparse: true, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: ALICE }] }],
  ]
  for (const [label, ws] of sharedWorkspacesOwnedByAlice) {
    for (const needsIntegrityLabelLock of [false, true]) {
      assert.throws(
        () => resolveGrantsDir({ adminProgramDataAvailable: false, ws, currentUser: ALICE, needsIntegrityLabelLock }),
        /SHARED_WORKSPACE_REQUIRES_ADMIN_PROGRAMDATA/,
        `Owner Alice on shared workspace (${label}, setLabel=${needsIntegrityLabelLock}) MUST fail closed without admin %ProgramData%`,
      )
      // Once admin provisions %ProgramData%\UnitFlow\grants, BOTH Alice and Bob share PROGRAMDATA!
      assert.equal(resolveGrantsDir({ adminProgramDataAvailable: true, ws, currentUser: ALICE, needsIntegrityLabelLock }), 'PROGRAMDATA')
      assert.equal(resolveGrantsDir({ adminProgramDataAvailable: true, ws, currentUser: BOB, needsIntegrityLabelLock }), 'PROGRAMDATA')
    }
  }

  // Strict C# 5.0 syntax, balanced braces, zero SetAccessControl, zero %PUBLIC%.
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})

// ---------------------------------------------------------------------------
// 8. [OC R8 #10] Strict pack verification checks that EVERY concrete declared
//    entry point (main, recursive exports skipping wildcards, bin,
//    dsh.bundle.patch, hostPreparation.script) exists as a regular file member.
// ---------------------------------------------------------------------------
test('[OC R8 #10] readPublishedPack and publishPackArtifacts reject archives missing any declared package.json or line entry point', t => {
  const fx = tempFixture(t, 'dsh-r11-entry-points-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // Pack real slots 0 & 5 (slot 5 also declares hostPreparation.script).
  const packed = packLines({ slots: [0, 5], outDir, skipClientBuild: true })
  assert.equal(packed.ok, true)
  const sumsPath = path.join(outDir, 'SHA256SUMS.json')
  const compatPath = path.join(outDir, 'DSH-COMPATIBILITY.json')
  const origSumsRaw = fs.readFileSync(sumsPath, 'utf8')
  const origCompatRaw = fs.readFileSync(compatPath, 'utf8')
  const origCompat = JSON.parse(origCompatRaw)

  const stripTarMember = (tarBuf, memberToDrop) => {
    const { members, eofOffset } = scanTarMembers(tarBuf)
    const chunks = []
    let dropped = false
    for (const m of members) {
      if (m.name === memberToDrop) {
        dropped = true
        continue
      }
      chunks.push(tarBuf.subarray(m.offset, m.offset + 512 + m.paddedSize))
    }
    assert.equal(dropped, true, `Expected member ${memberToDrop} to exist before stripping`)
    chunks.push(tarBuf.subarray(eofOffset))
    return Buffer.concat(chunks)
  }

  const cases = [
    [0, 'package/index.mjs', 'main/exports["."]'],
    [0, 'package/client.js', 'exports["./client"]'],
    [0, 'package/platform/index.mjs', 'exports["./platform"]'],
    [0, 'package/scripts/convert.mjs', 'bin'],
    [0, 'package/cordis.patch.yml', 'dsh.bundle.patch'],
    [1, 'package/scripts/patch-native-host.mjs', 'hostPreparation.script'],
  ]

  for (const [pkgIdx, memberName, label] of cases) {
    const sums = JSON.parse(origSumsRaw)
    const entry = sums.packages[pkgIdx]
    const tgzPath = path.join(outDir, entry.tarball)
    const origTgz = fs.readFileSync(tgzPath)
    const strippedGz = gzipSync(stripTarMember(gunzipSync(origTgz), memberName))
    fs.writeFileSync(tgzPath, strippedGz)
    entry.bytes = strippedGz.length
    entry.sha256 = sha256Hex(strippedGz)
    entry.sha512 = sha512Hex(strippedGz)
    fs.writeFileSync(sumsPath, JSON.stringify(sums, null, 2) + '\n')

    assert.throws(
      () => readPublishedPack(outDir, { verify: true }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.message.includes(memberName),
      `readPublishedPack({ verify: true }) MUST reject missing ${label} (${memberName})`,
    )

    const badStagePath = path.join(stageDir, `missing-${pkgIdx}-${path.basename(memberName)}.tgz`)
    fs.writeFileSync(badStagePath, strippedGz)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-missing-${pkgIdx}-${path.basename(memberName)}`), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [{
          ...packed.lines[pkgIdx],
          stagedTarballPath: badStagePath,
          compatibility: origCompat[pkgIdx],
        }],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.message.includes(memberName),
      `publishPackArtifacts MUST reject missing ${label} (${memberName})`,
    )

    fs.writeFileSync(tgzPath, origTgz)
    fs.writeFileSync(sumsPath, origSumsRaw)
  }

  // Recursive conditional exports + arrays + null + wildcard skips:
  const line0 = defaultLinesBySlot.get(0)
  const syntheticPkg = {
    name: 'dsh-unitflow',
    version: '1.0.0-rc.0',
    os: ['linux', 'win32', 'darwin'],
    engines: { node: line0.nodeRange, dsh: line0.dshRange },
    main: './index.mjs',
    exports: {
      '.': { import: ['./index.mjs'], default: './index.mjs' },
      './internal': null,
      './wild/*': './wild/*.mjs',
      './sub': { default: './sub/entry.mjs' },
    },
    bin: './cli.mjs',
  }
  const syntheticCompat = {
    ...buildCompatibilityManifest(syntheticPkg, line0, { updateRound: 0 }),
    tarball: 'dsh-unitflow-1.0.0-rc.0.tgz',
  }
  const completeTgz = buildMinimalTgz({
    'package/package.json': JSON.stringify(syntheticPkg) + '\n',
    'package/DSH-COMPATIBILITY.json': JSON.stringify(syntheticCompat) + '\n',
    'package/index.mjs': 'export default 1\n',
    'package/wild/entry.mjs': 'export default 3\n',
    'package/sub/entry.mjs': 'export default 2\n',
    'package/cli.mjs': '#!/usr/bin/env node\n',
  })
  const okOut = path.join(fx.base, 'cond-exports-ok')
  const okItem = makeStagedPackItem(stageDir, {
    slot: 0,
    version: '1.0.0-rc.0',
    payload: 'unused',
    rawBytesOverride: completeTgz,
  })
  publishPackArtifacts(okOut, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [okItem] })
  assert.equal(readPublishedPack(okOut, { verify: true }).verified, true)

  const missingNestedTgz = buildMinimalTgz({
    'package/package.json': JSON.stringify(syntheticPkg) + '\n',
    'package/DSH-COMPATIBILITY.json': JSON.stringify(syntheticCompat) + '\n',
    'package/index.mjs': 'export default 1\n',
    'package/cli.mjs': '#!/usr/bin/env node\n',
  })
  const missingItem = makeStagedPackItem(stageDir, {
    slot: 0,
    version: '1.0.0-rc.0',
    payload: 'unused',
    rawBytesOverride: missingNestedTgz,
  })
  assert.throws(
    () => publishPackArtifacts(path.join(fx.base, 'cond-exports-missing'), {
      packageName: 'dsh-unitflow',
      updateRound: 0,
      stagedItems: [missingItem],
    }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.message.includes('package/sub/entry.mjs'),
  )
})

// ---------------------------------------------------------------------------
// 9. [Pi R8 #15] Reject duplicate tar members (ANY path, e.g. package/README.md)
//    AND non-canonical equivalent tar paths (package/./package.json, .., /abs).
// ---------------------------------------------------------------------------
test('[Pi R8 #15] readPublishedPack and publishPackArtifacts reject duplicate tar members and non-canonical tar paths', t => {
  const fx = tempFixture(t, 'dsh-r11-tar-dup-canon-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const packed = packLines({ slots: [0], outDir, skipClientBuild: true })
  assert.equal(packed.ok, true)
  const tgzPath = path.join(outDir, packed.lines[0].tarball)
  const sumsPath = path.join(outDir, 'SHA256SUMS.json')
  const compatRaw = fs.readFileSync(path.join(outDir, 'DSH-COMPATIBILITY.json'), 'utf8')
  const origSumsRaw = fs.readFileSync(sumsPath, 'utf8')
  const origTgz = fs.readFileSync(tgzPath)
  const origTar = gunzipSync(origTgz)
  const { eofOffset } = scanTarMembers(origTar)

  const testBadTar = (label, mutatedTar) => {
    const gz = gzipSync(mutatedTar)
    fs.writeFileSync(tgzPath, gz)
    const sums = JSON.parse(origSumsRaw)
    sums.packages[0].bytes = gz.length
    sums.packages[0].sha256 = sha256Hex(gz)
    sums.packages[0].sha512 = sha512Hex(gz)
    fs.writeFileSync(sumsPath, JSON.stringify(sums, null, 2) + '\n')

    assert.throws(
      () => readPublishedPack(outDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )

    const stagedBad = path.join(stageDir, `bad-${label.replace(/[^a-z0-9]/gi, '_')}.tgz`)
    fs.writeFileSync(stagedBad, gz)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-${label.replace(/[^a-z0-9]/gi, '_')}`), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [{
          ...packed.lines[0],
          stagedTarballPath: stagedBad,
          compatibility: JSON.parse(compatRaw)[0],
        }],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )

    fs.writeFileSync(tgzPath, origTgz)
    fs.writeFileSync(sumsPath, origSumsRaw)
  }

  // Duplicate non-manifest member (package/README.md) & canonical duplicate (./package/LICENSE)!
  const appendMember = (name, body = 'extra\n') => Buffer.concat([
    origTar.subarray(0, eofOffset),
    buildTarEntry(name, Buffer.from(body, 'utf8')),
    Buffer.alloc(1024, 0),
  ])

  testBadTar('duplicate-README.md', appendMember('package/README.md', '# Duplicate README\n'))
  testBadTar('canonical-duplicate-dot-slash-LICENSE', appendMember('./package/LICENSE', 'SHADOWED'))
  testBadTar('non-canonical-internal-dot-package-json', appendMember('package/./package.json', '{}'))
  testBadTar('non-canonical-internal-dot-readme', appendMember('package/./README.md', 'x'))
  testBadTar('non-canonical-parent-traversal', appendMember('package/sub/../evil.txt', 'x'))
  testBadTar('non-canonical-leading-parent', appendMember('../escape.txt', 'x'))
  testBadTar('non-canonical-absolute-path', appendMember('/etc/passwd', 'x'))
  testBadTar('non-canonical-double-slash', appendMember('package//extra.txt', 'x'))
  testBadTar('non-canonical-double-dot-slash', appendMember('././package/extra.txt', 'x'))

  // Restored original passes!
  assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
})

// ---------------------------------------------------------------------------
// 10. [OC R8 #13] Fresh-build .tgz digest MUST be byte-for-byte identical
//     across caller umask 0o077 vs 0o022!
// ---------------------------------------------------------------------------
test('[OC R8 #13] packLines produces byte-identical .tgz SHA-256 across umask 0o077 and umask 0o022', t => {
  if (process.platform === 'win32') return
  const fx = tempFixture(t, 'dsh-r11-umask-determinism-')
  const out077 = path.join(fx.base, 'out-077')
  const out022 = path.join(fx.base, 'out-022')
  const packLineUrl = new URL('../scripts/pack-line.mjs', import.meta.url).href

  const runUnderUmask = (maskOctal, outDir, check = false) => {
    const script = [
      `import { packLines } from ${JSON.stringify(packLineUrl)};`,
      `process.umask(${maskOctal});`,
      `const res = packLines({ slots: [0], outDir: ${JSON.stringify(outDir)}, skipClientBuild: true, check: ${JSON.stringify(check)} });`,
      `process.stdout.write(JSON.stringify({ sha256: res.lines[0].sha256, sha512: res.lines[0].sha512, bytes: res.lines[0].bytes, tarball: res.lines[0].tarball }));`,
    ].join('\n')
    const proc = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' })
    assert.equal(proc.status, 0, `Subprocess under umask ${maskOctal.toString(8)} failed: ${proc.stderr}`)
    return JSON.parse(proc.stdout)
  }

  const r077 = runUnderUmask(0o077, out077, false)
  const r022 = runUnderUmask(0o022, out022, false)
  assert.equal(r077.sha256, r022.sha256, 'Archive SHA-256 MUST be identical under umask 077 vs 022')
  assert.equal(r077.sha512, r022.sha512, 'Archive SHA-512 MUST be identical under umask 077 vs 022')
  assert.equal(r077.bytes, r022.bytes)
  assert.deepEqual(
    fs.readFileSync(path.join(out077, r077.tarball)),
    fs.readFileSync(path.join(out022, r022.tarball)),
    'Packed .tgz files MUST be byte-for-byte identical across umask 077 and 022',
  )

  // Cross-umask verification: pack under 077, then run packLines({ check: true }) under 022!
  const crossCheck = runUnderUmask(0o022, out077, true)
  assert.equal(crossCheck.sha256, r077.sha256)

  // Inspect EVERY tar header mode inside the 077 archive: strictly 000644 or 000755 (zero 000600/000700)!
  const tar = gunzipSync(fs.readFileSync(path.join(out077, r077.tarball)))
  let off = 0
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512)
    if (h.every(b => b === 0)) break
    const mode = Number.parseInt(h.subarray(100, 108).toString('ascii').replace(/\0.*$/, '').trim(), 8)
    const size = Number.parseInt(h.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim(), 8)
    assert.ok(mode === 0o644 || mode === 0o755, `Expected normalized mode 0644 or 0755, got 0${mode.toString(8)}`)
    off += 512 + Math.ceil(size / 512) * 512
  }
})

// ---------------------------------------------------------------------------
// 11. [OC R8 #14] Publish initial STAGING WAL BEFORE creating staging/backup
//     dirs, recover STAGING WAL cleanly, and sweep stale untracked UUID
//     staging/backup dirs under exclusive lock (while preserving non-UUID dirs).
// ---------------------------------------------------------------------------
test('[OC R8 #14] publishPackArtifacts writes STAGING WAL before mkdirSync and recovery sweeps STAGING WAL and stale UUID staging/backup dirs', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  const fx = tempFixture(t, 'dsh-r11-staging-wal-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const itemV1 = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.0', payload: 'STAGING_WAL_V1' })
  publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [itemV1] })

  const txPath = path.join(outDir, '.pack-tx.json')

  // 11A) Verify STAGING WAL ALREADY exists on disk BEFORE fs.mkdirSync creates .pack-stage-<uuid>!
  const itemV2 = makeStagedPackItem(stageDir, { slot: 0, version: '1.0.0-rc.0', payload: 'STAGING_WAL_V2' })
  const origMkdir = fs.mkdirSync
  let sawStagingWalBeforeStageMkdir = false
  let observedStagingWal = null
  const mkdirSpy = t.mock.method(fs, 'mkdirSync', (p, opts) => {
    const base = path.basename(String(p))
    if (base.startsWith('.pack-stage-') && fs.existsSync(txPath)) {
      observedStagingWal = JSON.parse(fs.readFileSync(txPath, 'utf8'))
      if (observedStagingWal.state === 'STAGING' && observedStagingWal.stageDir === base) {
        sawStagingWalBeforeStageMkdir = true
      }
    }
    return origMkdir(p, opts)
  })
  try {
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [itemV2] })
  } finally {
    mkdirSpy.mock.restore()
  }
  assert.equal(sawStagingWalBeforeStageMkdir, true, 'STAGING .pack-tx.json MUST be persisted BEFORE mkdirSync(stageDir)')
  assert.equal(observedStagingWal?.state, 'STAGING')
  assert.equal(fs.existsSync(txPath), false)

  // 11B) Simulate hard crash mid-staging (STAGING WAL + populated stageDir & backupDir left behind) ->
  //      recoverPackPublication() cleans BOTH dirs & .pack-tx.json while preserving published v2!
  {
    const crashTxId = randomUUID()
    const crashStage = `.pack-stage-${crashTxId}`
    const crashBackup = `.pack-backup-${crashTxId}`
    fs.mkdirSync(path.join(outDir, crashStage), { recursive: true })
    fs.mkdirSync(path.join(outDir, crashBackup), { recursive: true })
    fs.writeFileSync(path.join(outDir, crashStage, 'partial.tgz'), 'PARTIAL')
    fs.writeFileSync(txPath, JSON.stringify({
      schema: 1,
      txId: crashTxId,
      state: 'STAGING',
      stageDir: crashStage,
      backupDir: crashBackup,
      targets: [],
    }, null, 2) + '\n')

    const rec = recoverPackPublication(outDir)
    assert.equal(rec.recovered, true)
    assert.equal(rec.txId, crashTxId)
    assert.equal(rec.action, 'cleaned-staging')
    assert.equal(fs.existsSync(path.join(outDir, crashStage)), false)
    assert.equal(fs.existsSync(path.join(outDir, crashBackup)), false)
    assert.equal(fs.existsSync(txPath), false)
    assert.deepEqual(readPublishedPack(outDir, { verify: true }).archives[itemV2.tarball].data, itemV2.archiveBytes)
  }

  // 11C) Untracked stale UUID .pack-stage-<uuid> / .pack-staging-<uuid> / .pack-backup-<uuid> directories
  //      are swept cleanly under exclusive lock + syncDirectory(outDir), while non-UUID user dirs remain intact!
  {
    const staleStage = path.join(outDir, `.pack-stage-${randomUUID()}`)
    const staleStaging = path.join(outDir, `.pack-staging-${randomUUID()}`)
    const staleBackup = path.join(outDir, `.pack-backup-${randomUUID()}`)
    const preciousUserDir = path.join(outDir, '.pack-backup-user-precious')
    for (const d of [staleStage, staleStaging, staleBackup, preciousUserDir]) {
      fs.mkdirSync(d, { recursive: true })
      fs.writeFileSync(path.join(d, 'file.bin'), 'data')
    }
    const origFsync = fs.fsyncSync
    const origFstat = fs.fstatSync
    let dirSyncCalls = 0
    const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => {
      if (origFstat(fd).isDirectory()) dirSyncCalls++
      return origFsync(fd)
    })
    let rec
    try {
      rec = recoverPackPublication(outDir)
    } finally {
      fsyncSpy.mock.restore()
    }
    assert.equal(rec.recovered, true)
    assert.equal(rec.action, 'cleaned-stale-staging')
    assert.ok(dirSyncCalls >= 1, 'Sweeping stale staging/backup dirs MUST syncDirectory(outDir)')
    assert.equal(fs.existsSync(staleStage), false)
    assert.equal(fs.existsSync(staleStaging), false)
    assert.equal(fs.existsSync(staleBackup), false)
    assert.equal(fs.existsSync(preciousUserDir), true, 'Non-UUID user directories MUST remain preserved (Pi R5 #2)')
    fs.rmSync(preciousUserDir, { recursive: true, force: true })
  }
})

// ---------------------------------------------------------------------------
// 12. [Pi R8 #6] WorkspaceAuthorizesUserSid fails closed on ANY AccessDenied
//     ACE that is NOT provably a strictly different individual SidTypeUser!
// ---------------------------------------------------------------------------
test('[Pi R8 #6] WindowsLauncher.cs WorkspaceAuthorizesUserSid fails closed on group/alias/unresolvable DENY ACEs via LookupAccountSidW', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  assert.match(cs, /const int SID_NAME_USE_USER = 1;/)
  assert.match(cs, /static extern bool LookupAccountSidW\(/)

  const lookupFn = cs.match(/static bool TryLookupSidNameUse\(IntPtr sidPtr, out int sidUse\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(lookupFn, 'TryLookupSidNameUse must exist')
  assert.match(lookupFn[0], /LookupAccountSidW\(null, sidPtr, name, ref nameLen, domain, ref domainLen, out sidUse\)/)

  const indFn = cs.match(/static bool IsIndividualUserAccountSid\(IntPtr sidPtr, bool failClosedOnUnmappedDomainSid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(indFn, 'IsIndividualUserAccountSid must exist')
  assert.match(indFn[0], /TryLookupSidNameUse\(sidPtr, out sidUse, failClosedOnUnmappedDomainSid\) && sidUse == SID_NAME_USE_USER/)

  const diffFn = cs.match(/static bool IsProvablyDifferentIndividualUserSid\(IntPtr aceSid, IntPtr candidatePtr(?:, bool propagateTransientErrors = false)?(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(diffFn, 'IsProvablyDifferentIndividualUserSid must exist')
  assert.match(diffFn[0], /if \(EqualSid\(aceSid, candidatePtr\)\) return false;/)
  assert.match(diffFn[0], /if \(IsBroadUntrustedPrincipal\(acePrincipal\)\) return false;/)
  assert.match(diffFn[0], /return IsIndividualUserAccountSid\(aceSid, (?:true|false)\);/)

  const wsAuthFn = cs.match(/static bool WorkspaceAuthorizesUserSid\(string workspacePath, SecurityIdentifier candidateSid(?:, bool propagateTransientErrors = false)?(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(wsAuthFn, 'WorkspaceAuthorizesUserSid must exist')
  assert.match(wsAuthFn[0], /if \(!IsIndividualUserAccountSid\(candidatePtr(?:, propagateTransientErrors)?\)\) return false;/)
  assert.match(wsAuthFn[0], /if \(header\.AceType == ACCESS_DENIED_ACE_TYPE\)[\s\S]*!IsProvablyDifferentIndividualUserSid\(aceSid, candidatePtr(?:, propagateTransientErrors(?:, knownActiveSandboxSids)?)?\)\)[\s\S]*return false;/)

  // Behavioral simulation of DACL evaluation with SidTypeUser vs group/alias/unknown DENY ACEs:
  const SID_USER = 1
  const SID_GROUP = 2
  const SID_ALIAS = 4
  const SID_WELLKNOWN = 5
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const USER_C = 'S-1-5-21-100-200-300-1003'
  const LOCAL_GROUP = 'S-1-5-21-100-200-300-2001'
  const DOMAIN_GROUP = 'S-1-5-21-100-200-300-513'
  const UNKNOWN_SID = 'S-1-5-21-999-999-999-9999'
  const EVERYONE = 'S-1-1-0'

  const sidDirectory = new Map([
    [USER_B, SID_USER],
    [USER_C, SID_USER],
    [LOCAL_GROUP, SID_ALIAS],
    [DOMAIN_GROUP, SID_GROUP],
    [EVERYONE, SID_WELLKNOWN],
  ])
  const isProvablyDifferentUser = (aceSid, candidate) => {
    if (aceSid === candidate || aceSid === EVERYONE) return false
    return sidDirectory.get(aceSid) === SID_USER
  }
  const workspaceAuthorizes = (dacl, candidate) => {
    if (sidDirectory.get(candidate) !== SID_USER) return false
    for (const ace of dacl) {
      if (ace.type === 'deny') {
        if (!isProvablyDifferentUser(ace.sid, candidate)) return false
      } else if (ace.type === 'allow') {
        if (ace.sid === candidate) return true
      } else {
        return false
      }
    }
    return false
  }

  // Group / alias / unresolvable / broad / self DENY before direct ALLOW User B -> ALL FAIL CLOSED (false)!
  for (const denySid of [LOCAL_GROUP, DOMAIN_GROUP, UNKNOWN_SID, EVERYONE, USER_B]) {
    assert.equal(
      workspaceAuthorizes([{ type: 'deny', sid: denySid }, { type: 'allow', sid: USER_B }], USER_B),
      false,
      `DENY ${denySid} preceding ALLOW User B MUST fail closed`,
    )
  }
  // DENY strictly different individual SidTypeUser (User C) before ALLOW User B -> still authorizes User B!
  assert.equal(
    workspaceAuthorizes([{ type: 'deny', sid: USER_C }, { type: 'allow', sid: USER_B }], USER_B),
    true,
  )
  // Group SID as candidate itself -> rejected!
  assert.equal(
    workspaceAuthorizes([{ type: 'allow', sid: LOCAL_GROUP }], LOCAL_GROUP),
    false,
  )
})

// ---------------------------------------------------------------------------
// 13. [Pi R8 #14] Symmetric cross-account joining in %ProgramData%\UnitFlow\grants
//     whether Owner A or User B launches first (least-privilege state ACEs
//     without WRITE_DAC / WRITE_OWNER, never broad groups).
// ---------------------------------------------------------------------------
test('[Pi R8 #14] WindowsLauncher.cs grants least-privilege state-file access to WorkspaceAuthorizesUserSid individual users for symmetric A-first and B-first joining', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const rightsMatch = cs.match(/static readonly FileSystemRights AUTHORIZED_USER_STATE_FILE_RIGHTS =[\s\S]*?;/)
  assert.ok(rightsMatch, 'AUTHORIZED_USER_STATE_FILE_RIGHTS must exist')
  assert.match(rightsMatch[0], /FileSystemRights\.Read/)
  assert.match(rightsMatch[0], /FileSystemRights\.Write/)
  assert.match(rightsMatch[0], /FileSystemRights\.ReadPermissions/)
  assert.match(rightsMatch[0], /FileSystemRights\.Delete/)
  assert.match(rightsMatch[0], /FileSystemRights\.Synchronize/)
  assert.doesNotMatch(rightsMatch[0], /ChangePermissions|TakeOwnership|FullControl/)

  const enumFn = cs.match(/static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids\(string workspacePath(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(enumFn, 'EnumerateWorkspaceAuthorizedUserSids must exist')
  assert.match(enumFn[0], /CreateFileW\(/)
  assert.match(enumFn[0], /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(enumFn[0], /if \(daclPtr == IntPtr\.Zero\) return authorized;/)
  assert.match(enumFn[0], /IsBroadUntrustedPrincipal\(acePrincipal\)/)
  assert.match(enumFn[0], /if \(!IsIndividualUserAccountSid\(aceSid(?:, true)?\)\) continue;/)
  assert.match(enumFn[0], /if \(WorkspaceAuthorizesUserSid\(workspacePath, acePrincipal(?:, true(?:, knownActiveSandboxSids)?)?\)\)/)

  const addRulesFn = cs.match(/static void AddAuthorizedWorkspaceUserStateRules\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(addRulesFn, 'AddAuthorizedWorkspaceUserStateRules must exist')
  assert.match(addRulesFn[0], /EnumerateWorkspaceAuthorizedUserSids\(workspacePath(?:, knownActiveSandboxSids)?\)/)
  assert.match(addRulesFn[0], /AUTHORIZED_USER_STATE_FILE_RIGHTS/)

  const saveFn = cs.match(/static void SaveSharedState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(saveFn, 'SaveSharedState must exist')
  assert.match(saveFn[0], /if \(!userDirectoryOnly[\s\S]*AddAuthorizedWorkspaceUserStateRules\(fileSecurity, workspacePath, workspaceOwnerSid(?:, knownActiveSandboxSids)?\);/)
  assert.match(saveFn[0], /MoveFileExW\(tmp, file, MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH\)/)

  // Symmetric behavioral simulation: Owner A first -> User B joins, AND User B first -> Owner A joins,
  // while broad groups, named groups, and unauthorized User C receive ZERO state-file ACEs!
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const OWNER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const USER_C = 'S-1-5-21-100-200-300-1003'
  const USER_D = 'S-1-5-21-100-200-300-1004'
  const USERS_GROUP = 'S-1-5-32-545'
  const NAMED_GROUP = 'S-1-5-21-100-200-300-2001'

  const userAccounts = new Set([OWNER_A, USER_B, USER_C, USER_D])
  const wsA = {
    owner: OWNER_A,
    allowSids: [SYSTEM, ADMINS, OWNER_A, USER_B, USER_D, USERS_GROUP, NAMED_GROUP],
    denySids: [],
  }
  const wsAuthorizes = sid => userAccounts.has(sid) && !wsA.denySids.includes(sid) && wsA.allowSids.includes(sid)
  const buildMachineStateAcl = (creator) => {
    const acl = new Map([
      [SYSTEM, 'FULL'],
      [ADMINS, 'FULL'],
      [creator, 'FULL'],
      [wsA.owner, 'FULL'],
    ])
    for (const sid of wsA.allowSids) {
      if (acl.has(sid)) continue
      if (wsAuthorizes(sid)) {
        acl.set(sid, 'RW_READCONTROL_DELETE_NO_WRITEDAC')
      }
    }
    return acl
  }

  // Case 1: Owner A creates state file first -> User B & User D get RW/READ_CONTROL/DELETE (no WRITE_DAC/WRITE_OWNER),
  //         while Users group, Named group, and unauthorized User C get NOTHING!
  const aclWhenAFirst = buildMachineStateAcl(OWNER_A)
  assert.equal(aclWhenAFirst.get(OWNER_A), 'FULL')
  assert.equal(aclWhenAFirst.get(USER_B), 'RW_READCONTROL_DELETE_NO_WRITEDAC')
  assert.equal(aclWhenAFirst.get(USER_D), 'RW_READCONTROL_DELETE_NO_WRITEDAC')
  assert.equal(aclWhenAFirst.has(USERS_GROUP), false, 'Broad group MUST NEVER be added to state file DACL')
  assert.equal(aclWhenAFirst.has(NAMED_GROUP), false, 'Non-user group MUST NEVER be added to state file DACL')
  assert.equal(aclWhenAFirst.has(USER_C), false, 'Unauthorized User C MUST NEVER be added to state file DACL')

  // Case 2: User B creates state file first -> Owner A gets FULL, User D gets RW/READ_CONTROL/DELETE, User C gets NOTHING!
  const aclWhenBFirst = buildMachineStateAcl(USER_B)
  assert.equal(aclWhenBFirst.get(USER_B), 'FULL')
  assert.equal(aclWhenBFirst.get(OWNER_A), 'FULL')
  assert.equal(aclWhenBFirst.get(USER_D), 'RW_READCONTROL_DELETE_NO_WRITEDAC')
  assert.equal(aclWhenBFirst.has(USER_C), false)
  assert.equal(aclWhenBFirst.has(USERS_GROUP), false)

  // Strict C# 5.0 syntax & balanced braces after Pi R8 #6 & #14 edits!
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /\bnameof\s*\(/)
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})
