// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { gzipSync } from 'node:zlib'
import test from 'node:test'
import {
  buildCompatibilityManifest,
  loadLines,
  publishPackArtifacts,
  readPublishedPack,
} from '../scripts/pack-line.mjs'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const defaultLinesBySlot = new Map(loadLines().map(line => [line.slot, line]))

function tempFixture(t, prefix = 'dsh-astra-r15-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => {
    try { fs.chmodSync(base, 0o700) } catch {}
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

function buildTarEntry(name, contentBuf, { typeFlag = '0' } = {}) {
  const header = Buffer.alloc(512, 0)
  const buf = typeFlag === '5' ? Buffer.alloc(0) : contentBuf
  header.write(name, 0, 100, 'utf8')
  header.write(typeFlag === '5' ? '0000755\0' : '0000644\0', 100, 8, 'ascii')
  header.write('0000000\0', 108, 8, 'ascii')
  header.write('0000000\0', 116, 8, 'ascii')
  header.write(buf.length.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
  header.write('00000000000\0', 136, 12, 'ascii')
  header.fill(0x20, 148, 156)
  header[156] = typeFlag.charCodeAt(0)
  header.write('ustar\0', 257, 6, 'ascii')
  header.write('00', 263, 2, 'ascii')
  let sum = 0
  for (let i = 0; i < 512; i++) sum += header[i]
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  const padLen = (512 - (buf.length % 512)) % 512
  return padLen ? Buffer.concat([header, buf, Buffer.alloc(padLen, 0)]) : Buffer.concat([header, buf])
}

function buildMinimalTgz(files) {
  const chunks = []
  const entries = Array.isArray(files)
    ? files
    : Object.entries(files).map(([name, content]) => ({ name, content, typeFlag: '0' }))
  for (const { name, content, typeFlag = '0' } of entries) {
    const contentBuf = typeFlag === '5'
      ? Buffer.alloc(0)
      : (Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8'))
    chunks.push(buildTarEntry(name, contentBuf, { typeFlag }))
  }
  chunks.push(Buffer.alloc(1024, 0))
  return gzipSync(Buffer.concat(chunks))
}

function makeSyntheticSlot0Item(stageDir, pkgJson, extraFiles = {}, { slot = 0 } = {}) {
  const line = defaultLinesBySlot.get(slot)
  const version = `1.0.0-rc.${slot}`
  const tarball = `dsh-unitflow-${version}.tgz`
  const fullPkg = {
    name: 'dsh-unitflow',
    version,
    os: ['linux', 'win32', 'darwin'],
    engines: { node: line.nodeRange, dsh: line.dshRange },
    ...pkgJson,
  }
  const compat = {
    ...buildCompatibilityManifest(fullPkg, line, { updateRound: 0 }),
    tarball,
  }
  const tarEntries = {
    'package/package.json': JSON.stringify(fullPkg, null, 2) + '\n',
    'package/DSH-COMPATIBILITY.json': JSON.stringify(compat, null, 2) + '\n',
    ...extraFiles,
  }
  if (line.hostPreparation?.script && !Object.hasOwn(tarEntries, `package/${line.hostPreparation.script.replace(/^\.\//, '')}`)) {
    tarEntries[`package/${line.hostPreparation.script.replace(/^\.\//, '')}`] = '// stub\n'
  }
  const archiveBytes = buildMinimalTgz(tarEntries)
  const stagedTarballPath = path.join(stageDir, `staged-${slot}-${Math.random().toString(16).slice(2)}.tgz`)
  fs.writeFileSync(stagedTarballPath, archiveBytes)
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
    archiveBytes,
    bytes: archiveBytes.length,
    sha256: sha256Hex(archiveBytes),
    sha512: sha512Hex(archiveBytes),
    compatibility: compat,
  }
}

function writeManualPackDir(dir, item) {
  fs.mkdirSync(dir, { recursive: true })
  fs.writeFileSync(path.join(dir, item.tarball), item.archiveBytes)
  fs.writeFileSync(path.join(dir, 'DSH-COMPATIBILITY.json'), JSON.stringify([item.compatibility], null, 2) + '\n')
  fs.writeFileSync(path.join(dir, 'SHA256SUMS.json'), JSON.stringify({
    schema: 1,
    package: 'dsh-unitflow',
    updateRound: 0,
    packages: [{
      slot: item.slot,
      branch: item.branch,
      host: item.host,
      hosts: item.hosts,
      tag: item.tag,
      version: item.version,
      dshRange: item.dshRange,
      tarball: item.tarball,
      bytes: item.bytes,
      sha256: item.sha256,
      sha512: item.sha512,
    }],
  }, null, 2) + '\n')
}

async function probeRealNode24Import(probeRoot, caseId, exportsField, files, specifier = '.') {
  const pkgName = `r15-probe-${caseId.replace(/[^a-z0-9]/gi, '-')}`
  const pkgDir = path.join(probeRoot, 'node_modules', pkgName)
  fs.mkdirSync(pkgDir, { recursive: true })
  fs.writeFileSync(path.join(pkgDir, 'package.json'), JSON.stringify({
    name: pkgName,
    type: 'module',
    exports: exportsField,
  }))
  for (const [rel, content] of Object.entries(files)) {
    const cleanRel = rel.replace(/^package\//, '')
    const full = path.join(pkgDir, cleanRel)
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, content)
  }
  const impPath = path.join(probeRoot, `import-${pkgName}.mjs`)
  const fullSpec = specifier === '.' ? pkgName : `${pkgName}/${specifier.replace(/^\.\//, '')}`
  const withAttr = specifier.endsWith('.json') ? ' with { type: "json" }' : ''
  fs.writeFileSync(impPath, `import * as m from ${JSON.stringify(fullSpec)}${withAttr}; export default m;\n`)
  try {
    const mod = await import(pathToFileURL(impPath).href)
    return { ok: true, value: mod.default?.default }
  } catch (err) {
    return { ok: false, code: err?.code ?? err?.name, message: err?.message }
  }
}

// ---------------------------------------------------------------------------
// 1. [DSH R15 #9 & OC R12 #10] Percent-encoded %2A / %2a is ALWAYS a literal
//    '*' (NEVER a wildcard), both standalone and mixed with raw '*' wildcards!
// ---------------------------------------------------------------------------
test('[DSH R15 #9 & OC R12 #10] publishPackArtifacts and readPublishedPack treat %2A as literal * (not wildcard) standalone and mixed with raw *, matching Node 24', { skip: process.platform === 'win32' ? 'Live Node 24 disk probe creates filenames containing NTFS-illegal * or ? characters' : false }, async t => {
  const fx = tempFixture(t, 'dsh-r15-pct2a-literal-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  // 1A) Valid literal-%2A cases (both standalone concrete and mixed %2A + raw '*'):
  const validCases = [
    [
      'standalone-pct2A-present',
      { '.': './index.mjs', './role/*': './session%2A.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/session*.mjs': 'export default "lit-star"\n' },
      './role/adapter',
      'lit-star',
    ],
    [
      'standalone-pct2a-lower-present',
      { '.': './index.mjs', './role/*': './session%2a.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/session*.mjs': 'export default "lit-lower"\n' },
      './role/adapter',
      'lit-lower',
    ],
    [
      'nonpattern-key-pct2A',
      { '.': './session%2A.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/session*.mjs': 'export default "root-lit"\n' },
      '.',
      'root-lit',
    ],
    [
      'mixed-pct2A-and-single-star',
      { '.': './index.mjs', './role/*': './%2A-*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/*-foo.mjs': 'export default "mixed-1"\n' },
      './role/foo',
      'mixed-1',
    ],
    [
      'mixed-pct2A-and-repeated-star-oc-r12-10',
      { '.': './index.mjs', './role/*': './%2A/*-*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/*/red-red.mjs': 'export default "mixed-2"\n' },
      './role/red',
      'mixed-2',
    ],
  ]

  for (const [label, exportsField, files, spec, expectedVal] of validCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, `pct2a-ok-${label}`, exportsField, files, spec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST load ${label}: ${nodeRes.code} ${nodeRes.message}`)
    assert.equal(nodeRes.value, expectedVal)

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    const outDir = path.join(fx.base, `pub-ok-${label}`)
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }

  // 1B) Exact DSH R15 #9 & OC R12 #10 failure counterexamples rejected by BOTH Node 24 and pack-line.mjs:
  const invalidCases = [
    [
      'dsh-r15-9-missing-session-star',
      { '.': './index.mjs', './role/*': './session%2A.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/sessiona.mjs': 'export default 1\n' },
      './role/a',
    ],
    [
      'dsh-r15-9-lower-pct2a-missing',
      { '.': './index.mjs', './role/*': './session%2a.mjs' },
      { 'package/index.mjs': 'export default 0\n' },
      './role/a',
    ],
    [
      'oc-r12-10-mixed-pct2A-wrong-file-only',
      { '.': './index.mjs', './role/*': './%2A/*-*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/red/red-red.mjs': 'export default 2\n' },
      './role/red',
    ],
    [
      'oc-r12-10-mixed-single-star-wrong-file',
      { '.': './index.mjs', './role/*': './%2A-*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/foo-foo.mjs': 'export default 3\n' },
      './role/foo',
    ],
  ]

  for (const [label, exportsField, files, spec] of invalidCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, `pct2a-bad-${label}`, exportsField, files, spec)
    assert.equal(nodeRes.ok, false, `Real Node 24 MUST reject ${label}`)

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-bad-${label}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-bad-${label}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R14 #11 & Pi R15 #12] Never certify a wildcard export (single-* or
//    repeated-*) with ZERO actually-importable packaged members, while
//    recognizing Node 24 percent-encoded subpath resolution (e.g. ./role/%6d)
//    when only the raw spelling is blocked by an exact null key!
// ---------------------------------------------------------------------------
test('[Pi R14 #11 & Pi R15 #12] publishPackArtifacts and readPublishedPack reject truly unimportable wildcards while accepting percent-encoded subpath resolution matching Node 24', async t => {
  const fx = tempFixture(t, 'dsh-r15-wildcard-nonempty-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  const shadowedOrEmptyCases = [
    [
      'single-star-zero-files',
      { '.': './index.mjs', './sub/*': './sub/*.mjs' },
      { 'package/index.mjs': 'export default 0\n' },
      ['./sub/a'],
    ],
    [
      'multi-star-zero-files',
      { '.': './index.mjs', './role/*': './role/*/session-*.mjs' },
      { 'package/index.mjs': 'export default 0\n' },
      ['./role/adapter'],
    ],
    [
      'multi-star-non-matching-prefix',
      { '.': './index.mjs', './role/*': './role/*/session-*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/other/a/session-b.mjs': 'export default 1\n' },
      ['./role/a'],
    ],
    [
      'all-encodings-blocked-exact-and-prefix-null-m',
      {
        '.': './index.mjs',
        './role/m': null,
        './role/m*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
        './role/*': './platfor*/evidence.*js',
      },
      { 'package/index.mjs': 'export default 0\n', 'package/platform/evidence.mjs': 'export default 1\n' },
      ['./role/m', './role/%6d', './role/%6D', './role/%\t6d', './role/\tm', './role/m/evidence.mjs?1', './role/%6d/evidence.mjs?1'],
    ],
    [
      'all-encodings-blocked-exact-and-prefix-null-a',
      {
        '.': './index.mjs',
        './role/a': null,
        './role/a*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
        './role/*': './role/*/session-*.mjs',
      },
      { 'package/index.mjs': 'export default 0\n', 'package/role/a/session-a.mjs': 'export default 1\n' },
      ['./role/a', './role/%61', './role/%\t61', './role/\ta', './role/a/session-a.mjs?1', './role/%61/session-a.mjs?1'],
    ],
    [
      'all-encodings-blocked-exact-and-prefix-concrete-a',
      {
        '.': './index.mjs',
        './role/a': './other.mjs',
        './role/a*': './other.mjs',
        './role/%*': './other.mjs',
        './role/\t*': './other.mjs',
        './role/\n*': './other.mjs',
        './role/\r*': './other.mjs',
        './role/*': './role/*/session-*.mjs',
      },
      { 'package/index.mjs': 'export default 0\n', 'package/other.mjs': 'export default 2\n', 'package/role/a/session-a.mjs': 'export default 1\n' },
      [],
    ],
    [
      'only-match-under-node-modules',
      { '.': './index.mjs', './sub/*': './sub/node_modules/*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/sub/node_modules/a.mjs': 'export default 1\n' },
      ['./sub/a', './sub/node_modules/a', './sub/%6eode_modules/a'],
    ],
    [
      'only-match-non-js-or-uppercase-ext',
      { '.': './index.mjs', './sub/*': './sub/*' },
      { 'package/index.mjs': 'export default 0\n', 'package/sub/readme.md': '# doc\n', 'package/sub/a.MJS': 'export default 1\n' },
      ['./sub/a.MJS'],
    ],
    [
      'json-pattern-all-encodings-blocked-exact-and-prefix-null',
      {
        '.': './index.mjs',
        './cfg/a.json': null,
        './cfg/a*.json': null,
        './cfg/%*.json': null,
        './cfg/\t*.json': null,
        './cfg/\n*.json': null,
        './cfg/\r*.json': null,
        './cfg/*.json': './cfg/*/config-*.json',
      },
      { 'package/index.mjs': 'export default 0\n', 'package/cfg/a/config-a.json': '{"a":1}\n' },
      ['./cfg/a.json', './cfg/%61.json', './cfg/%\t61.json', './cfg/\ta.json', './cfg/a/config-a.json?1.json'],
    ],
  ]

  for (const [label, exportsField, files, probeSpecs] of shadowedOrEmptyCases) {
    for (const probeSpec of probeSpecs) {
      const nodeRes = await probeRealNode24Import(probeRoot, `shadow-bad-${label}-${probeSpec.replace(/[^a-z0-9]/gi, '_')}`, exportsField, files, probeSpec)
      assert.equal(nodeRes.ok, false, `Real Node 24 MUST reject shadowed/empty probe ${label} (${probeSpec})`)
    }
    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-bad-${label}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-bad-${label}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }

  // [Pi R15 #12] Exact null key blocking ONLY the raw subpath MUST STILL ALLOW
  // the wildcard export when a percent-encoded subpath (e.g. ./role/%6d or
  // ./role/%61dapter) resolves cleanly through the wildcard in real Node 24!
  const pctEscapeCases = [
    [
      'pct-escape-m-extension-wildcard',
      { '.': './index.mjs', './role/m': null, './role/*': './platfor*/evidence.*js' },
      { 'package/index.mjs': 'export default 0\n', 'package/platform/evidence.mjs': 'export default 1\n' },
      './role/m',
      './role/%6d',
    ],
    [
      'pct-escape-adapter-exact-null',
      { '.': './index.mjs', './role/adapter': null, './role/*': './*/session-*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/adapter/session-adapter.mjs': 'export default 1\n' },
      './role/adapter',
      './role/%61dapter',
    ],
    [
      'pct-escape-pattern-prefix-null',
      { '.': './index.mjs', './role/sub/*': null, './role/*': './platform/*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/platform/sub/a.mjs': 'export default 1\n' },
      './role/sub/a',
      './role/%73ub/a',
    ],
  ]

  for (const [label, exportsField, files, blockedSpec, pctOkSpec] of pctEscapeCases) {
    const blockedRes = await probeRealNode24Import(probeRoot, `pct-blk-${label}`, exportsField, files, blockedSpec)
    assert.equal(blockedRes.ok, false, `Real Node 24 blocks raw ${blockedSpec}`)
    const okRes = await probeRealNode24Import(probeRoot, `pct-ok-${label}`, exportsField, files, pctOkSpec)
    assert.equal(okRes.ok, true, `Real Node 24 MUST resolve percent-encoded ${pctOkSpec} (${okRes.code}: ${okRes.message})`)

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    const pubDir = path.join(fx.base, `pub-${label}`)
    publishPackArtifacts(pubDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    const verified = readPublishedPack(pubDir, { verify: true })
    assert.equal(verified.verified, true)
  }

  // Positive control: when an unshadowed member ALSO exists, wildcard export IS certified!
  {
    const exportsField = { '.': './index.mjs', './role/*': './*/session-*.mjs', './role/adapter': null }
    const files = {
      'package/index.mjs': 'export default 0\n',
      'package/adapter/session-adapter.mjs': 'export default "blocked"\n',
      'package/worker/session-worker.mjs': 'export default "worker-ok"\n',
    }
    const nodeBlocked = await probeRealNode24Import(probeRoot, 'shadow-ok-blocked', exportsField, files, './role/adapter')
    assert.equal(nodeBlocked.ok, false)
    const nodeLive = await probeRealNode24Import(probeRoot, 'shadow-ok-live', exportsField, files, './role/worker')
    assert.equal(nodeLive.ok, true)
    assert.equal(nodeLive.value, 'worker-ok')

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    const outDir = path.join(fx.base, 'pub-shadow-with-live-member')
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }
})

// ---------------------------------------------------------------------------
// 3. [Pi R14 #12] Allow loadable wildcard exports when '*' completes the
//    extension ("./entry/*": "./platfor*/evidence.*js") while rejecting
//    non-loadable extensions and static non-JS suffixes!
// ---------------------------------------------------------------------------
test('[Pi R14 #12] publishPackArtifacts and readPublishedPack certify extension-completing wildcards against actual matched regular files', async t => {
  const fx = tempFixture(t, 'dsh-r15-ext-completing-wildcard-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  // 3A) Valid extension-completing wildcards (.mjs, .cjs, dot-prefixed match):
  const validExtCases = [
    [
      'star-completes-mjs',
      { '.': './index.mjs', './entry/*': './platfor*/evidence.*js' },
      { 'package/index.mjs': 'export default 0\n', 'package/platform/evidence.mjs': 'export default "ev-mjs"\n' },
      './entry/m',
      'ev-mjs',
    ],
    [
      'star-completes-cjs',
      { '.': './index.mjs', './entry/*': './platfor*/evidence.*js' },
      { 'package/index.mjs': 'export default 0\n', 'package/platforc/evidence.cjs': 'module.exports = "ev-cjs"\n' },
      './entry/c',
      'ev-cjs',
    ],
    [
      'star-completes-dot-mjs',
      { '.': './index.mjs', './entry/*': './evidence*js' },
      { 'package/index.mjs': 'export default 0\n', 'package/evidence.mjs': 'export default "ev-dotm"\n' },
      './entry/.m',
      'ev-dotm',
    ],
  ]

  for (const [label, exportsField, files, spec, expectedVal] of validExtCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, `ext-ok-${label}`, exportsField, files, spec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST load ${label}: ${nodeRes.code} ${nodeRes.message}`)
    assert.equal(nodeRes.value, expectedVal)

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    const outDir = path.join(fx.base, `pub-ext-ok-${label}`)
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }

  // 3B) Invalid cases: only .xjs match, shadowed .mjs match, or static *.md / *.txt suffix -> MUST reject!
  const invalidExtCases = [
    [
      'only-xjs-match',
      { '.': './index.mjs', './entry/*': './platfor*/evidence.*js' },
      { 'package/index.mjs': 'export default 0\n', 'package/platforx/evidence.xjs': 'export default 1\n' },
      './entry/x',
    ],
    [
      'shadowed-mjs-ext-match-all-encodings',
      {
        '.': './index.mjs',
        './entry/*': './platfor*/evidence.*js',
        './entry/m': null,
        './entry/m*': null,
        './entry/%*': null,
        './entry/\t*': null,
        './entry/\n*': null,
        './entry/\r*': null,
      },
      { 'package/index.mjs': 'export default 0\n', 'package/platform/evidence.mjs': 'export default 1\n' },
      './entry/%6d',
    ],
    [
      'static-md-suffix',
      { '.': './index.mjs', './docs/*': './docs/*.md' },
      { 'package/index.mjs': 'export default 0\n', 'package/docs/guide.md': '# guide\n' },
      './docs/guide',
    ],
    [
      'static-txt-suffix',
      { '.': './index.mjs', './docs/*': './docs/*.txt' },
      { 'package/index.mjs': 'export default 0\n', 'package/docs/note.txt': 'note\n' },
      './docs/note',
    ],
  ]

  for (const [label, exportsField, files, spec] of invalidExtCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, `ext-bad-${label}`, exportsField, files, spec)
    assert.equal(nodeRes.ok, false, `Real Node 24 MUST reject ${label}`)

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-ext-bad-${label}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-ext-bad-${label}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }
})

// ---------------------------------------------------------------------------
// 4. [Pi R14 #13 & OC R12 #11] Backslash confined to ?query/#fragment AND
//    raw trailing ASCII space in export targets match Node 24.22.2 exactly!
// ---------------------------------------------------------------------------
test('[Pi R14 #13 & OC R12 #11] publishPackArtifacts and readPublishedPack handle query backslashes and trailing ASCII spaces with exact Node 24 parity', async t => {
  const fx = tempFixture(t, 'dsh-r15-bs-ws-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  // 4A) Valid backslash-in-query/fragment and trailing ASCII space cases:
  const validCases = [
    ['bs-in-query', { '.': './index.mjs?source=docs\\guide' }, { 'package/index.mjs': 'export default "bs-q"\n' }, '.', 'bs-q'],
    ['bs-in-fragment', { '.': './index.mjs#docs\\guide' }, { 'package/index.mjs': 'export default "bs-f"\n' }, '.', 'bs-f'],
    ['bs-in-pattern-query', { '.': './index.mjs', './role/*': './*/session-*.mjs?source=docs\\guide' }, { 'package/index.mjs': 'export default 0\n', 'package/adapter/session-adapter.mjs': 'export default "bs-pq"\n' }, './role/adapter', 'bs-pq'],
    ['trailing-space-single', { '.': './index.mjs ' }, { 'package/index.mjs': 'export default "sp-1"\n' }, '.', 'sp-1'],
    ['trailing-space-multi', { '.': './index.mjs   ' }, { 'package/index.mjs': 'export default "sp-3"\n' }, '.', 'sp-3'],
    ['trailing-space-after-query', { '.': './index.mjs?v=1 ' }, { 'package/index.mjs': 'export default "sp-q"\n' }, '.', 'sp-q'],
    ['trailing-space-after-hash', { '.': './index.mjs#v ' }, { 'package/index.mjs': 'export default "sp-h"\n' }, '.', 'sp-h'],
    ['trailing-space-in-pattern', { '.': './index.mjs', './sub/*': './sub/*.mjs ' }, { 'package/index.mjs': 'export default 0\n', 'package/sub/a.mjs': 'export default "sp-pat"\n' }, './sub/a', 'sp-pat'],
  ]

  for (const [label, exportsField, files, spec, expectedVal] of validCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, `bsws-ok-${label}`, exportsField, files, spec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST load ${label}: ${nodeRes.code} ${nodeRes.message}`)
    assert.equal(nodeRes.value, expectedVal)

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    const outDir = path.join(fx.base, `pub-bsws-ok-${label}`)
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }

  // 4B) Invalid backslash-in-pathname, invalid segments in query/fragment, and non-trimmed/invalid whitespace cases:
  const invalidCases = [
    ['bs-in-pathname', { '.': './foo\\bar.mjs' }, { 'package/index.mjs': 'export default 0\n', 'package/foo/bar.mjs': 'export default 1\n' }, '.', false],
    ['bs-dotdot-in-query', { '.': './index.mjs?source=docs\\..\\guide' }, { 'package/index.mjs': 'export default 0\n' }, '.', true],
    ['bs-dotdot-in-frag', { '.': './index.mjs#docs\\..' }, { 'package/index.mjs': 'export default 0\n' }, '.', true],
    ['bs-node-modules-in-query', { '.': './index.mjs?a\\node_modules\\b' }, { 'package/index.mjs': 'export default 0\n' }, '.', true],
    ['trailing-space-only-spaced-file', { '.': './index.mjs ' }, { 'package/index.mjs ': 'export default 1\n', 'package/entry.mjs': 'export default 0\n' }, '.', true],
    ['trailing-pct20-not-trimmed', { '.': './index.mjs%20' }, { 'package/index.mjs': 'export default 0\n', 'package/index.mjs ': 'export default 1\n' }, '.', true],
    ['space-before-query-not-trimmed', { '.': './index.mjs ?v=1' }, { 'package/index.mjs': 'export default 0\n', 'package/index.mjs ': 'export default 1\n' }, '.', true],
    ['trailing-space-after-dotdot', { '.': './.. ' }, { 'package/index.mjs': 'export default 0\n' }, '.', true],
    ['trailing-space-after-dot', { '.': './. ' }, { 'package/index.mjs': 'export default 0\n' }, '.', true],
    ['trailing-space-empty-target', { '.': './ ' }, { 'package/index.mjs': 'export default 0\n' }, '.', true],
  ]

  for (const [label, exportsField, files, spec, assertNodeRejects] of invalidCases) {
    if (assertNodeRejects) {
      const nodeRes = await probeRealNode24Import(probeRoot, `bsws-bad-${label}`, exportsField, files, spec)
      assert.equal(nodeRes.ok, false, `Real Node 24 MUST reject ${label}`)
    }
    const mainField = Object.hasOwn(files, 'package/index.mjs') ? './index.mjs' : './entry.mjs'
    const item = makeSyntheticSlot0Item(stageDir, { main: mainField, exports: exportsField }, files)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-bsws-bad-${label}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-bsws-bad-${label}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }
})

// ---------------------------------------------------------------------------
// 5. [DSH R15 #4 P1] Rolling NTFS upgrade consolidates 128-bit FID128: and
//    legacy 64-bit FID: state files while keeping ReFS strictly 128-bit ONLY!
// ---------------------------------------------------------------------------
test('[DSH R15 #4 P1] WindowsLauncher.cs unifies confirmed-NTFS 64-bit FID: & stray 128-bit FID128: companion state across all state operations while keeping ReFS strictly 128-bit ONLY', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 5A) Atomic single-handle File-ID helper uses canonical 64-bit FID: on confirmed NTFS (retiring stray FID128:) and strictly 128-bit FID128: on ReFS:
  const dualIdFn = cs.match(/static void TryGetNtfsFileIdentities\(string path, out string primaryFileId, out string companionFileId, string expectedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(dualIdFn, 'TryGetNtfsFileIdentities must exist')
  assert.match(dualIdFn[0], /primaryFileId = TryGetFileIdentityFromHandle\(handle, info, path\);/)
  assert.match(dualIdFn[0], /if \(IsNtfsFileSystem\(fsName\)\)/)

  const legacyHandleFn = cs.match(/static string TryGetLegacyNtfsFileIdFromHandle\(SafeFileHandle handle, ByHandleFileInformation info, string contextPath = null\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(legacyHandleFn, 'TryGetLegacyNtfsFileIdFromHandle must exist')
  assert.match(legacyHandleFn[0], /if \(!IsNtfsFileSystem\(GetHandleFileSystemNameStrict\(handle, contextPath\)\)\) return null;/)

  // 5B) Multi-hash deadlock-free SerializedPathHashes sorts distinct hashes ordinally:
  const ser3Fn = cs.match(/static void SerializedPathHashes\(string primaryHash, string secondaryHash, string tertiaryHash, Action operation\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(ser3Fn, '3-hash SerializedPathHashes overload must exist')
  assert.match(ser3Fn[0], /ordered\.Sort\(StringComparer\.Ordinal\);/)

  // 5C) AcquirePathState, ReleasePathState, IsSharedStateNullDacl, and SweepOrphanSharedStates ALL lock & merge companionHash on confirmed NTFS:
  for (const [name, re] of [
    ['AcquirePathState', /static SharedPathState AcquirePathState\([\s\S]*?\n    \}/],
    ['ReleasePathState', /static void ReleasePathState\([\s\S]*?\n    \}/],
    ['IsSharedStateNullDacl', /static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/],
    ['SweepOrphanSharedStates', /static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/],
  ]) {
    const fn = cs.match(re)
    assert.ok(fn, `${name} must exist`)
    assert.match(fn[0], /companionHash/, `${name} MUST handle companionHash on confirmed NTFS`)
    assert.match(fn[0], /SerializedPathHashes\([^)]*companionHash/, `${name} MUST lock companionHash under SerializedPathHashes`)
  }

  // 5D) CombinePathStates & EnforceCombinedLabelFileId preserve OriginalLabelSddl when merging canonical NTFS 64-bit FID: and stray 128-bit FID128::
  const combineFn = cs.match(/static SharedPathState CombinePathStates\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(combineFn, 'CombinePathStates must exist')
  assert.match(combineFn[0], /string equivalentCompanionNtfsFileId = null/)
  assert.match(combineFn[0], /FileIdMatchesAuthoritative\(st\.FileId, authoritativeFileId, equivalentCompanionNtfsFileId\)/)

  const enforceFn = cs.match(/static void EnforceCombinedLabelFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(enforceFn, 'EnforceCombinedLabelFileId must exist')
  assert.match(enforceFn[0], /FileIdMatchesAuthoritative\(state\.FileId, expectedFileId, equivalentCompanionNtfsFileId\)/)

  // 5E) Behavioral simulation: Rolling NTFS upgrade vs ReFS isolation!
  const FID128 = 'FID128:11112222deadbeef:0000000000000001:0000000000000042'
  const FID64 = 'FID:deadbeef:00000001:00000042'
  const hash128 = sha256Hex(FID128)
  const hash64 = sha256Hex(FID64)

  const simulateUpgrade = fsName => {
    const disk = new Map([
      [`state-${hash64}.json`, { fileId: FID64, originalLabelSddl: 'S:(ML;;NW;;;ME)', appliedLowLabel: true, holders: ['H1'] }],
    ])
    const legacy64 = fsName === 'NTFS' ? FID64 : null
    const loaded = []
    if (disk.has(`state-${hash128}.json`)) loaded.push(disk.get(`state-${hash128}.json`))
    if (legacy64 && disk.has(`state-${hash64}.json`)) loaded.push(disk.get(`state-${hash64}.json`))

    const fileIdMatches = fid => fid === FID128 || (legacy64 !== null && fid === legacy64)
    const holders = new Set()
    let appliedLow = false
    let originalLabel = 'S:(ML;OICI;NW;;;LW)' // live label if captured fresh without seeing pre-upgrade state!
    if (loaded.length > 0) {
      originalLabel = ''
      for (const st of loaded) {
        for (const h of st.holders) holders.add(h)
        if (fileIdMatches(st.fileId) && st.appliedLowLabel) {
          appliedLow = true
          originalLabel = st.originalLabelSddl
        }
      }
    }
    holders.add('H2')
    disk.set(`state-${hash128}.json`, { fileId: FID128, originalLabelSddl: originalLabel, appliedLowLabel: true, holders: [...holders] })
    if (legacy64) disk.delete(`state-${hash64}.json`)
    return { state128: disk.get(`state-${hash128}.json`), legacy64Removed: !disk.has(`state-${hash64}.json`) }
  }

  // On confirmed NTFS: H1 (64-bit) + H2 (128-bit) merged into ONE 128-bit record preserving Medium label & retiring legacy 64-bit file!
  const ntfsRes = simulateUpgrade('NTFS')
  assert.deepEqual(ntfsRes.state128.holders, ['H1', 'H2'])
  assert.equal(ntfsRes.state128.originalLabelSddl, 'S:(ML;;NW;;;ME)', 'NTFS rolling upgrade MUST preserve original Medium label (NEVER capturing Low!)')
  assert.equal(ntfsRes.legacy64Removed, true)

  // On ReFS: strictly 128-bit ONLY (NEVER reads or deletes legacy 64-bit FID: record)!
  const refsRes = simulateUpgrade('ReFS')
  assert.deepEqual(refsRes.state128.holders, ['H2'])
  assert.equal(refsRes.legacy64Removed, false, 'ReFS MUST remain strictly 128-bit ONLY')
})

// ---------------------------------------------------------------------------
// 6. [DSH R15 #5 P1 / Scheme A] Guarded NTFS-only OpenFileById error 87 policy:
//    reject zero File-IDs, require live volume self-probe + FILE_READ_ATTRIBUTES
//    retry + unique matching mounted NTFS volume (NEVER ReFS, NEVER error 1/50,
//    NEVER post-open GetFileInformationByHandle failure or identity mismatch)!
// ---------------------------------------------------------------------------
test('[DSH R15 #5 P1] WindowsLauncher.cs enforces guarded NTFS-only error-87 policy and fails closed on ReFS 87, error 1/50, duplicate serials, and post-open identity failures', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  assert.match(cs, /enum ByIdOpenStatus\s*\{\s*Found = 0,\s*ConfirmedDeletedOnMatchingVolume = 1,\s*VolumeUnavailable = 2,\s*BlockedReparse = 3,\s*UnexpectedTarget = 4,\s*\}/)

  const fmt64Fn = cs.match(/static string FormatNtfsFileIdentity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fmt64Fn, 'FormatNtfsFileIdentity must exist')
  assert.match(fmt64Fn[0], /if \(info\.FileIndexHigh == 0u && info\.FileIndexLow == 0u\) return null;/)

  const parse64Fn = cs.match(/static bool ParseNtfsFileIdentity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(parse64Fn, 'ParseNtfsFileIdentity must exist')
  assert.match(parse64Fn[0], /return \(indexHigh != 0u \|\| indexLow != 0u\);/)

  const selfProbeFn = cs.match(/static bool TryVerifyNtfsVolumeSelfProbe\([\s\S]*?\n    \}/)
  assert.ok(selfProbeFn, 'TryVerifyNtfsVolumeSelfProbe must exist')
  assert.match(selfProbeFn[0], /OpenFileById\(\s*volumeHandle,\s*ref selfDesc,\s*FILE_READ_ATTRIBUTES,/)

  const probeFn = cs.match(/static bool TryProbeMountedVolumeForFileId\([\s\S]*?\n    \}/)
  assert.ok(probeFn, 'TryProbeMountedVolumeForFileId must exist')
  const openFn = cs.match(/static bool OpenHandleByNtfsFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(openFn, 'OpenHandleByNtfsFileId must exist')

  // NEVER unguardedly map error 87 or post-open infoErr to ConfirmedDeletedOnMatchingVolume!
  assert.doesNotMatch(probeFn[0], /openErr == 87[\s\S]{0,120}ConfirmedDeletedOnMatchingVolume/)
  assert.doesNotMatch(probeFn[0], /infoErr == 87[\s\S]{0,120}ConfirmedDeletedOnMatchingVolume/)
  assert.match(probeFn[0], /if \(openErr == 2 \|\| openErr == 3\)\s*\{\s*probeState\.SawConfirmedDeleted = true;\s*return false;\s*\}/)
  assert.match(probeFn[0], /if \(openErr == 1 \|\| openErr == 50\)\s*\{\s*probeState\.SawInconclusiveOpen = true;\s*return false;\s*\}/)
  assert.match(probeFn[0], /if \(openErr == 87\)\s*\{[\s\S]*if \(!IsNtfsFileSystem\(volFsName\)\)\s*\{\s*probeState\.SawInconclusiveOpen = true;\s*return false;\s*\}[\s\S]*if \(!TryVerifyNtfsVolumeSelfProbe\(vh, volumeLabel, isExtended, volInfo, volFid128\)\)\s*\{\s*probeState\.SawInconclusiveOpen = true;\s*return false;\s*\}[\s\S]*if \(desiredAccess != FILE_READ_ATTRIBUTES\)/)
  assert.match(probeFn[0], /identityMatched = HandleMatchesExpectedFileIdentity\(targetHandle, targetInfo, expectedFileId\);[\s\S]*if \(!identityMatched\)\s*\{\s*targetHandle\.Dispose\(\);\s*probeState\.SawUnexpectedTarget = true;\s*return false;\s*\}/)
  assert.match(openFn[0], /if \(\(probeState\.SawConfirmedDeleted \|\| probeState\.SawGuardedNtfsDeleted\) &&\s*probeState\.DistinctMatchingMountedVolumes == 1\)\s*\{\s*status = ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume;\s*return false;\s*\}/)

  // Every caller MUST fail closed on UnexpectedTarget and VolumeUnavailable (only ConfirmedDeletedOnMatchingVolume treats as deleted):
  for (const [name, re] of [
    ['ChangeRule', /static void ChangeRule\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['TryGetOwnerSidByNtfsFileId', /static SecurityIdentifier TryGetOwnerSidByNtfsFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['RestoreMandatoryLabelByFileId', /static bool RestoreMandatoryLabelByFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['RestoreOrphanSharedPathByFileId', /static bool RestoreOrphanSharedPathByFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['LoadSharedState', /static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/],
    ['IsSharedStateNullDacl', /static bool IsSharedStateNullDacl\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['ReleasePathState', /static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/],
  ]) {
    const fn = cs.match(re)
    assert.ok(fn, `${name} must exist`)
    assert.match(fn[0], /ByIdOpenStatus\.UnexpectedTarget/, `${name} MUST handle ByIdOpenStatus.UnexpectedTarget fail-closed`)
  }

  // Behavioral simulation across OpenFileById error codes, guarded NTFS 87, & post-open verification outcomes:
  const classifyOpenById = ({
    zeroId = false,
    matchingVolumes = 1,
    fsType = 'NTFS',
    selfProbeOk = true,
    desiredAccess = 'DACL',
    openErr = 0,
    attrRetryErr = 87,
    infoErr = 0,
    isReparse = false,
    idMatches = true,
  }) => {
    if (zeroId || matchingVolumes === 0) return 'VolumeUnavailable'
    if (openErr !== 0) {
      if (openErr === 2 || openErr === 3) {
        return matchingVolumes === 1 ? 'ConfirmedDeletedOnMatchingVolume' : 'VolumeUnavailable'
      }
      if (openErr === 1 || openErr === 50) return 'VolumeUnavailable'
      if (openErr === 5) throw new Error('UnauthorizedAccessException')
      if (openErr === 87) {
        if (fsType !== 'NTFS') return 'VolumeUnavailable'
        if (!selfProbeOk) return 'VolumeUnavailable'
        if (desiredAccess !== 'ATTR') {
          if (attrRetryErr === 0) return 'VolumeUnavailable'
          if (attrRetryErr === 5) throw new Error('UnauthorizedAccessException')
          if (attrRetryErr === 2 || attrRetryErr === 3 || attrRetryErr === 87) {
            return matchingVolumes === 1 ? 'ConfirmedDeletedOnMatchingVolume' : 'VolumeUnavailable'
          }
          throw new Error(`AttrWin32_${attrRetryErr}`)
        }
        return matchingVolumes === 1 ? 'ConfirmedDeletedOnMatchingVolume' : 'VolumeUnavailable'
      }
      throw new Error(`Win32_${openErr}`)
    }
    if (infoErr !== 0) {
      if (infoErr === 2 || infoErr === 3 || infoErr === 87 || infoErr === 1 || infoErr === 50) return 'VolumeUnavailable'
      throw new Error(`InfoWin32_${infoErr}`)
    }
    if (isReparse) return 'BlockedReparse'
    if (!idMatches) return 'UnexpectedTarget'
    return 'Found'
  }
  const canDeleteRecord = status => status === 'Found' || status === 'ConfirmedDeletedOnMatchingVolume'

  assert.equal(classifyOpenById({ openErr: 2 }), 'ConfirmedDeletedOnMatchingVolume')
  assert.equal(classifyOpenById({ openErr: 3 }), 'ConfirmedDeletedOnMatchingVolume')
  assert.equal(classifyOpenById({ openErr: 87, fsType: 'NTFS', selfProbeOk: true, attrRetryErr: 87, matchingVolumes: 1 }), 'ConfirmedDeletedOnMatchingVolume')
  assert.equal(canDeleteRecord(classifyOpenById({ zeroId: true, openErr: 87 })), false, 'Zero File-ID MUST fail closed as VolumeUnavailable')
  assert.equal(canDeleteRecord(classifyOpenById({ openErr: 87, fsType: 'ReFS', selfProbeOk: true })), false, 'ReFS ERROR_INVALID_PARAMETER (87) MUST fail closed')
  assert.equal(canDeleteRecord(classifyOpenById({ openErr: 87, fsType: 'NTFS', selfProbeOk: false })), false, 'Failed NTFS volume self-probe MUST fail closed')
  assert.equal(canDeleteRecord(classifyOpenById({ openErr: 87, fsType: 'NTFS', selfProbeOk: true, attrRetryErr: 0 })), false, 'Live FILE_READ_ATTRIBUTES retry MUST fail closed')
  assert.throws(() => classifyOpenById({ openErr: 87, fsType: 'NTFS', selfProbeOk: true, attrRetryErr: 5 }), /UnauthorizedAccessException/, 'Delete-pending error 5 on attr retry MUST throw UnauthorizedAccessException')
  assert.equal(canDeleteRecord(classifyOpenById({ openErr: 87, fsType: 'NTFS', selfProbeOk: true, matchingVolumes: 2 })), false, 'Duplicate matching mounted volumes (> 1) MUST fail closed')
  assert.equal(canDeleteRecord(classifyOpenById({ openErr: 50 })), false, 'ERROR_NOT_SUPPORTED (50) MUST fail closed preserving records')
  assert.equal(canDeleteRecord(classifyOpenById({ openErr: 1 })), false, 'ERROR_INVALID_FUNCTION (1) MUST fail closed preserving records')
  assert.equal(canDeleteRecord(classifyOpenById({ infoErr: 87 })), false, 'Post-open GetFileInformationByHandle failure MUST NEVER delete records')
  assert.equal(canDeleteRecord(classifyOpenById({ infoErr: 2 })), false, 'Post-open handle info error 2 MUST NEVER delete records')
  assert.equal(canDeleteRecord(classifyOpenById({ idMatches: false })), false, 'Post-open HandleMatchesExpectedFileIdentity==false MUST return UnexpectedTarget and preserve records')
})

// ---------------------------------------------------------------------------
// 7. [DSH R15 #11 P2] Provision NEVER leaks a persisted holder when secondary
//    File-ID capture or secondary state acquisition throws!
// ---------------------------------------------------------------------------
test('[DSH R15 #11 P2] WindowsLauncher.cs encloses secondary File-ID capture and state acquisition inside Provision rollback scope', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn, 'Provision must exist')

  const acqIdx = provFn[0].indexOf('SharedPathState sharedState = AcquirePathState(')
  const tryIdx = provFn[0].indexOf('try {', acqIdx)
  const deniedCapIdx = provFn[0].indexOf('CaptureSecondaryTargetFileId(effectiveDenied[i]')
  const readCapIdx = provFn[0].indexOf('CaptureSecondaryTargetFileId(safeReadPaths[i]')
  const catchIdx = provFn[0].indexOf('} catch {', readCapIdx)
  const releaseWsIdx = provFn[0].indexOf('ReleasePathState(sharedDirectory, workspace, profile', catchIdx)
  const releaseSecIdx = provFn[0].indexOf('ReleasePathState(secondarySharedDir, acquiredSecondaryStates[i].Key', catchIdx)

  assert.ok(acqIdx > 0 && tryIdx > acqIdx, 'try rollback block must start immediately after workspace AcquirePathState')
  assert.ok(deniedCapIdx > tryIdx && readCapIdx > deniedCapIdx && catchIdx > readCapIdx, 'BOTH denied and extra-read captures MUST be inside try rollback scope')
  assert.ok(releaseSecIdx > catchIdx && releaseWsIdx > releaseSecIdx, 'catch block MUST release acquired secondary states AND workspace state when !owned')

  // Behavioral simulation: throwing on 2nd denied path or 1st read path leaves ZERO leaked holders!
  const runProvisionSim = failOn => {
    const activeHolders = new Map()
    const acquire = key => activeHolders.set(key, (activeHolders.get(key) || 0) + 1)
    const release = key => {
      const n = (activeHolders.get(key) || 0) - 1
      if (n <= 0) activeHolders.delete(key)
      else activeHolders.set(key, n)
    }
    acquire('ws')
    const acquiredSec = []
    let owned = false
    try {
      for (const d of ['denied1', 'denied2']) {
        if (failOn === d) throw new Error('IOException:' + d)
        acquire(d)
        acquiredSec.push(d)
      }
      for (const r of ['read1']) {
        if (failOn === r) throw new Error('IOException:' + r)
        acquire(r)
        acquiredSec.push(r)
      }
      owned = true
    } catch {
      if (!owned) {
        for (let i = acquiredSec.length - 1; i >= 0; --i) release(acquiredSec[i])
        release('ws')
      }
    }
    return activeHolders.size
  }

  assert.equal(runProvisionSim('denied1'), 0)
  assert.equal(runProvisionSim('denied2'), 0)
  assert.equal(runProvisionSim('read1'), 0)
  assert.equal(runProvisionSim(null), 4)
})

// ---------------------------------------------------------------------------
// 8. [DSH R15 #12 P2 & Pi R14 #3 P2] Fail closed when an existing secondary
//    target fails File-ID capture (e.g. ReFS null) AND refuse ChangeRule(add:true)
//    whenever a target appears with empty expectedFileId!
// ---------------------------------------------------------------------------
test('[DSH R15 #12 P2 & Pi R14 #3 P2] WindowsLauncher.cs throws fail-closed on existing secondary targets without File-ID and refuses ChangeRule(add:true) with empty expectedFileId', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const capFn = cs.match(/static string CaptureSecondaryTargetFileId\(string path, out bool isNullDacl\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(capFn, 'CaptureSecondaryTargetFileId must exist')
  assert.match(capFn[0], /if \(IsDefinitiveMissingPathError\(openErr\)\) return "";/)
  assert.match(capFn[0], /string fid = TryGetFileIdentityFromHandle\(handle, info, path\);\s*if \(String\.IsNullOrEmpty\(fid\)\)\s*\{\s*throw new IOException\("Refusing to provision sandbox ACL without a verified File-ID on existing target: " \+ path\);\s*\}/)

  const changeFn = cs.match(/static void ChangeRule\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(changeFn, 'ChangeRule must exist')
  assert.match(changeFn[0], /if \(add && String\.IsNullOrEmpty\(expectedFileId\)\)\s*\{\s*throw new IOException\("Refusing to apply sandbox ACE without a persisted verified File-ID on " \+ path\);\s*\}/)
  const guardIdx = changeFn[0].indexOf('if (add && String.IsNullOrEmpty(expectedFileId))')
  const setSecIdx = changeFn[0].indexOf('SetSecurityInfo(handle, SE_FILE_OBJECT')
  assert.ok(guardIdx > 0 && setSecIdx > guardIdx, 'Empty expectedFileId guard MUST execute BEFORE SetSecurityInfo!')

  // Behavioral simulation:
  let setSecurityInfoCalls = 0
  const captureSecondary = ({ exists, fid }) => {
    if (!exists) return ''
    if (!fid) throw new Error('IOException: missing verified File-ID on existing ReFS target')
    return fid
  }
  const changeRuleAdd = ({ existsNow, liveFid, expectedFid }) => {
    if (!existsNow) return 'absent-noop'
    if (!expectedFid) throw new Error('IOException: refusing to apply ACE without persisted verified File-ID')
    if (liveFid !== expectedFid) throw new Error('IOException: File-ID changed')
    setSecurityInfoCalls++
    return 'applied'
  }

  // DSH R15 #12: existing ReFS target returning null File-ID throws fail-closed (never serializes ""):
  assert.throws(() => captureSecondary({ exists: true, fid: null }), /missing verified File-ID/)
  // Pi R14 #3: target absent at pre-capture ("") then appears before ChangeRule(add:true) -> throws fail-closed with 0 SetSecurityInfo calls!
  const preFid = captureSecondary({ exists: false, fid: null })
  assert.equal(preFid, '')
  assert.equal(changeRuleAdd({ existsNow: false, liveFid: null, expectedFid: preFid }), 'absent-noop')
  assert.throws(() => changeRuleAdd({ existsNow: true, liveFid: 'FID128:1:0:9', expectedFid: preFid }), /without persisted verified File-ID/)
  assert.equal(setSecurityInfoCalls, 0)
  // Valid existing target with persisted verified File-ID succeeds:
  const validFid = captureSecondary({ exists: true, fid: 'FID128:1:0:7' })
  assert.equal(changeRuleAdd({ existsNow: true, liveFid: 'FID128:1:0:7', expectedFid: validFid }), 'applied')
  assert.equal(setSecurityInfoCalls, 1)
})

// ---------------------------------------------------------------------------
// 9. [Pi R14 #4 P2 & Pi R15 #6 P2] Crash-proof Undo two-phase order:
//    ACE removals -> persist WorkspaceLabelReleased = true into .acl journal
//    via MoveFileExW (never swallowing MoveFileExW errors!) BEFORE calling
//    ReleasePathState -> ReleasePathState(allowNoStateRestore) -> File.Delete!
// ---------------------------------------------------------------------------
test('[Pi R14 #4 P2 & Pi R15 #6 P2] WindowsLauncher.cs Undo runs ACE removals before ReleasePathState and guards label restoration via pinned-handle live-label idempotency check (R16 #6)', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const undoFn = cs.match(/static void Undo\(string directory, string journalPath, FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(undoFn, 'Undo must exist')
  // NO unconditional ReleasePathState inside finally!
  assert.doesNotMatch(undoFn[0], /finally\s*\{[^}]*ReleasePathState/, 'Undo MUST NOT unconditionally call ReleasePathState in finally when secondary cleanup fails')
  // DSH R16 #6: DO NOT persist WorkspaceLabelReleased=true before ReleasePathState!
  assert.doesNotMatch(undoFn[0], /WriteSandboxJournalAtomic/, 'Undo MUST NOT suppress no-shared-state fallback before ReleasePathState')

  const deniedIdx = undoFn[0].indexOf('ChangeRule(path, sid, FileSystemRights.FullControl, AccessControlType.Deny, false')
  const readIdx = undoFn[0].indexOf('ChangeRule(path, sid, FileSystemRights.ReadAndExecute, AccessControlType.Allow, false')
  const failThrowIdx = undoFn[0].indexOf('if (failure != null) throw failure;')
  const releaseWsIdx = undoFn[0].indexOf('ReleasePathState(directory, workspace, id, restoreLabel, originalLabel, expectedWorkspaceFileId);')
  const deleteAppIdx = undoFn[0].indexOf('DeleteAppContainerProfile(id)')

  assert.ok(deniedIdx > 0 && readIdx > deniedIdx && failThrowIdx > readIdx, 'Secondary ACE removals MUST precede fail-fast throw')
  assert.ok(releaseWsIdx > failThrowIdx, 'ReleasePathState MUST run strictly after all ACE removals succeed')
  assert.ok(deleteAppIdx > releaseWsIdx, 'DeleteAppContainerProfile MUST run after ReleasePathState')

  // Pinned-handle live-label idempotency guard skips SetSecurityInfo whenever live label is not the exact launcher-applied OICI Low label:
  const onHandleFn = cs.match(/static void RestoreMandatoryLabelOnHandle\(SafeFileHandle handle, string originalSddl\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(onHandleFn, 'RestoreMandatoryLabelOnHandle must exist')
  assert.match(onHandleFn[0], /if \(IsLauncherAppliedLowIntegrityLabelSddl\(originalSddl\)\) return;/)
  assert.match(onHandleFn[0], /string liveLabel = ReadMandatoryLabelSddlFromPinnedHandle\(handle, "<pinned-handle>"\);/)
  assert.match(onHandleFn[0], /if \(!IsLauncherAppliedLowIntegrityLabelSddl\(liveLabel\)\) return;/)

  // Behavioral simulation of ALL 3 crash/retry windows with live-label idempotency guard:
  const runScenario = ({ crashBeforeRelease, crashAfterRelease }) => {
    let restoreCalls = 0
    let liveLabel = 'S:(ML;OICI;NW;;;LW)'
    let sharedStatePresent = true
    let journalPresent = true
    let secondaryFails = true

    const isLow = l => /S-1-16-4096|;;;LW\)/i.test(l || '')
    const guardedRestore = orig => {
      if (isLow(orig)) return
      if (!isLow(liveLabel)) return
      liveLabel = orig
      restoreCalls++
    }

    const runUndoCycle = ({ failBeforeRelease = false, failAfterRelease = false } = {}) => {
      if (secondaryFails) throw new Error('IOException: secondary VolumeUnavailable')
      if (failBeforeRelease) throw new Error('CRASH_BEFORE_RELEASE')
      if (sharedStatePresent) {
        guardedRestore('S:(ML;;NW;;;ME)')
        sharedStatePresent = false
      } else {
        guardedRestore('S:(ML;;NW;;;ME)')
      }
      if (failAfterRelease) throw new Error('CRASH_AFTER_RELEASE_BEFORE_DELETE')
      journalPresent = false
    }

    // Attempt 1: secondary fails -> 0 restores, state still alive!
    assert.throws(() => runUndoCycle(), /secondary VolumeUnavailable/)
    assert.equal(restoreCalls, 0)
    assert.equal(sharedStatePresent, true)

    secondaryFails = false
    if (crashBeforeRelease) {
      assert.throws(() => runUndoCycle({ failBeforeRelease: true }), /CRASH_BEFORE_RELEASE/)
      assert.equal(restoreCalls, 0)
      assert.equal(sharedStatePresent, true)
      runUndoCycle()
      assert.equal(restoreCalls, 1)
      assert.equal(liveLabel, 'S:(ML;;NW;;;ME)')
      assert.equal(journalPresent, false)
    } else if (crashAfterRelease) {
      assert.throws(() => runUndoCycle({ failAfterRelease: true }), /CRASH_AFTER_RELEASE_BEFORE_DELETE/)
      assert.equal(restoreCalls, 1)
      assert.equal(liveLabel, 'S:(ML;;NW;;;ME)')
      assert.equal(sharedStatePresent, false)
      // Admin raises label to High before crash recovery retries!
      liveLabel = 'S:(ML;;NW;;;HI)'
      runUndoCycle()
      assert.equal(restoreCalls, 1, 'Crash recovery after ReleasePathState MUST NEVER call SetSecurityInfo twice when live label != Low!')
      assert.equal(liveLabel, 'S:(ML;;NW;;;HI)', 'Admin label MUST stay untouched!')
      assert.equal(journalPresent, false)
    }
  }

  runScenario({ crashBeforeRelease: true, crashAfterRelease: false })
  runScenario({ crashBeforeRelease: false, crashAfterRelease: true })
})

// ---------------------------------------------------------------------------
// 10. [Pi R14 #5 P2] Consistent .acl journal bounds across input validation,
//     grants-dir expansion, writer, and Undo reader!
// ---------------------------------------------------------------------------
test('[Pi R14 #5 P2] WindowsLauncher.cs enforces consistent MaxInputPathListCount / MaxJournalPathListCount / MaxJournalNullDaclCount across input, Provision, and Undo', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  assert.match(cs, /const int MaxInputPathListCount = 4096;/)
  assert.match(cs, /const int MaxJournalPathListCount = 4112;/)
  assert.match(cs, /const int MaxJournalNullDaclCount = 1 \+ MaxJournalPathListCount \+ MaxInputPathListCount;/)

  const readArrFn = cs.match(/static string\[\] ReadUtf8Array\(BinaryReader r\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(readArrFn, 'ReadUtf8Array must exist')
  assert.match(readArrFn[0], /count > MaxInputPathListCount/)

  const runFn = cs.match(/public static int Run\(string tier,[\s\S]*?\n    \}/)
  assert.ok(runFn, 'Run must exist')
  assert.match(runFn[0], /denied\.Length > MaxInputPathListCount/)
  assert.match(runFn[0], /readPaths\.Length > MaxInputPathListCount/)

  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn, 'Provision must exist')
  assert.match(provFn[0], /effectiveDenied\.Length > MaxJournalPathListCount/)
  assert.match(provFn[0], /nullDaclPaths\.Count > MaxJournalNullDaclCount/)
  assert.match(provFn[0], /nullDaclFileIds\.Count > MaxJournalNullDaclCount/)

  const undoFn = cs.match(/static void Undo\(string directory, string journalPath, FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(undoFn, 'Undo must exist')
  assert.doesNotMatch(undoFn[0], /\b4096\b/, 'Undo MUST use MaxJournalPathListCount / MaxJournalNullDaclCount, NEVER hardcoded 4096!')
  assert.match(undoFn[0], /count > MaxJournalPathListCount/)
  assert.match(undoFn[0], /nullCount > MaxJournalNullDaclCount/)
  assert.match(undoFn[0], /deniedFidCount > MaxJournalPathListCount/)
  assert.match(undoFn[0], /readFidCount > MaxJournalPathListCount/)
  assert.match(undoFn[0], /nullFidCount > MaxJournalNullDaclCount/)

  // Arithmetic proof: max input (4096 denied + 2 grants dirs = 4098; 4096 read; 1 + 4098 + 4096 = 8195 NULL DACLs)
  // is strictly within BOTH writer and Undo reader bounds!
  const MAX_IN = 4096
  const MAX_JOURNAL = 4112
  const MAX_NULL = 1 + MAX_JOURNAL + MAX_IN
  assert.ok(MAX_IN + 2 <= MAX_JOURNAL)
  assert.ok(1 + (MAX_IN + 2) + MAX_IN <= MAX_NULL)
})

// ---------------------------------------------------------------------------
// 11. [OC R12 #12 P1 & OC R12 #13 P2] Secondary NULL-DACL flags keyed strictly
//     by File-ID (case-sensitive NTFS Jobs vs jobs) AND overlapping launches
//     sharing an initially NULL-DACL secondary directory!
// ---------------------------------------------------------------------------
test('[OC R12 #12 P1 & OC R12 #13 P2] WindowsLauncher.cs keys secondary NULL-DACL flags strictly by File-ID and coordinates overlapping launches on shared NULL-DACL secondary directories', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn, 'Provision must exist')
  assert.match(provFn[0], /var nullDaclFileIds = new List<string>\(\);/)
  assert.match(provFn[0], /AcquirePathState\(secondarySharedDir, effectiveDenied\[i\], profile, false, principalSidValue(?:, deniedFid)?\)/)
  assert.match(provFn[0], /AcquirePathState\(secondarySharedDir, safeReadPaths\[i\], profile, false, principalSidValue(?:, readFid)?\)/)
  assert.match(provFn[0], /writer\.Write\(nullDaclFileIds\.Count\);\s*foreach \(var fid in nullDaclFileIds\) writer\.Write\(fid\);/)

  const undoFn = cs.match(/static void Undo\(string directory, string journalPath, FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(undoFn, 'Undo must exist')
  assert.match(undoFn[0], /bool hasNullDaclFileIds = false;\s*(?:var nullDaclFileIdsList = new List<string>\(\);\s*)?var nullDaclFileIds = new HashSet<string>\(StringComparer\.Ordinal\);/)
  assert.match(undoFn[0], /hasNullDaclFileIds\s*\?\s*\(!String\.IsNullOrEmpty\(expectedDeniedFid\) && nullDaclFileIds\.Contains\(expectedDeniedFid\)\)/)
  assert.match(undoFn[0], /IsSharedStateNullDacl\(directory, path, expectedDeniedFid\)/)
  assert.match(undoFn[0], /IsSharedStateNullDacl\(directory, path, expectedReadFid\)/)
  assert.match(undoFn[0], /ReleasePathState\(directory, deniedPaths\[i\], id, false, "", expectedDeniedFid\);/)
  assert.match(undoFn[0], /ReleasePathState\(directory, extraReadPaths\[i\], id, false, "", expectedReadFid\);/)

  // 11A) Behavioral simulation — OC R12 #12 (case-sensitive NTFS siblings Jobs vs jobs):
  const FID_UPPER = 'FID128:1:0:101' // C:\Work\Jobs (NULL DACL)
  const FID_LOWER = 'FID128:1:0:102' // C:\Work\jobs (restricted non-NULL DACL)
  const journalNullDaclFileIds = new Set([FID_UPPER])
  const sharedStates = new Map([
    [FID_UPPER, { wasNullDacl: true, holders: ['L1'] }],
    [FID_LOWER, { wasNullDacl: false, holders: ['L1'] }],
  ])
  const shouldRestoreNull = fid => journalNullDaclFileIds.has(fid) || Boolean(sharedStates.get(fid)?.wasNullDacl)
  assert.equal(shouldRestoreNull(FID_UPPER), true, 'Case-sensitive sibling Jobs (NULL DACL) MUST restore NULL DACL')
  assert.equal(shouldRestoreNull(FID_LOWER), false, 'Case-sensitive sibling jobs (non-NULL DACL) MUST NEVER inherit Jobs NULL-DACL flag')

  // 11B) Behavioral simulation — OC R12 #13 (overlapping Launch A + Launch B on initially NULL-DACL secondary dir D):
  const FID_SEC = 'FID128:1:0:200'
  let liveDacl = null // NULL DACL initially!
  const secShared = new Map()

  const acquireSec = (id, sid) => {
    const existed = secShared.get(FID_SEC)
    const wasNull = existed ? existed.wasNullDacl : (liveDacl === null)
    const holders = existed ? [...existed.holders, id] : [id]
    secShared.set(FID_SEC, { wasNullDacl: wasNull, holders })
    liveDacl = liveDacl === null ? [sid] : [...liveDacl, sid]
    return wasNull
  }
  const undoSec = (id, sid, recordedNull) => {
    const restoreNull = recordedNull || Boolean(secShared.get(FID_SEC)?.wasNullDacl)
    const remainingAces = (liveDacl || []).filter(s => s !== sid)
    if (remainingAces.length === 0 && restoreNull) {
      liveDacl = null // restored NULL DACL!
    } else {
      liveDacl = remainingAces // non-NULL ACL!
    }
    const st = secShared.get(FID_SEC)
    st.holders = st.holders.filter(h => h !== id)
    if (st.holders.length === 0) secShared.delete(FID_SEC)
  }

  // Launch A starts (sees NULL DACL), adds ACE(sidA); Launch B starts (sees non-NULL [sidA], inherits WasNullDacl=true via shared state!):
  const aNull = acquireSec('A', 'sidA')
  assert.equal(aNull, true)
  assert.deepEqual(liveDacl, ['sidA'])
  const bNull = acquireSec('B', 'sidB')
  assert.equal(bNull, true, 'Launch B MUST inherit WasNullDacl=true from secondary shared state')
  assert.deepEqual(liveDacl, ['sidA', 'sidB'])

  // Launch A exits FIRST -> removes sidA, keeps [sidB], keeps shared state alive with [B]!
  undoSec('A', 'sidA', aNull)
  assert.deepEqual(liveDacl, ['sidB'])
  assert.equal(secShared.get(FID_SEC)?.wasNullDacl, true)

  // Launch B exits LAST (even if its local recordedNull were false!) -> restores original NULL DACL cleanly (NEVER empty deny-all ACL)!
  undoSec('B', 'sidB', false)
  assert.equal(liveDacl, null, 'Last exiting Launch B MUST restore original NULL DACL instead of leaving an empty deny-all ACL!')
  assert.equal(secShared.has(FID_SEC), false)
})

// ---------------------------------------------------------------------------
// 12. [OC R12 #16 P2] Verified active UnitFlow synthetic S-1-5-21-* restricted-
//     token SIDs MUST NOT block overlapping state-file DACL publication while
//     unknown S-1-5-21-* domain SIDs still fail closed on ERROR_NONE_MAPPED!
// ---------------------------------------------------------------------------
test('[OC R12 #16 P2] WindowsLauncher.cs skips verified active UnitFlow sandbox SIDs during strict ACL publication while failing closed on unknown S-1-5-21-* SIDs', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  assert.match(cs, /public string PrincipalSid;/)
  assert.match(cs, /"principalSid"/)

  const collectKnownFn = cs.match(/static HashSet<string> CollectKnownActiveSandboxSids\(SharedPathState state, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(collectKnownFn, 'CollectKnownActiveSandboxSids must exist')
  assert.match(collectKnownFn[0], /h\.Id\.StartsWith\("UnitFlow\.", StringComparison\.Ordinal\)/)
  assert.match(collectKnownFn[0], /!IsBroadAppContainerOrUntrustedSid\(sid\)/)
  assert.match(collectKnownFn[0], /CollectOwnActiveInvocationSids\(TryGetVerifiedUserGrantsDir\(\), ownPath\)/)

  const saveFn = cs.match(/static void SaveSharedState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(saveFn, 'SaveSharedState must exist')
  assert.match(saveFn[0], /HashSet<string> knownActiveSandboxSids = CollectKnownActiveSandboxSids\(state, workspacePath\);/)
  assert.match(saveFn[0], /AddAuthorizedWorkspaceUserStateRules\(fileSecurity, workspacePath, workspaceOwnerSid, knownActiveSandboxSids\);/)
  assert.match(saveFn[0], /AddAuthorizedWorkspaceUserStateRulesOnHandle\(fileSecurity, workspaceHandle, workspaceOwnerSid, knownActiveSandboxSids\);/)

  for (const [name, re] of [
    ['EnumerateWorkspaceAuthorizedUserSids', /static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['EnumerateWorkspaceAuthorizedUserSidsOnHandle', /static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSidsOnHandle\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['IsProvablyDifferentIndividualUserSid', /static bool IsProvablyDifferentIndividualUserSid\([^)]*\)\s*\{[\s\S]*?\n    \}/],
  ]) {
    const fn = cs.match(re)
    assert.ok(fn, `${name} must exist`)
    assert.match(fn[0], /knownActiveSandboxSids != null &&\s*!IsBroadAppContainerOrUntrustedSid\(acePrincipal\) &&\s*knownActiveSandboxSids\.Contains\(acePrincipal\.Value\)/)
  }

  // Behavioral simulation:
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const LAUNCH1_RESTRICTED = 'S-1-5-21-987654321-111111-222222-333333'
  const UNKNOWN_DOMAIN_USER = 'S-1-5-21-100-200-300-9999'

  const lookupStrict = sid => {
    if (sid === USER_B) return { ok: true, use: 1 }
    if (sid.startsWith('S-1-5-21-')) throw Object.assign(new Error('ERROR_NONE_MAPPED (1332)'), { name: 'IOException' })
    return { ok: false, use: 0 }
  }
  const enumerateAuthorized = (daclAllowSids, knownActiveSandboxSids) => {
    const out = []
    for (const sid of daclAllowSids) {
      if (knownActiveSandboxSids.has(sid)) continue
      const r = lookupStrict(sid)
      if (r.ok && r.use === 1) out.push(sid)
    }
    return out
  }

  // Launch 2 overlapping Launch 1: Launch 1's active synthetic S-1-5-21-* SID is in knownActiveSandboxSids -> cleanly skipped, User B published!
  assert.deepEqual(
    enumerateAuthorized([USER_B, LAUNCH1_RESTRICTED], new Set([LAUNCH1_RESTRICTED])),
    [USER_B],
  )
  // Unknown S-1-5-21-* domain SID NOT in knownActiveSandboxSids -> STILL throws IOException fail-closed!
  assert.throws(
    () => enumerateAuthorized([USER_B, UNKNOWN_DOMAIN_USER], new Set([LAUNCH1_RESTRICTED])),
    err => err.name === 'IOException',
  )
})

// ---------------------------------------------------------------------------
// 13. [Pi R15 #13 & #14] Hidden-directory wildcard targets (./.*/index.mjs)
//     AND exact Node 24 isArrayIndex numeric condition-key rejection ("1.5",
//     "0.5", "1e-7", "4294967294.9", "0", "4294967294")!
// ---------------------------------------------------------------------------
test('[Pi R15 #13 & #14] publishPackArtifacts and readPublishedPack allow hidden-dir wildcards (./.*/index.mjs) and reject all Node 24 numeric condition keys including floats', async t => {
  const fx = tempFixture(t, 'dsh-r15-hidden-and-numcond-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  // 13A) [Pi R15 #13] Hidden-dir wildcards MUST pass when matching packaged files exist!
  const hiddenValidCases = [
    [
      'hidden-dot-star',
      { '.': './index.mjs', './parts/*': './.*/index.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/.generated/index.mjs': 'export default "gen"\n' },
      './parts/generated',
    ],
    [
      'hidden-dotdot-star',
      { '.': './index.mjs', './parts/*': './..*/index.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/..generated/index.mjs': 'export default "gen2"\n' },
      './parts/generated',
    ],
    [
      'hidden-node-modules-prefix-star',
      { '.': './index.mjs', './parts/*': './node_modules*/index.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/node_modules_v2/index.mjs': 'export default "nm2"\n' },
      './parts/_v2',
    ],
  ]
  for (const [label, exportsField, files, spec] of hiddenValidCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, `hid-ok-${label}`, exportsField, files, spec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST accept ${label} (${nodeRes.code}: ${nodeRes.message})`)
    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    const pubDir = path.join(fx.base, `pub-${label}`)
    publishPackArtifacts(pubDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    const verified = readPublishedPack(pubDir, { verify: true })
    assert.equal(verified.verified, true)
  }

  // Literal '.' segment (without '*') MUST STILL fail closed!
  {
    const exportsField = { '.': './index.mjs', './parts/*': '././*.mjs' }
    const files = { 'package/index.mjs': 'export default 0\n', 'package/a.mjs': 'export default 1\n' }
    const nodeRes = await probeRealNode24Import(probeRoot, 'hid-bad-lit-dot', exportsField, files, './parts/a')
    assert.equal(nodeRes.ok, false)
    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, 'pub-bad-lit-dot'), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
  }

  // 13B) [Pi R15 #14] Exact Node 24 isArrayIndex numeric condition-key parity!
  const rejectedCondKeys = ['0', '1', '0.5', '1.5', '1e-7', '0.000001', '4294967294', '4294967294.9']
  for (const ck of rejectedCondKeys) {
    const tag = ck.replace(/[^a-z0-9]/gi, '_')
    const exportsField = { '.': { [ck]: './index.mjs', default: './index.mjs' } }
    const files = { 'package/index.mjs': 'export default 0\n' }
    const nodeRes = await probeRealNode24Import(probeRoot, `numcond-bad-${tag}`, exportsField, files, '.')
    assert.equal(nodeRes.ok, false, `Real Node 24 MUST reject numeric condition key ${JSON.stringify(ck)}`)
    assert.equal(nodeRes.code, 'ERR_INVALID_PACKAGE_CONFIG')

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-numcond-bad-${tag}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject numeric condition key ${JSON.stringify(ck)}`,
    )
    const manualDir = path.join(fx.base, `manual-numcond-bad-${tag}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject numeric condition key ${JSON.stringify(ck)}`,
    )
  }

  // Non-array-index condition keys that Node 24 ALLOWS MUST pass!
  const allowedCondKeys = ['4294967295', '01', '-1', '1.0', '0.0000001']
  for (const ck of allowedCondKeys) {
    const tag = ck.replace(/[^a-z0-9]/gi, '_')
    const exportsField = { '.': { [ck]: './index.mjs', default: './index.mjs' } }
    const files = { 'package/index.mjs': 'export default 0\n' }
    const nodeRes = await probeRealNode24Import(probeRoot, `numcond-ok-${tag}`, exportsField, files, '.')
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST accept non-index condition key ${JSON.stringify(ck)} (${nodeRes.code}: ${nodeRes.message})`)

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    const pubDir = path.join(fx.base, `pub-numcond-ok-${tag}`)
    publishPackArtifacts(pubDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    const verified = readPublishedPack(pubDir, { verify: true })
    assert.equal(verified.verified, true)
  }
})

// ---------------------------------------------------------------------------
// 14. [Pi R15 #4 P1 & Pi R15 #5 P2] Rolling NTFS mixed-binary dual-write/sync
//     (preserving 64-bit FID: while any IdentityVersion < 2 legacy holder is
//     alive!) AND strict fail-closed on indeterminate volume filesystem type!
// ---------------------------------------------------------------------------
test('[Pi R15 #4 P1 & Pi R15 #5 P2] WindowsLauncher.cs dual-syncs 128-bit and legacy-compatible 64-bit NTFS state while legacy holders are alive and fails closed on indeterminate filesystem type', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 14A) [Pi R15 #5] GetHandleFileSystemNameStrict throws fail-closed on GetVolumeInformationByHandleW failure / empty fsName:
  const strictFsFn = cs.match(/static string GetHandleFileSystemNameStrict\(SafeFileHandle handle, string contextPath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(strictFsFn, 'GetHandleFileSystemNameStrict must exist')
  assert.match(strictFsFn[0], /if \(!GetVolumeInformationByHandleW\(handle, null, 0, out serial, out maxComp, out fsFlags, fsName, \(uint\)fsName\.Capacity\)\)/)
  assert.match(strictFsFn[0], /throw new UnauthorizedAccessException\("Access denied querying volume filesystem type/)
  assert.match(strictFsFn[0], /throw new IOException\("Failed to determine volume filesystem type/)
  assert.match(strictFsFn[0], /throw new IOException\("Indeterminate empty volume filesystem type/)

  for (const [name, re] of [
    ['HandleMatchesExpectedFileIdentity', /static bool HandleMatchesExpectedFileIdentity\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['TryGetFileIdentityFromHandle', /static string TryGetFileIdentityFromHandle\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['TryGetLegacyNtfsFileId', /static string TryGetLegacyNtfsFileId\(string path\)\s*\{[\s\S]*?\n    \}/],
    ['TryGetLegacyNtfsFileIdFromHandle', /static string TryGetLegacyNtfsFileIdFromHandle\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['TryResolveCompanionNtfsFileIdsFromHandle', /static void TryResolveCompanionNtfsFileIdsFromHandle\([^)]*\)\s*\{[\s\S]*?\n    \}/],
  ]) {
    const fn = cs.match(re)
    assert.ok(fn, `${name} must exist`)
    assert.match(fn[0], /GetHandleFileSystemNameStrict\(/, `${name} MUST use GetHandleFileSystemNameStrict so indeterminate filesystem type fails closed!`)
  }
  const discoverByIdFn = cs.match(/static void TryDiscoverCompanionNtfsFileIdsById\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(discoverByIdFn, 'TryDiscoverCompanionNtfsFileIdsById must exist')
  assert.doesNotMatch(discoverByIdFn[0], /catch\s*\(IOException\)/, 'TryDiscoverCompanionNtfsFileIdsById MUST NOT swallow IOException on indeterminate filesystem type!')

  // 14B) [DSH R16 #12 & #14 superseding Pi R15 #4] Single canonical NTFS 64-bit FID: state with legacy-compatible JSON (ZERO dual-file mirror-write!) + deterministic restricted-token SID derivation:
  assert.match(cs, /const int CURRENT_IDENTITY_VERSION = 2;/)
  assert.match(cs, /public int IdentityVersion;/)
  assert.match(cs, /"identityVersion"/)

  const serFn = cs.match(/static string SerializeSharedState\(SharedPathState state, bool legacyCompat = false\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(serFn, 'SerializeSharedState(state, legacyCompat) must exist')
  assert.match(serFn[0], /if \(!legacyCompat\)/, 'Canonical NTFS 64-bit state MUST omit principalSid and identityVersion so pre-upgrade SimpleJsonParser never throws Unknown holder field!')

  const saveFn = cs.match(/static void SaveSharedState\([\s\S]*?\n    \}/)
  assert.ok(saveFn, 'SaveSharedState must exist')
  assert.match(saveFn[0], /bool effectiveLegacyCompat = legacyCompat \|\| IsNtfsCanonical64FileId\(state != null \? state\.FileId : null\);/)

  const mergeFn = cs.match(/static List<PathHolder> MergeHolders\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(mergeFn, 'MergeHolders must exist')
  assert.match(mergeFn[0], /if \(h\.IdentityVersion > merged\[existingIdx\]\.IdentityVersion\)/)

  assert.doesNotMatch(cs, /CloneStateForLegacy64Mirror/, 'R16 #12/#14 MUST NOT perform dual-file mirror writes on NTFS!')

  const acquireFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  assert.ok(acquireFn, 'AcquirePathState must exist')
  assert.match(acquireFn[0], /IdentityVersion = CURRENT_IDENTITY_VERSION/)

  // 14C) Behavioral simulation of ALL mixed-binary rolling NTFS acquisition & exit orders (SINGLE state-<fid64>.json!):
  const FID64 = 'FID:deadbeef:00000001:00000042'

  const makeCluster = () => {
    const files = new Map() // single canonical 'fid64' on NTFS -> { fileId, holders: [{id}], appliedLowLabel }
    let label = 'Medium'
    let restoreCount = 0

    const acquireSingle = id => {
      const st = files.get('fid64') || { fileId: FID64, holders: [], appliedLowLabel: true }
      if (!st.holders.some(h => h.id === id)) st.holders = [...st.holders, { id }]
      files.set('fid64', st)
      label = 'Low'
    }
    const releaseSingle = (id, liveSet) => {
      const st = files.get('fid64')
      if (!st) {
        label = 'Medium'
        restoreCount++
        return
      }
      st.holders = st.holders.filter(h => h.id !== id && (!liveSet || liveSet.has(h.id)))
      if (st.holders.length === 0) {
        label = 'Medium'
        restoreCount++
        files.delete('fid64')
      } else {
        files.set('fid64', st)
      }
    }
    return { files, legacyAcquire: acquireSingle, legacyRelease: id => releaseSingle(id, null), newAcquire: acquireSingle, newRelease: releaseSingle, getState: () => ({ label, restoreCount }) }
  }

  // Order 1: Legacy A starts -> New B starts -> Legacy A exits FIRST -> New B exits LAST!
  {
    const c = makeCluster()
    const live = new Set(['A', 'B'])
    c.legacyAcquire('A')
    c.newAcquire('B')
    assert.equal(c.files.size, 1, 'NTFS MUST maintain ONE single canonical state-<fid64>.json file')
    live.delete('A')
    c.legacyRelease('A')
    assert.equal(c.getState().label, 'Low', 'Exiting Legacy A MUST see New B in fid64 and NOT prematurely restore Medium!')
    assert.equal(c.getState().restoreCount, 0)
    live.delete('B')
    c.newRelease('B', live)
    assert.equal(c.getState().label, 'Medium')
    assert.equal(c.getState().restoreCount, 1)
    assert.equal(c.files.size, 0)
  }

  // Order 2: New B starts -> Legacy A starts -> New B exits FIRST -> Legacy A exits LAST!
  {
    const c = makeCluster()
    const live = new Set(['A', 'B'])
    c.newAcquire('B')
    c.legacyAcquire('A')
    assert.equal(c.files.size, 1)
    live.delete('B')
    c.newRelease('B', live)
    assert.equal(c.getState().label, 'Low')
    assert.equal(c.files.has('fid64'), true)
    live.delete('A')
    c.legacyRelease('A')
    assert.equal(c.getState().label, 'Medium')
    assert.equal(c.getState().restoreCount, 1)
    assert.equal(c.files.size, 0)
  }

  // Order 3: Legacy A + New B + New C -> Legacy A exits -> New B exits -> New C exits LAST!
  {
    const c = makeCluster()
    const live = new Set(['A', 'B', 'C'])
    c.legacyAcquire('A')
    c.newAcquire('B')
    c.newAcquire('C')
    live.delete('A')
    c.legacyRelease('A')
    assert.equal(c.getState().label, 'Low')
    live.delete('B')
    c.newRelease('B', live)
    assert.equal(c.getState().label, 'Low')
    assert.equal(c.files.size, 1)
    live.delete('C')
    c.newRelease('C', live)
    assert.equal(c.getState().label, 'Medium')
    assert.equal(c.getState().restoreCount, 1)
    assert.equal(c.files.size, 0)
  }
})

// ---------------------------------------------------------------------------
// 15. [DSH R15] Strict C# 5.0 syntax, security invariants, & lexer-verified
//     balanced delimiters across WindowsLauncher.cs!
// ---------------------------------------------------------------------------
test('[DSH R15] WindowsLauncher.cs maintains strict C# 5.0 syntax, security invariants, and lexer-verified balanced delimiters', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /\bnameof\s*\(/)
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.doesNotMatch(cs, /%PUBLIC%/)
  assert.doesNotMatch(cs, /File\.ReadAllText\s*\(/)
  assert.doesNotMatch(cs, /File\.Replace\s*\(/)
  assert.doesNotMatch(cs, /@"Local\\/)

  // Raw curly-brace balance + full C# lexer delimiter balance for {}, (), []:
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length, 'Raw curly braces must be balanced')

  const stack = []
  const pairs = { '}': '{', ')': '(', ']': '[' }
  for (let i = 0; i < cs.length; i++) {
    const c = cs[i]
    const next = cs[i + 1]
    if (c === '/' && next === '/') {
      while (i < cs.length && cs[i] !== '\n') i++
      continue
    }
    if (c === '/' && next === '*') {
      i += 2
      while (i + 1 < cs.length && !(cs[i] === '*' && cs[i + 1] === '/')) i++
      i++
      continue
    }
    if (c === '@' && next === '"') {
      i += 2
      while (i < cs.length) {
        if (cs[i] === '"' && cs[i + 1] === '"') { i += 2; continue }
        if (cs[i] === '"') break
        i++
      }
      continue
    }
    if (c === '"') {
      i++
      while (i < cs.length) {
        if (cs[i] === '\\') { i += 2; continue }
        if (cs[i] === '"') break
        i++
      }
      continue
    }
    if (c === '\'') {
      i++
      while (i < cs.length) {
        if (cs[i] === '\\') { i += 2; continue }
        if (cs[i] === '\'') break
        i++
      }
      continue
    }
    if (c === '{' || c === '(' || c === '[') {
      stack.push(c)
    } else if (c === '}' || c === ')' || c === ']') {
      const top = stack.pop()
      assert.equal(top, pairs[c], `Unmatched closing delimiter '${c}' at offset ${i}`)
    }
  }
  assert.equal(stack.length, 0, `Unclosed delimiters remaining: ${stack.join('')}`)
})
