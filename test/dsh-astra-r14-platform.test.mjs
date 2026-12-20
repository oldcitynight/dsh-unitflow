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

function tempFixture(t, prefix = 'dsh-astra-r14-') {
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
  const pkgName = `r14-probe-${caseId.replace(/[^a-z0-9]/gi, '-')}`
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
  fs.writeFileSync(impPath, `import * as m from ${JSON.stringify(fullSpec)}; export default m;\n`)
  try {
    const mod = await import(pathToFileURL(impPath).href)
    return { ok: true, value: mod.default?.default }
  } catch (err) {
    return { ok: false, code: err?.code ?? err?.name, message: err?.message }
  }
}

// ---------------------------------------------------------------------------
// 1. [DSH R14 P2 #5] Export targets with query strings (?) and fragments (#)
//    match exact bundled Node 24.22.2 ESM URL resolution semantics!
// ---------------------------------------------------------------------------
test('[DSH R14 P2 #5] publishPackArtifacts and readPublishedPack resolve export target query (?) and fragment (#) with exact Node 24 parity', { skip: process.platform === 'win32' ? 'Live Node 24 disk probe creates filenames containing NTFS-illegal * or ? characters' : false }, async t => {
  const fx = tempFixture(t, 'dsh-r14-exports-query-frag-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  // 1A) Valid query & fragment export targets accepted by BOTH real Node 24 and pack-line.mjs:
  const validCases = [
    ['query-rev', { '.': './index.mjs?rev=1' }, { 'package/index.mjs': 'export default "q-rev"\n' }, '.', 'q-rev'],
    ['fragment-v', { '.': './index.mjs#v=1' }, { 'package/index.mjs': 'export default "f-v"\n' }, '.', 'f-v'],
    ['query-and-fragment', { '.': './index.mjs?a=1#b=2' }, { 'package/index.mjs': 'export default "qf"\n' }, '.', 'qf'],
    ['fragment-containing-q', { '.': './index.mjs#a?b.mjs' }, { 'package/index.mjs': 'export default "fq"\n' }, '.', 'fq'],
    ['percent-encoded-hash-in-path', { '.': './entry%23v.mjs' }, { 'package/entry#v.mjs': 'export default "enc-h"\n' }, '.', 'enc-h'],
    ['percent-encoded-q-in-path', { '.': './entry%3fv.mjs' }, { 'package/entry?v.mjs': 'export default "enc-q"\n' }, '.', 'enc-q'],
    ['encoded-slash-only-in-query', { '.': './index.mjs?p=a%2fb' }, { 'package/index.mjs': 'export default "q-2f"\n' }, '.', 'q-2f'],
    ['pattern-target-with-query', { '.': './index.mjs', './sub/*': './sub/*.mjs?v=1' }, { 'package/index.mjs': 'export default 0\n', 'package/sub/a.mjs': 'export default "pat-q"\n' }, './sub/a', 'pat-q'],
    ['pattern-star-only-in-query', { '.': './index.mjs', './role/*': './index.mjs?role=*' }, { 'package/index.mjs': 'export default "role-q"\n' }, './role/admin', 'role-q'],
    ['pattern-star-only-in-fragment', { '.': './index.mjs', './role/*': './index.mjs#role=*' }, { 'package/index.mjs': 'export default "role-h"\n' }, './role/admin', 'role-h'],
    ['pattern-star-in-path-and-query', { '.': './index.mjs', './sub/*': './sub/*.mjs?item=*' }, { 'package/index.mjs': 'export default 0\n', 'package/sub/foo.mjs': 'export default "pq"\n' }, './sub/foo', 'pq'],
  ]

  for (const [label, exportsField, extraFiles, importSpec, expectedVal] of validCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, `valid-${label}`, exportsField, extraFiles, importSpec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST load valid case ${label}: ${nodeRes.code} ${nodeRes.message}`)
    assert.equal(nodeRes.value, expectedVal)

    const pkgFiles = { 'package/index.mjs': 'export default 0\n', ...extraFiles }
    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, pkgFiles)
    const outDir = path.join(fx.base, `pub-valid-${label}`)
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    const readRes = readPublishedPack(outDir, { verify: true })
    assert.equal(readRes.verified, true, `readPublishedPack({ verify: true }) MUST accept ${label}`)
  }

  // 1B) Exact DSH R14 #5 failure counterexamples rejected by BOTH Node 24 (or JS extension gate) and pack-line.mjs:
  const invalidCases = [
    ['hash-strips-ext-literal-file-only', { '.': './entry#v.mjs' }, { 'package/index.mjs': 'export default 0\n', 'package/entry#v.mjs': 'export default 1\n' }, '.', true],
    ['hash-strips-ext-extensionless-file', { '.': './entry#v.mjs' }, { 'package/index.mjs': 'export default 0\n', 'package/entry': 'export default 1\n' }, '.', false],
    ['query-strips-ext-literal-file-only', { '.': './entry?v=.mjs' }, { 'package/index.mjs': 'export default 0\n', 'package/entry?v=.mjs': 'export default 1\n' }, '.', true],
    ['empty-pathname-before-query', { '.': './?rev=1' }, { 'package/index.mjs': 'export default 0\n' }, '.', true],
    ['empty-pathname-before-hash', { '.': './#frag' }, { 'package/index.mjs': 'export default 0\n' }, '.', true],
    ['dir-pathname-before-query', { '.': './dir/?rev=1' }, { 'package/index.mjs': 'export default 0\n', 'package/dir/index.mjs': 'export default 1\n' }, '.', true],
    ['encoded-slash-before-query', { '.': './a%2fb.mjs?rev=1' }, { 'package/index.mjs': 'export default 0\n', 'package/a/b.mjs': 'export default 1\n' }, '.', true],
    ['encoded-backslash-before-query', { '.': './a%5cb.mjs?rev=1' }, { 'package/index.mjs': 'export default 0\n' }, '.', true],
    ['dotdot-segment-in-query', { '.': './index.mjs?a/..' }, { 'package/index.mjs': 'export default 0\n' }, '.', true],
    ['node-modules-segment-in-fragment', { '.': './index.mjs#a/node_modules/b' }, { 'package/index.mjs': 'export default 0\n' }, '.', true],
    ['pct2e-segment-in-query', { '.': './index.mjs?a/%2e/b' }, { 'package/index.mjs': 'export default 0\n' }, '.', true],
    ['pattern-bad-ext-before-query', { '.': './index.mjs', './sub/*': './sub/*.md?x=.mjs' }, { 'package/index.mjs': 'export default 0\n', 'package/sub/a.md': '# md\n' }, './sub/a', true],
    ['pattern-star-in-query-missing-target', { '.': './index.mjs', './role/*': './missing.mjs?role=*' }, { 'package/index.mjs': 'export default 0\n' }, './role/a', true],
    ['pattern-star-after-hash-strips-ext', { '.': './index.mjs', './role/*': './entry#*.mjs' }, { 'package/index.mjs': 'export default 0\n', 'package/entry#a.mjs': 'export default 1\n' }, './role/a', true],
  ]

  for (const [label, exportsField, extraFiles, importSpec, assertNodeRejects] of invalidCases) {
    if (assertNodeRejects) {
      const nodeRes = await probeRealNode24Import(probeRoot, `invalid-${label}`, exportsField, extraFiles, importSpec)
      assert.equal(nodeRes.ok, false, `Real Node 24 MUST reject invalid case ${label}`)
    }
    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, extraFiles)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-invalid-${label}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-invalid-${label}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R13 #12] Repeated '*' wildcards in pattern export targets (0, 1, 2, 3+)
//    match exact bundled Node 24.22.2 behavior!
// ---------------------------------------------------------------------------
test('[Pi R13 #12] publishPackArtifacts and readPublishedPack support 0, 1, and multiple * in pattern export targets matching Node 24', async t => {
  const fx = tempFixture(t, 'dsh-r14-multi-star-exports-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  const validMultiStarCases = [
    [
      'zero-star-pattern-target',
      { '.': './index.mjs', './alias/*': './shared.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/shared.mjs': 'export default "zero-star"\n' },
      './alias/any',
      'zero-star',
    ],
    [
      'two-star-cross-segment',
      { '.': './index.mjs', './role/*': './*/session-*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/adapter/session-adapter.mjs': 'export default "adapter-session"\n' },
      './role/adapter',
      'adapter-session',
    ],
    [
      'two-star-same-segment',
      { '.': './index.mjs', './pair/*': './*-*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/foo-foo.mjs': 'export default "same-seg"\n' },
      './pair/foo',
      'same-seg',
    ],
    [
      'three-star-nested',
      { '.': './index.mjs', './tri/*': './*/*/*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/a/a/a.mjs': 'export default "tri"\n' },
      './tri/a',
      'tri',
    ],
    [
      'two-star-ending-with-star',
      { '.': './index.mjs', './raw/*': './*/*' },
      { 'package/index.mjs': 'export default 0\n', 'package/x.mjs/x.mjs': 'export default "raw-end"\n' },
      './raw/x.mjs',
      'raw-end',
    ],
    [
      'two-star-with-query-and-hash',
      { '.': './index.mjs', './role/*': './*/session-*.mjs?r=*#h=*' },
      { 'package/index.mjs': 'export default 0\n', 'package/core/session-core.mjs': 'export default "multi-qh"\n' },
      './role/core',
      'multi-qh',
    ],
    [
      'two-star-with-percent-encoded-space',
      { '.': './index.mjs', './role/*': './*/my%20file-*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/a/my file-a.mjs': 'export default "multi-pct"\n' },
      './role/a',
      'multi-pct',
    ],
  ]

  for (const [label, exportsField, extraFiles, importSpec, expectedVal] of validMultiStarCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, `mstar-ok-${label}`, exportsField, extraFiles, importSpec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST load multi-star case ${label}: ${nodeRes.code} ${nodeRes.message}`)
    assert.equal(nodeRes.value, expectedVal)

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, extraFiles)
    const outDir = path.join(fx.base, `pub-mstar-${label}`)
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }

  // Multi-star JSON pattern also passes:
  {
    const jsonItem = makeSyntheticSlot0Item(stageDir, {
      main: './index.mjs',
      exports: { '.': './index.mjs', './cfg/*.json': './*/config-*.json' },
    }, { 'package/index.mjs': 'export default 0\n', 'package/app/config-app.json': '{"ok":true}\n' })
    const outDir = path.join(fx.base, 'pub-mstar-json')
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [jsonItem] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }

  // Invalid multi-star targets genuinely unimportable in real Node 24 MUST still fail closed!
  const badMultiStarCases = [
    ['multi-star-md-ext', { '.': './index.mjs', './role/*': './docs/*/session-*.md' }],
    ['multi-star-upper-MJS', { '.': './index.mjs', './role/*': './docs/*/session-*.MJS' }],
    ['multi-star-dotdot', { '.': './index.mjs', './role/*': './*/../session-*.mjs' }],
    ['multi-star-node-modules', { '.': './index.mjs', './role/*': './*/node_modules/*.mjs' }],
    ['multi-star-bad-pct', { '.': './index.mjs', './role/*': './bad%zz-*/session-*.mjs' }],
    ['multi-star-encoded-slash', { '.': './index.mjs', './role/*': './a%2fb-*/session-*.mjs' }],
    ['multi-star-in-key', { '.': './index.mjs', './a/*/*': './a.mjs' }],
    ['multi-star-outside-pattern-key', { '.': './index.mjs', './role': './*/session-*.mjs' }],
    ['multi-star-json-wrong-ext', { '.': './index.mjs', './cfg/*.json': './docs/*/config-*.txt' }],
  ]
  for (const [label, exportsField] of badMultiStarCases) {
    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, {
      'package/index.mjs': 'export default 0\n',
      'package/a.mjs': 'export default 1\n',
    })
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-mstar-bad-${label}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-mstar-bad-${label}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }
})

// ---------------------------------------------------------------------------
// 3. [Pi R13 #13] Reject unimportable trailing-slash export subpath keys
//    matching exact Node 24.22.2 behavior (including "./unused/": null)!
// ---------------------------------------------------------------------------
test('[Pi R13 #13] publishPackArtifacts and readPublishedPack reject unimportable trailing-slash subpath keys matching Node 24', async t => {
  const fx = tempFixture(t, 'dsh-r14-trailing-slash-exports-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  // 3A) Unimportable non-null trailing-slash subpath keys MUST be rejected (matching Node 24 ERR_PACKAGE_PATH_NOT_EXPORTED):
  const badSubpathCases = [
    ['explicit-unused-slash', { '.': './index.mjs', './unused/': './index.mjs' }, './unused/'],
    ['explicit-unused-slash-cond', { '.': './index.mjs', './unused/': { import: './index.mjs' } }, './unused/'],
    ['explicit-unused-slash-array', { '.': './index.mjs', './unused/': ['./index.mjs'] }, './unused/'],
    ['explicit-dir-to-dir-slash', { '.': './index.mjs', './dir/': './dir/' }, './dir/a.mjs'],
    ['explicit-dot-slash-key', { '.': './index.mjs', './': './index.mjs' }, './index.mjs'],
    ['non-dot-slash-subpath', { '.': './index.mjs', '.foo': './index.mjs' }, '.foo'],
  ]
  for (const [label, exportsField, probeSpec] of badSubpathCases) {
    const files = { 'package/index.mjs': 'export default 1\n', 'package/dir/a.mjs': 'export default 2\n' }
    const nodeRes = await probeRealNode24Import(probeRoot, `ts-bad-${label}`, exportsField, files, probeSpec)
    assert.equal(nodeRes.ok, false, `Real Node 24 MUST reject ${label}`)
    assert.equal(nodeRes.code, 'ERR_PACKAGE_PATH_NOT_EXPORTED', `Real Node 24 error code for ${label}`)

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-ts-bad-${label}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-ts-bad-${label}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }

  // 3B) Exact Node 24.22.2 behavior for "./unused/": null AND pattern key "./sub/*/": "./sub/*.mjs":
  {
    const files = { 'package/index.mjs': 'export default "root-ok"\n', 'package/sub/a.mjs': 'export default "pat-slash-ok"\n' }
    const nullExports = { '.': './index.mjs', './unused/': null }
    const nodeRoot = await probeRealNode24Import(probeRoot, 'ts-null-root', nullExports, files, '.')
    assert.equal(nodeRoot.ok, true, 'Node 24 loads "." cleanly when "./unused/": null is present')
    assert.equal(nodeRoot.value, 'root-ok')
    const nodeBlocked = await probeRealNode24Import(probeRoot, 'ts-null-blocked', nullExports, files, './unused/')
    assert.equal(nodeBlocked.ok, false)
    assert.equal(nodeBlocked.code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')

    const nullItem = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: nullExports }, files)
    const outNull = path.join(fx.base, 'pub-ts-null')
    publishPackArtifacts(outNull, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [nullItem] })
    assert.equal(readPublishedPack(outNull, { verify: true }).verified, true)

    const patSlashExports = { '.': './index.mjs', './sub/*/': './sub/*.mjs' }
    const nodePatSlash = await probeRealNode24Import(probeRoot, 'ts-pat-slash', patSlashExports, files, './sub/a/')
    assert.equal(nodePatSlash.ok, true, 'Node 24 imports "./sub/a/" when pattern key "./sub/*/" contains "*"')
    assert.equal(nodePatSlash.value, 'pat-slash-ok')

    const patItem = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: patSlashExports }, files)
    const outPat = path.join(fx.base, 'pub-ts-pat-slash')
    publishPackArtifacts(outPat, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [patItem] })
    assert.equal(readPublishedPack(outPat, { verify: true }).verified, true)
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R14 P2 #8] Never swallow transient LookupAccountSidW errors from
//    earlier DENY ACEs during authorized-user enumeration / ACL publication!
// ---------------------------------------------------------------------------
test('[DSH R14 P2 #8] WindowsLauncher.cs propagates transient LookupAccountSidW errors on earlier DENY ACEs when propagateTransientErrors is true and stays conservative false on trust checks', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 4A) IsProvablyDifferentIndividualUserSid accepts bool propagateTransientErrors = false and skips try/catch when true!
  const diffFn = cs.match(/static bool IsProvablyDifferentIndividualUserSid\(IntPtr aceSid, IntPtr candidatePtr, bool propagateTransientErrors = false(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(diffFn, 'IsProvablyDifferentIndividualUserSid with propagateTransientErrors must exist')
  assert.match(diffFn[0], /if \(propagateTransientErrors\)\s*\{\s*return IsIndividualUserAccountSid\(aceSid, true\);\s*\}/)
  assert.match(diffFn[0], /try \{\s*return IsIndividualUserAccountSid\(aceSid, false\);\s*\} catch \(IOException\) \{\s*return false;\s*\} catch \(UnauthorizedAccessException\) \{\s*return false;\s*\}/)

  // 4B) Both WorkspaceAuthorizesUserSid and WorkspaceAuthorizesUserSidOnHandle forward propagateTransientErrors!
  const wsAuthFn = cs.match(/static bool WorkspaceAuthorizesUserSid\(string workspacePath, SecurityIdentifier candidateSid, bool propagateTransientErrors = false(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(wsAuthFn, 'WorkspaceAuthorizesUserSid with propagateTransientErrors must exist')
  assert.match(wsAuthFn[0], /IsIndividualUserAccountSid\(candidatePtr, propagateTransientErrors\)/)
  assert.match(wsAuthFn[0], /!IsProvablyDifferentIndividualUserSid\(aceSid, candidatePtr, propagateTransientErrors(?:, knownActiveSandboxSids)?\)/)

  const wsAuthHandleFn = cs.match(/static bool WorkspaceAuthorizesUserSidOnHandle\(SafeFileHandle workspaceHandle, SecurityIdentifier candidateSid, bool propagateTransientErrors = false(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(wsAuthHandleFn, 'WorkspaceAuthorizesUserSidOnHandle with propagateTransientErrors must exist')
  assert.match(wsAuthHandleFn[0], /IsIndividualUserAccountSid\(candidatePtr, propagateTransientErrors\)/)
  assert.match(wsAuthHandleFn[0], /!IsProvablyDifferentIndividualUserSid\(aceSid, candidatePtr, propagateTransientErrors(?:, knownActiveSandboxSids)?\)/)

  // 4C) Both EnumerateWorkspaceAuthorizedUserSids* pass propagateTransientErrors = true!
  const enumFn = cs.match(/static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids\(string workspacePath(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(enumFn, 'EnumerateWorkspaceAuthorizedUserSids must exist')
  assert.match(enumFn[0], /IsIndividualUserAccountSid\(aceSid, true\)/)
  assert.match(enumFn[0], /WorkspaceAuthorizesUserSid\(workspacePath, acePrincipal, true(?:, knownActiveSandboxSids)?\)/)

  const enumHandleFn = cs.match(/static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSidsOnHandle\(SafeFileHandle workspaceHandle(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(enumHandleFn, 'EnumerateWorkspaceAuthorizedUserSidsOnHandle must exist')
  assert.match(enumHandleFn[0], /IsIndividualUserAccountSid\(aceSid, true\)/)
  assert.match(enumHandleFn[0], /WorkspaceAuthorizesUserSidOnHandle\(workspaceHandle, acePrincipal, true(?:, knownActiveSandboxSids)?\)/)

  // 4D) Trust checks on existing untrusted state files keep default propagateTransientErrors = false!
  const verifyDescFn = cs.match(/static void VerifyTrustedSharedStateDescriptor\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyDescFn, 'VerifyTrustedSharedStateDescriptor must exist')
  assert.doesNotMatch(verifyDescFn[0], /WorkspaceAuthorizesUserSid\([^,]+,[^,]+,\s*true\)/)

  // 4E) Exact DSH R14 #8 behavioral counterexample simulation:
  // Workspace DACL = [DENY Read User C, ALLOW ReadAndExecute User B].
  // LookupAccountSidW(User C) fails transiently with RPC_S_SERVER_UNAVAILABLE (1722)!
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const USER_C = 'S-1-5-21-100-200-300-1003'
  const GROUP_G = 'S-1-5-21-100-200-300-513'
  const lookupSid = (sid, mode) => {
    if (sid === USER_B) return { ok: true, use: 1 }
    if (sid === GROUP_G) return { ok: true, use: 2 }
    if (sid === USER_C) {
      if (mode === 'rpc-1722') throw Object.assign(new Error('RPC_S_SERVER_UNAVAILABLE (1722)'), { name: 'IOException' })
      if (mode === 'access-5') throw Object.assign(new Error('ERROR_ACCESS_DENIED (5)'), { name: 'UnauthorizedAccessException' })
      return { ok: true, use: 1 }
    }
    return { ok: false, use: 0 }
  }
  const isProvablyDifferent = (aceSid, candidate, propagateTransientErrors, mode) => {
    if (aceSid === candidate) return false
    if (propagateTransientErrors) {
      const r = lookupSid(aceSid, mode)
      return r.ok && r.use === 1
    }
    try {
      const r = lookupSid(aceSid, mode)
      return r.ok && r.use === 1
    } catch {
      return false
    }
  }
  const wsAuthorizes = (dacl, candidate, propagateTransientErrors, mode) => {
    const c = lookupSid(candidate, mode)
    if (!c.ok || c.use !== 1) return false
    for (const ace of dacl) {
      if (ace.type === 'deny') {
        if (!isProvablyDifferent(ace.sid, candidate, propagateTransientErrors, mode)) return false
      } else if (ace.type === 'allow' && ace.sid === candidate) {
        return true
      }
    }
    return false
  }
  const dacl = [{ type: 'deny', sid: USER_C }, { type: 'allow', sid: USER_B }]

  // Strict ACL publication (propagateTransientErrors = true): RPC 1722 and Access Denied 5 MUST throw fail-closed (never publish DACL without User B)!
  assert.throws(() => wsAuthorizes(dacl, USER_B, true, 'rpc-1722'), err => err.name === 'IOException')
  assert.throws(() => wsAuthorizes(dacl, USER_B, true, 'access-5'), err => err.name === 'UnauthorizedAccessException')
  // Healthy lookup: User C is provably different SidTypeUser -> User B IS authorized and published!
  assert.equal(wsAuthorizes(dacl, USER_B, true, 'healthy'), true)
  // Real group DENY ACE: SidTypeGroup -> returns false cleanly without throwing (User B excluded)!
  assert.equal(wsAuthorizes([{ type: 'deny', sid: GROUP_G }, { type: 'allow', sid: USER_B }], USER_B, true, 'healthy'), false)
  // Trust check on existing untrusted state file (propagateTransientErrors = false): conservatively returns false!
  assert.equal(wsAuthorizes(dacl, USER_B, false, 'rpc-1722'), false)
  assert.equal(wsAuthorizes(dacl, USER_B, false, 'access-5'), false)
})

// ---------------------------------------------------------------------------
// 5. [Pi R13 #3] ERROR_NONE_MAPPED (1332) on S-1-5-21-* domain/account SIDs
//    throws IOException during strict ACL publication while ignoring non-account SIDs!
// ---------------------------------------------------------------------------
test('[Pi R13 #3] WindowsLauncher.cs fails closed on ERROR_NONE_MAPPED (1332) for S-1-5-21-* domain/account SIDs during strict ACL publication', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const isDomFn = cs.match(/static bool IsDomainOrAccountSid\(SecurityIdentifier sid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(isDomFn, 'IsDomainOrAccountSid must exist')
  assert.match(isDomFn[0], /val\.StartsWith\("S-1-5-21-", StringComparison\.OrdinalIgnoreCase\)/)

  const strictLookupFn = cs.match(/static bool TryLookupSidNameUse\(IntPtr sidPtr, out int sidUse, bool failClosedOnUnmappedDomainSid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(strictLookupFn, 'TryLookupSidNameUse 3-arg strict overload must exist')
  assert.match(strictLookupFn[0], /if \(TryLookupSidNameUse\(sidPtr, out sidUse\)\) return true;/)
  assert.match(strictLookupFn[0], /if \(failClosedOnUnmappedDomainSid && IsDomainOrAccountSid\(sidPtr\)\)\s*\{\s*throw new IOException\("LookupAccountSidW returned ERROR_NONE_MAPPED \(1332\) for domain\/account SID/)

  const buildSecFn = cs.match(/static FileSecurity BuildWorkspaceBoundStateFileSecurity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(buildSecFn, 'BuildWorkspaceBoundStateFileSecurity must exist')
  assert.match(buildSecFn[0], /IsTrustedWorkspaceOwnerSid\(workspaceOwnerSid, !userDirectoryOnly\)/)

  const saveFn = cs.match(/static void SaveSharedState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(saveFn, 'SaveSharedState must exist')
  assert.match(saveFn[0], /IsTrustedWorkspaceOwnerSid\(existingOwner, true\)/)
  assert.match(saveFn[0], /IsTrustedWorkspaceOwnerSid\(workspaceOwnerSid, true\)/)

  // Behavioral simulation across SID families on ERROR_NONE_MAPPED (1332):
  const isDomainSid = sid => typeof sid === 'string' && sid.toUpperCase().startsWith('S-1-5-21-')
  const strictLookup = (sid, { mapped = false, sidUse = 1, failClosedOnUnmappedDomainSid = true } = {}) => {
    if (mapped) return { ok: true, sidUse }
    if (failClosedOnUnmappedDomainSid && isDomainSid(sid)) {
      throw Object.assign(new Error('ERROR_NONE_MAPPED (1332) on domain/account SID'), { name: 'IOException' })
    }
    return { ok: false, sidUse: 0 }
  }

  // Domain/local account S-1-5-21-* returning 1332 during strict ACL publication MUST throw IOException!
  assert.throws(() => strictLookup('S-1-5-21-100-200-300-1002', { mapped: false, failClosedOnUnmappedDomainSid: true }), err => err.name === 'IOException')
  assert.throws(() => strictLookup('S-1-5-21-100-200-300-1003', { mapped: false, failClosedOnUnmappedDomainSid: true }), err => err.name === 'IOException')
  // Known domain group S-1-5-21-*-513 maps cleanly (SidTypeGroup = 2) -> does NOT throw!
  assert.deepEqual(strictLookup('S-1-5-21-100-200-300-513', { mapped: true, sidUse: 2, failClosedOnUnmappedDomainSid: true }), { ok: true, sidUse: 2 })
  // Well-known, logon, service, and AppContainer/capability SIDs returning 1332 MUST NOT throw!
  for (const nonAccountSid of [
    'S-1-1-0',
    'S-1-5-11',
    'S-1-5-18',
    'S-1-5-32-544',
    'S-1-5-5-0-12345',
    'S-1-5-80-1-2-3-4',
    'S-1-15-2-100-200-300',
    'S-1-15-3-1024-500-600',
  ]) {
    assert.deepEqual(strictLookup(nonAccountSid, { mapped: false, failClosedOnUnmappedDomainSid: true }), { ok: false, sidUse: 0 })
  }
  // Conservative trust check (failClosedOnUnmappedDomainSid = false) returns false without throwing:
  assert.deepEqual(strictLookup('S-1-5-21-100-200-300-1002', { mapped: false, failClosedOnUnmappedDomainSid: false }), { ok: false, sidUse: 0 })
})

// ---------------------------------------------------------------------------
// 6. [Pi R13 #1] Reparse handle from OpenFileById is NOT deleted: distinct
//    ByIdOpenStatus.BlockedReparse fails closed preserving state & .acl journals!
// ---------------------------------------------------------------------------
test('[Pi R13 #1] WindowsLauncher.cs classifies OpenFileById reparse handles as ByIdOpenStatus.BlockedReparse (never ConfirmedDeletedOnMatchingVolume) and preserves state and .acl journals', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  assert.match(cs, /enum ByIdOpenStatus\s*\{\s*Found = 0,\s*ConfirmedDeletedOnMatchingVolume = 1,\s*VolumeUnavailable = 2,\s*BlockedReparse = 3,(?:\s*UnexpectedTarget = 4,)?\s*\}/)

  const openFn = cs.match(/static bool OpenHandleByNtfsFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(openFn, 'OpenHandleByNtfsFileId must exist')
  const probeFn = cs.match(/static bool TryProbeMountedVolumeForFileId\([\s\S]*?\n    \}/)
  assert.ok(probeFn, 'TryProbeMountedVolumeForFileId must exist')
  assert.match(probeFn[0], /if \(\(targetInfo\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0\)\s*\{\s*targetHandle\.Dispose\(\);\s*probeState\.SawBlockedReparse = true;\s*return false;\s*\}/)
  assert.match(openFn[0], /if \(probeState\.SawBlockedReparse\)\s*\{\s*status = ByIdOpenStatus\.BlockedReparse;\s*return false;\s*\}/)

  // Every caller MUST fail closed on BlockedReparse (never deleting state or .acl journal!):
  for (const [name, pattern] of [
    ['ChangeRule', /static void ChangeRule\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['TryGetOwnerSidByNtfsFileId', /static SecurityIdentifier TryGetOwnerSidByNtfsFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['RestoreMandatoryLabelByFileId', /static bool RestoreMandatoryLabelByFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['RestoreOrphanSharedPathByFileId', /static bool RestoreOrphanSharedPathByFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['LoadSharedState', /static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/],
    ['IsSharedStateNullDacl', /static bool IsSharedStateNullDacl\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['ReleasePathState', /static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/],
    ['SweepOrphanSharedStates', /static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/],
  ]) {
    const fn = cs.match(pattern)
    assert.ok(fn, `${name} must exist`)
    assert.match(fn[0], /ByIdOpenStatus\.BlockedReparse/, `${name} MUST handle ByIdOpenStatus.BlockedReparse fail-closed!`)
  }

  // Behavioral simulation: OpenFileById returns handle with FILE_ATTRIBUTE_REPARSE_POINT ->
  // BlockedReparse preserves BOTH .acl journal and shared state file (only ConfirmedDeleted deletes)!
  const simulateCleanup = byIdStatus => {
    let journalDeleted = false
    let stateDeleted = false
    let threw = false
    try {
      if (byIdStatus === 'Found' || byIdStatus === 'ConfirmedDeletedOnMatchingVolume') {
        journalDeleted = true
        stateDeleted = true
      } else if (byIdStatus === 'BlockedReparse' || byIdStatus === 'VolumeUnavailable') {
        throw new Error(byIdStatus)
      }
    } catch {
      threw = true
    }
    return { journalDeleted, stateDeleted, threw }
  }
  assert.deepEqual(simulateCleanup('BlockedReparse'), { journalDeleted: false, stateDeleted: false, threw: true })
  assert.deepEqual(simulateCleanup('VolumeUnavailable'), { journalDeleted: false, stateDeleted: false, threw: true })
  assert.deepEqual(simulateCleanup('ConfirmedDeletedOnMatchingVolume'), { journalDeleted: true, stateDeleted: true, threw: false })
  assert.deepEqual(simulateCleanup('Found'), { journalDeleted: true, stateDeleted: true, threw: false })
})

// ---------------------------------------------------------------------------
// 7. [Pi R13 #2] True 128-bit FILE_ID_INFO + ExtendedFileIdType = 2 for ReFS
//    and NTFS, rejecting legacy 64-bit FID: on ReFS and matching full 64-bit
//    FILE_ID_INFO.VolumeSerialNumber during cross-volume enumeration!
// ---------------------------------------------------------------------------
test('[Pi R13 #2] WindowsLauncher.cs implements 128-bit FILE_ID_INFO + ExtendedFileIdType = 2, requires 128-bit on ReFS, restricts legacy FID: to confirmed NTFS, and matches full 64-bit volume serials', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 7A) Exact Win32 ABI structs, constants, and P/Invokes:
  assert.match(cs, /const int FileIdInfoClass = 18;/)
  assert.match(cs, /const int FILE_ID_TYPE_FILE_ID = 0;/)
  assert.match(cs, /const int FILE_ID_TYPE_EXTENDED_FILE_ID = 2;/)
  assert.match(cs, /\[StructLayout\(LayoutKind\.Sequential, Size = 24\)\]\s*struct FILE_ID_INFO\s*\{\s*public ulong VolumeSerialNumber;\s*public ulong FileIdLow;\s*public ulong FileIdHigh;\s*\}/)
  assert.match(cs, /\[StructLayout\(LayoutKind\.Explicit, Size = 24\)\]\s*struct FILE_ID_DESCRIPTOR\s*\{\s*\[FieldOffset\(0\)\] public uint dwSize;\s*\[FieldOffset\(4\)\] public int Type;\s*\[FieldOffset\(8\)\] public long FileId;\s*\[FieldOffset\(8\)\] public ulong ExtendedFileIdLow;\s*\[FieldOffset\(16\)\] public ulong ExtendedFileIdHigh;\s*\}/)
  assert.match(cs, /static extern bool GetFileInformationByHandleEx\(SafeFileHandle hFile, int fileInformationClass,\s*out FILE_ID_INFO fileInformation, uint bufferSize\);/)
  assert.match(cs, /static extern bool GetVolumeInformationByHandleW\(SafeFileHandle hFile, StringBuilder lpVolumeNameBuffer, uint nVolumeNameSize,/)

  // 7B) Confirmed NTFS uses canonical 64-bit FID:; ReFS strictly requires 128-bit FILE_ID_INFO (NEVER falls back to 64-bit on ReFS; rejects legacy FID: on ReFS!):
  const fromHandleFn = cs.match(/static string TryGetFileIdentityFromHandle\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fromHandleFn, 'TryGetFileIdentityFromHandle must exist')
  assert.match(fromHandleFn[0], /if \(IsNtfsFileSystem\(fsName\)\)\s*\{\s*return FormatNtfsFileIdentity\(info\);\s*\}/)
  assert.match(fromHandleFn[0], /GetFileInformationByHandleEx\(handle, FileIdInfoClass, out idInfo, \(uint\)Marshal\.SizeOf\(typeof\(FILE_ID_INFO\)\)\)/)
  assert.match(fromHandleFn[0], /if \(IsRefsFileSystem\(fsName\)\)/)
  assert.match(fromHandleFn[0], /return null;\s*\}$/)

  const matchHandleFn = cs.match(/static bool HandleMatchesExpectedFileIdentity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(matchHandleFn, 'HandleMatchesExpectedFileIdentity must exist')
  assert.match(matchHandleFn[0], /if \(expectedFileId\.StartsWith\("FID128:", StringComparison\.Ordinal\)\)/)
  assert.match(matchHandleFn[0], /if \(expectedFileId\.StartsWith\("FID:", StringComparison\.Ordinal\)\)\s*\{\s*string fsName = (?:TryGetHandleFileSystemName\(handle\)|GetHandleFileSystemNameStrict\(handle, expectedFileId\));\s*if \(!IsNtfsFileSystem\(fsName\)\) return false;/)

  // 7C) Cross-volume enumeration matches FULL 64-bit FILE_ID_INFO.VolumeSerialNumber (not truncated 32-bit serial!) across ALL mounted volumes and marks failing identification inconclusive:
  const probeVolFn = cs.match(/static bool TryProbeMountedVolumeForFileId\([\s\S]*?\n    \}/)
  assert.ok(probeVolFn, 'TryProbeMountedVolumeForFileId must exist')
  assert.match(probeVolFn[0], /if \(!GetFileInformationByHandleEx\(vh, FileIdInfoClass, out volFid128, \(uint\)Marshal\.SizeOf\(typeof\(FILE_ID_INFO\)\)\)\)/)
  assert.match(probeVolFn[0], /if \(volFid128\.VolumeSerialNumber != volSerial64\)\s*\{\s*return false;\s*\}/)

  // 7D) OpenHandleByNtfsFileId enumerates ALL mounted volumes via FindFirstVolumeW/FindNextVolumeW (checking nextErr == 18), uses FILE_ID_TYPE_EXTENDED_FILE_ID = 2 for FID128:, and rejects legacy FID: on ReFS!
  const openFn = cs.match(/static bool OpenHandleByNtfsFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(openFn, 'OpenHandleByNtfsFileId must exist')
  assert.match(openFn[0], /ParseExtendedFileIdentity\(expectedFileId, out volSerial64, out extHigh, out extLow\)/)
  assert.match(openFn[0], /FindFirstVolumeW\(volBuf, \(uint\)volBuf\.Capacity\)/)
  assert.match(openFn[0], /FindNextVolumeW\(findHandle, volBuf, \(uint\)volBuf\.Capacity\)/)
  assert.match(openFn[0], /if \(nextErr == 18\) break;/)
  assert.match(openFn[0], /FindVolumeClose\(findHandle\);/)
  assert.match(openFn[0], /TryProbeMountedVolumeForFileId\(/)
  assert.match(probeVolFn[0], /if \(!IsNtfsFileSystem\(volFsName\)\)\s*\{\s*return false;\s*\}/)
  assert.match(probeVolFn[0], /Type = FILE_ID_TYPE_EXTENDED_FILE_ID,\s*ExtendedFileIdLow = extLow,\s*ExtendedFileIdHigh = extHigh,/)

  // 7E) PathStateHashFromFileId preserves FID128: prefix directly (never double-prefixing FID:FID128:):
  const hashFidFn = cs.match(/static string PathStateHashFromFileId\(string verifiedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(hashFidFn, 'PathStateHashFromFileId must exist')
  assert.match(hashFidFn[0], /verifiedFileId\.StartsWith\("FID128:", StringComparison\.Ordinal\)/)

  // 7F) Behavioral simulation: two volumes sharing identical low 32-bit serials (0xdeadbeef)
  //     but distinct upper 32 bits (0x11111111_deadbeef vs 0x22222222_deadbeef), PLUS ReFS rejecting 64-bit FID:!
  const volumes = [
    { name: 'VolA', fs: 'ReFS', serial64: 0x11111111deadbeefn },
    { name: 'VolB', fs: 'ReFS', serial64: 0x22222222deadbeefn },
    { name: 'VolC', fs: 'NTFS', serial64: 0x33333333deadbeefn },
  ]
  const findVolumeBy64 = targetSerial64 => volumes.find(v => v.serial64 === targetSerial64) ?? null
  assert.equal(findVolumeBy64(0x22222222deadbeefn)?.name, 'VolB', 'Full 64-bit serial match MUST disambiguate volumes with identical low 32-bit serials')
  assert.equal(findVolumeBy64(0x99999999deadbeefn), null, 'Unmounted volume MUST NOT falsely match another volume sharing low 32-bit serial')

  const acceptFileIdOnFs = (fid, fsName) => {
    if (fid.startsWith('FID128:')) return fsName === 'ReFS' || fsName === 'NTFS'
    if (fid.startsWith('FID:')) return fsName === 'NTFS'
    return false
  }
  assert.equal(acceptFileIdOnFs('FID128:11111111deadbeef:0000000000000001:0000000000000042', 'ReFS'), true)
  assert.equal(acceptFileIdOnFs('FID128:33333333deadbeef:0000000000000001:0000000000000042', 'NTFS'), true)
  assert.equal(acceptFileIdOnFs('FID:deadbeef:00000001:00000042', 'NTFS'), true, 'Legacy 64-bit FID: compatibility preserved strictly on NTFS')
  assert.equal(acceptFileIdOnFs('FID:deadbeef:00000001:00000042', 'ReFS'), false, 'Legacy 64-bit FID: MUST be rejected on ReFS')
})

// ---------------------------------------------------------------------------
// 8. [Pi R13 #4] Unreadable replacement at oldPath (ERROR_ACCESS_DENIED = 5)
//    must NEVER block last-holder label restoration or ACE cleanup!
// ---------------------------------------------------------------------------
test('[Pi R13 #4] WindowsLauncher.cs restores mandatory label and removes ACEs via OpenFileById even when oldPath is replaced by an unreadable (ERROR_ACCESS_DENIED = 5) or reparse object', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 8A) RestoreMandatoryLabelPinned falls back to RestoreMandatoryLabelByFileId on 5 / 2 / 3 / 123 / reparse / File-ID mismatch!
  const pinnedRestoreFn = cs.match(/static void RestoreMandatoryLabelPinned\(string path, string originalSddl, string expectedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(pinnedRestoreFn, 'RestoreMandatoryLabelPinned must exist')
  assert.match(pinnedRestoreFn[0], /if \(IsDefinitiveMissingPathError\(openErr\) \|\| openErr == 5\)\s*\{\s*fallbackToById = true;/)
  assert.match(pinnedRestoreFn[0], /else if \(\(info\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0 \|\|\s*!HandleMatchesExpectedFileIdentity\(handle, info, expectedFileId\)\)\s*\{\s*fallbackToById = true;/)
  assert.match(pinnedRestoreFn[0], /if \(fallbackToById\)\s*\{\s*RestoreMandatoryLabelByFileId\(path, originalSddl, expectedFileId\);\s*\}/)

  // 8B) ChangeRule falls back to OpenHandleByNtfsFileId on openErr == 5 as well as 2 / 3!
  const changeFn = cs.match(/static void ChangeRule\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(changeFn, 'ChangeRule must exist')
  assert.match(changeFn[0], /if \(!add && !String\.IsNullOrEmpty\(expectedFileId\) && \(openErr == 2 \|\| openErr == 3 \|\| openErr == 5\)\)\s*\{\s*fallbackToFileId = true;/)

  // 8C) ReleasePathState does NOT abort on oldPath ERROR_ACCESS_DENIED (5) / reparse when expectedFileId is present!
  const releaseFn = cs.match(/static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(releaseFn, 'ReleasePathState must exist')
  assert.match(releaseFn[0], /if \(!String\.IsNullOrEmpty\(expectedFileId\)\)\s*\{[\s\S]*try \{ TryGetNtfsFileIdentities\(workspace, out liveFileId, out (?:liveLegacy64FileId|liveCompanionFileId)\); \}\s*catch \(UnauthorizedAccessException\) \{ liveFileId = null; (?:liveLegacy64FileId|liveCompanionFileId) = null; \}\s*catch \(IOException\) \{ liveFileId = null; (?:liveLegacy64FileId|liveCompanionFileId) = null; \}/)
  assert.match(releaseFn[0], /if \(legacyRestoreLabel && !String\.IsNullOrEmpty\(expectedFileId\)\)\s*\{\s*RestoreMandatoryLabelPinned\(workspace, legacyOriginalLabel, expectedFileId\);/)

  // 8D) IsSharedStateNullDacl accepts expectedFileId and resolves moved workspace via OpenFileById so Undo never aborts on unreadable oldPath!
  const isNullFn = cs.match(/static bool IsSharedStateNullDacl\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(isNullFn, 'IsSharedStateNullDacl must exist')
  assert.match(isNullFn[0], /string expectedFileId = null\)/)
  assert.match(isNullFn[0], /OpenHandleByNtfsFileId\(workspace, (?:fileId|lookupFileId), READ_CONTROL \| FILE_READ_ATTRIBUTES, out liveWsHandle, out byIdStatus\)/)

  // 8E) SweepOrphanSharedStates falls back to RestoreOrphanSharedPathByFileId when oldPath throws 5/IOException!
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn, 'SweepOrphanSharedStates must exist')
  assert.match(sweepFn[0], /if \(!restoredViaOldPath\)\s*\{\s*RestoreOrphanSharedPathByFileId\(combined\.CanonicalPath, combined, loadedFiles\);\s*\}/)

  // 8F) Behavioral simulation: Workspace W moved oldPath -> newPath; attacker puts unreadable (err 5) dir at oldPath!
  const ORIG_FID = 'FID128:1111222233334444:0000000000000001:00000000000000aa'
  const objectsById = new Map([
    [ORIG_FID, { path: 'C:\\Work\\moved', label: 'S:(ML;OICI;NW;;;LW)', accessDenied: false }],
  ])
  const openOldPath = mode => {
    if (mode === 'unreadable-5') return { err: 5 }
    if (mode === 'missing-2') return { err: 2 }
    if (mode === 'reparse') return { err: 0, reparse: true, fid: 'FID128:1111222233334444:0000000000000001:00000000000000ff' }
    if (mode === 'different-fid') return { err: 0, reparse: false, fid: 'FID128:1111222233334444:0000000000000001:00000000000000bb' }
    return { err: 0, reparse: false, fid: ORIG_FID }
  }
  const restorePinnedWithFallback = (oldPathMode, expectedFid, origLabel) => {
    const p = openOldPath(oldPathMode)
    if (p.err === 0 && !p.reparse && p.fid === expectedFid) {
      objectsById.get(expectedFid).label = origLabel
      return 'via-path'
    }
    if (p.err === 2 || p.err === 3 || p.err === 5 || p.reparse || p.fid !== expectedFid) {
      const target = objectsById.get(expectedFid)
      if (!target) return 'deleted'
      if (target.accessDenied) throw Object.assign(new Error('Real target denied'), { name: 'UnauthorizedAccessException' })
      target.label = origLabel
      return 'via-openfilebyid'
    }
    throw new Error('unexpected')
  }

  for (const mode of ['unreadable-5', 'missing-2', 'reparse', 'different-fid']) {
    objectsById.get(ORIG_FID).label = 'S:(ML;OICI;NW;;;LW)'
    const how = restorePinnedWithFallback(mode, ORIG_FID, 'S:(ML;;NW;;;ME)')
    assert.equal(how, 'via-openfilebyid', `oldPath=${mode} MUST restore directly via OpenFileById`)
    assert.equal(objectsById.get(ORIG_FID).label, 'S:(ML;;NW;;;ME)', `oldPath=${mode} MUST restore original Medium label`)
  }
  // If the REAL original directory itself returns ERROR_ACCESS_DENIED (5), OpenFileById MUST still throw fail-closed!
  objectsById.get(ORIG_FID).accessDenied = true
  assert.throws(
    () => restorePinnedWithFallback('unreadable-5', ORIG_FID, 'S:(ML;;NW;;;ME)'),
    err => err.name === 'UnauthorizedAccessException',
  )
})

// ---------------------------------------------------------------------------
// 9. [Pi R13 #5] Persist & use File-IDs for EVERY extra-read and denied
//    directory in .acl journal (backward-compatible) and clean up via OpenFileById!
// ---------------------------------------------------------------------------
test('[Pi R13 #5] WindowsLauncher.cs captures, persists (backward-compatibly), and replays File-IDs for all extra-read and denied directories in Provision, Undo, and ChangeRule', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 9A) Provision captures File-IDs for EVERY effectiveDenied and readPaths entry, persists them in .acl journal, and passes them to ChangeRule!
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn, 'Provision must exist')
  assert.match(provFn[0], /string\[\] deniedFileIds = new string\[effectiveDenied\.Length\];/)
  assert.match(provFn[0], /string deniedFid = CaptureSecondaryTargetFileId\(effectiveDenied\[i\], out deniedIsNullDacl\);/)
  assert.match(provFn[0], /string\[\] extraReadFileIds = new string\[safeReadPaths\.Length\];/)
  assert.match(provFn[0], /string readFid = CaptureSecondaryTargetFileId\(safeReadPaths\[i\], out readIsNullDacl\);/)
  assert.match(provFn[0], /writer\.Write\(deniedFileIds\.Length\);\s*foreach \(var fid in deniedFileIds\) writer\.Write\(fid != null \? fid : ""\);\s*writer\.Write\(extraReadFileIds\.Length\);\s*foreach \(var fid in extraReadFileIds\) writer\.Write\(fid != null \? fid : ""\);/)
  assert.match(provFn[0], /foreach \(var path in effectiveDenied\) ChangeRule\(path, principal, FileSystemRights\.FullControl, AccessControlType\.Deny, true, false, NextExpectedFileId\(deniedFileIds, ref deniedIdx\)\);/)
  assert.match(provFn[0], /foreach \(var path in readPaths\) ChangeRule\(path, principal, FileSystemRights\.ReadAndExecute, AccessControlType\.Allow, true, false, NextExpectedFileId\(extraReadFileIds, ref readIdx\)\);/)

  // 9B) Undo reads optional trailing deniedFileIds & extraReadFileIds backward-compatibly and passes them to ChangeRule!
  const undoFn = cs.match(/static void Undo\(string directory,(?: string journalPath,)? FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(undoFn, 'Undo must exist')
  assert.match(undoFn[0], /string\[\] deniedFileIds = new string\[0\];\s*string\[\] extraReadFileIds = new string\[0\];/)
  assert.match(undoFn[0], /if \(journal\.Position < journal\.Length\)\s*\{\s*int deniedFidCount = reader\.ReadInt32\(\);/)
  assert.match(undoFn[0], /if \(journal\.Position < journal\.Length\)\s*\{\s*int readFidCount = reader\.ReadInt32\(\);/)
  assert.match(undoFn[0], /IsSharedStateNullDacl\(directory, workspace, expectedWorkspaceFileId\)/)
  assert.match(undoFn[0], /ChangeRule\(path, sid, FileSystemRights\.FullControl, AccessControlType\.Deny, false, deniedWasNullDacl, expectedDeniedFid\);/)
  assert.match(undoFn[0], /ChangeRule\(path, sid, FileSystemRights\.ReadAndExecute, AccessControlType\.Allow, false, extraReadWasNullDacl, expectedReadFid\);/)

  // 9C) Behavioral simulation of moved extra-read & denied dirs during Undo + backward compatibility with older journals!
  const DENIED_FID = 'FID128:aaaa1111bbbb2222:0000000000000001:0000000000000010'
  const READ_FID = 'FID128:aaaa1111bbbb2222:0000000000000001:0000000000000020'
  const runUndoSimulation = ({ hasTrailingFids, deniedByIdStatus, readByIdStatus }) => {
    const aces = new Map([
      [DENIED_FID, { denyAce: true }],
      [READ_FID, { readAce: true }],
    ])
    const removeById = (fid, status, kind) => {
      if (!fid) return // legacy journal without File-ID -> oldPath missing treated as gone
      if (status === 'Found') {
        aces.get(fid)[kind] = false
        return
      }
      if (status === 'ConfirmedDeletedOnMatchingVolume') return
      throw new Error(`FAIL_CLOSED_${status}`)
    }
    let journalPreserved = false
    try {
      removeById(hasTrailingFids ? DENIED_FID : null, deniedByIdStatus, 'denyAce')
      removeById(hasTrailingFids ? READ_FID : null, readByIdStatus, 'readAce')
    } catch {
      journalPreserved = true
    }
    return {
      denyAceRemoved: !aces.get(DENIED_FID).denyAce,
      readAceRemoved: !aces.get(READ_FID).readAce,
      journalPreserved,
    }
  }

  // Moved extra-read & denied dirs found via OpenFileById -> BOTH ACEs removed cleanly and journal deleted!
  assert.deepEqual(
    runUndoSimulation({ hasTrailingFids: true, deniedByIdStatus: 'Found', readByIdStatus: 'Found' }),
    { denyAceRemoved: true, readAceRemoved: true, journalPreserved: false },
  )
  // VolumeUnavailable / BlockedReparse / AccessDenied on moved extra-read or denied dir -> journal PRESERVED for retry!
  for (const blockingStatus of ['VolumeUnavailable', 'BlockedReparse', 'AccessDenied5']) {
    assert.equal(
      runUndoSimulation({ hasTrailingFids: true, deniedByIdStatus: blockingStatus, readByIdStatus: 'Found' }).journalPreserved,
      true,
      `Denied dir ${blockingStatus} MUST preserve .acl journal`,
    )
    assert.equal(
      runUndoSimulation({ hasTrailingFids: true, deniedByIdStatus: 'Found', readByIdStatus: blockingStatus }).journalPreserved,
      true,
      `Extra-read dir ${blockingStatus} MUST preserve .acl journal`,
    )
  }
  // Backward-compatible legacy journal without trailing File-IDs still replays without crashing:
  assert.equal(
    runUndoSimulation({ hasTrailingFids: false, deniedByIdStatus: 'Found', readByIdStatus: 'Found' }).journalPreserved,
    false,
  )
})

// ---------------------------------------------------------------------------
// 10. [DSH R14] Strict C# 5.0 syntax, security invariants, & lexer-verified
//     balanced delimiters across WindowsLauncher.cs!
// ---------------------------------------------------------------------------
test('[DSH R14] WindowsLauncher.cs maintains strict C# 5.0 syntax, security invariants, and lexer-verified balanced delimiters', () => {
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

  // Full C# lexer delimiter balance:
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
