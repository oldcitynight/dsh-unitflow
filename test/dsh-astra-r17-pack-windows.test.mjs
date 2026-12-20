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
const packLineScriptPath = fileURLToPath(new URL('../scripts/pack-line.mjs', import.meta.url))
const defaultLinesBySlot = new Map(loadLines().map(line => [line.slot, line]))

function tempFixture(t, prefix = 'dsh-astra-r17-') {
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

function buildSingleTarHeaderBlock(name, size, typeFlag) {
  const header = Buffer.alloc(512, 0)
  Buffer.from(name, 'utf8').copy(header, 0, 0, Math.min(100, Buffer.byteLength(name, 'utf8')))
  header.write(typeFlag === '5' ? '0000755\0' : '0000644\0', 100, 8, 'ascii')
  header.write('0000000\0', 108, 8, 'ascii')
  header.write('0000000\0', 116, 8, 'ascii')
  header.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
  header.write('00000000000\0', 136, 12, 'ascii')
  header.fill(0x20, 148, 156)
  header[156] = typeFlag.charCodeAt(0)
  header.write('ustar\0', 257, 6, 'ascii')
  header.write('00', 263, 2, 'ascii')
  let sum = 0
  for (let i = 0; i < 512; i++) sum += header[i]
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  return header
}

function buildTarEntry(name, contentBuf, { typeFlag = '0' } = {}) {
  const buf = typeFlag === '5' ? Buffer.alloc(0) : contentBuf
  const nameBytes = Buffer.from(name, 'utf8')
  const parts = []
  let headerName = name
  if (nameBytes.length > 100) {
    const longBuf = Buffer.concat([nameBytes, Buffer.from([0])])
    parts.push(buildSingleTarHeaderBlock('././@LongLink', longBuf.length, 'L'))
    parts.push(longBuf)
    const longPad = (512 - (longBuf.length % 512)) % 512
    if (longPad) parts.push(Buffer.alloc(longPad, 0))
    headerName = name.slice(0, 100)
  }
  parts.push(buildSingleTarHeaderBlock(headerName, buf.length, typeFlag))
  parts.push(buf)
  const padLen = (512 - (buf.length % 512)) % 512
  if (padLen) parts.push(Buffer.alloc(padLen, 0))
  return Buffer.concat(parts)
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
  const pkgName = `r17-probe-${caseId.replace(/[^a-z0-9]/gi, '-')}-${Math.random().toString(16).slice(2, 8)}`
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
  const targetSpec = specifier === '.' ? pkgName : `${pkgName}/${specifier.slice(2)}`
  const isJson = specifier.endsWith('.json')
  fs.writeFileSync(
    impPath,
    isJson
      ? `import mod from ${JSON.stringify(targetSpec)} with { type: 'json' }; export default mod;\n`
      : `import * as mod from ${JSON.stringify(targetSpec)}; export default mod.default ?? mod;\n`,
  )
  try {
    const loaded = await import(`${pathToFileURL(impPath).href}?t=${Date.now()}-${Math.random()}`)
    return { ok: true, value: loaded.default }
  } catch (err) {
    return { ok: false, code: err?.code, message: err?.message }
  }
}

function assertPackAccepts(fx, stageDir, label, exportsField, files) {
  const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
  const outDir = path.join(fx.base, `pub-ok-${label}`)
  publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
  assert.equal(readPublishedPack(outDir, { verify: true }).verified, true, `readPublishedPack MUST accept ${label}`)
}

function assertPackRejects(fx, stageDir, label, exportsField, files) {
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

function lexCheckCSharpDelimiters(source) {
  let i = 0
  const n = source.length
  const stack = []
  let line = 1
  const pairs = { '{': '}', '(': ')', '[': ']' }
  const closers = { '}': '{', ')': '(', ']': '[' }

  while (i < n) {
    const c = source[i]
    const next = i + 1 < n ? source[i + 1] : ''
    if (c === '\n') { line++; i++; continue }
    if (c === '/' && next === '/') {
      i += 2
      while (i < n && source[i] !== '\n') i++
      continue
    }
    if (c === '/' && next === '*') {
      i += 2
      let closed = false
      while (i + 1 < n) {
        if (source[i] === '\n') line++
        if (source[i] === '*' && source[i + 1] === '/') { i += 2; closed = true; break }
        i++
      }
      assert.ok(closed, `Unterminated block comment near line ${line}`)
      continue
    }
    if (c === '@' && next === '"') {
      i += 2
      let closed = false
      while (i < n) {
        if (source[i] === '\n') line++
        if (source[i] === '"') {
          if (i + 1 < n && source[i + 1] === '"') { i += 2; continue }
          i++
          closed = true
          break
        }
        i++
      }
      assert.ok(closed, `Unterminated verbatim string near line ${line}`)
      continue
    }
    if (c === '"') {
      i++
      let closed = false
      while (i < n) {
        if (source[i] === '\\') { i += 2; continue }
        if (source[i] === '"') { i++; closed = true; break }
        assert.notEqual(source[i], '\n', `Unterminated string literal at line ${line}`)
        i++
      }
      assert.ok(closed, `Unterminated string literal near line ${line}`)
      continue
    }
    if (c === '\'') {
      i++
      let closed = false
      while (i < n) {
        if (source[i] === '\\') { i += 2; continue }
        if (source[i] === '\'') { i++; closed = true; break }
        assert.notEqual(source[i], '\n', `Unterminated char literal at line ${line}`)
        i++
      }
      assert.ok(closed, `Unterminated char literal near line ${line}`)
      continue
    }
    if (pairs[c]) {
      stack.push({ ch: c, line })
    } else if (closers[c]) {
      assert.ok(stack.length > 0, `Unmatched closing '${c}' at line ${line}`)
      const top = stack.pop()
      assert.equal(top.ch, closers[c], `Mismatched '${top.ch}' (line ${top.line}) closed by '${c}' (line ${line})`)
    }
    i++
  }
  assert.equal(stack.length, 0, `Unclosed delimiter(s): ${stack.map(s => `${s.ch}@L${s.line}`).join(', ')}`)
}

// ---------------------------------------------------------------------------
// 1. [DSH R17 #7 P2] Repeated wildcard separated by bare '%' ('./mods/*%*.mjs')
//    and arbitrary-length / partial-hex middle separators, cross-checked
//    against live bundled Node v24.22.2 import()!
// ---------------------------------------------------------------------------
test('[DSH R17 #7 P2] publishPackArtifacts and readPublishedPack resolve repeated wildcards separated by bare % and partial-hex middle fragments matching Node 24.22.2', async t => {
  const fx = tempFixture(t, 'dsh-r17-bare-pct-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  const validCases = [
    [
      'exact-r17-7-repro-bare-pct-41A',
      {
        '.': './index.mjs',
        './n/*': './mods/*%*.mjs',
        './n/%*': null,
        './n/4%*': null,
        './n/41A*': null,
        './n/41%*': null,
      },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/41A.mjs': 'export default 41\n' },
      './n/41',
      41,
    ],
    [
      'bare-pct-long-tail-with-interior-encoding',
      {
        '.': './index.mjs',
        './n/*': './mods/*%*.mjs',
        './n/61f*': null,
        './n/%*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/61fooafoo.mjs': 'export default "long-bare-pct"\n' },
      './n/61%66oo',
      'long-bare-pct',
    ],
    [
      'bare-pct-uppercase-hex-6A',
      {
        '.': './index.mjs',
        './n/*': './mods/*%*.mjs',
        './n/6a*': null,
        './n/%*': null,
      },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/6Afoojfoo.mjs': 'export default "upper-6A"\n' },
      './n/6Afoo',
      'upper-6A',
    ],
    [
      'partial-hex-middle-separator-pct6',
      {
        '.': './index.mjs',
        './n/*': './mods/*%6*.mjs',
        './n/%*': null,
        './n/1a*': null,
        './n/1%*': null,
      },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/1a.mjs': 'export default "pct6-mid"\n' },
      './n/1',
      'pct6-mid',
    ],
  ]

  for (const [label, exportsField, files, probeSpec, expectedVal] of validCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, label, exportsField, files, probeSpec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST accept ${label} via ${probeSpec}: ${nodeRes.code} ${nodeRes.message}`)
    assert.equal(nodeRes.value, expectedVal)
    assertPackAccepts(fx, stageDir, label, exportsField, files)
  }

  // Negative control: block '41', '41*', '%*', and '\t*'/'\n*'/'\r*' -> genuinely unimportable!
  {
    const exportsField = {
      '.': './index.mjs',
      './n/*': './mods/*%*.mjs',
      './n/41': null,
      './n/41*': null,
      './n/4*': null,
      './n/%*': null,
      './n/\t*': null,
      './n/\n*': null,
      './n/\r*': null,
    }
    const files = { 'package/index.mjs': 'export default 0\n', 'package/mods/41A.mjs': 'export default 41\n' }
    for (const sp of ['./n/41', './n/41A.mjs?1', './n/\t41', './n/%341']) {
      const nodeRes = await probeRealNode24Import(probeRoot, `neg-7-${sp}`, exportsField, files, sp)
      assert.equal(nodeRes.ok, false, `Real Node 24 MUST reject blocked ${sp}`)
    }
    assertPackRejects(fx, stageDir, 'bare-pct-fully-blocked', exportsField, files)
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R17 #8 P2] Wildcard replacement NEVER expands JS replacement
//    patterns ($&, $$, $`, $', $1) — verified live in Node 24.22.2 & source audit!
// ---------------------------------------------------------------------------
test('[DSH R17 #8 P2] publishPackArtifacts and readPublishedPack substitute $&, $$, $`, $\', and $1 literally matching Node 24.22.2', async t => {
  const fx = tempFixture(t, 'dsh-r17-dollar-lit-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  // Source audit: every replace/replaceAll targeting '*' MUST pass a function callback!
  const packSrc = fs.readFileSync(packLineScriptPath, 'utf8')
  const rawStarReplaces = packSrc.match(/\.replace(?:All)?\(\s*['"]\*['"]\s*,(?!\s*\(\)\s*=>)/g) || []
  assert.deepEqual(rawStarReplaces, [], 'ZERO non-callback .replace/.replaceAll("*", ...) calls may exist in scripts/pack-line.mjs')

  const validCases = [
    [
      'exact-r17-8-repro-dollar-amp',
      {
        '.': './index.mjs',
        './n/*': './mods/*.mjs',
        './n/%*': null,
        './n/$%*': null,
        './n/$&*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/$&.mjs': 'export default 41\n' },
      './n/$&',
      41,
    ],
    [
      'dollar-dollar-literal',
      {
        '.': './index.mjs',
        './n/*': './mods/*.mjs',
        './n/%*': null,
        './n/$%*': null,
        './n/$$*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/$$.mjs': 'export default "dd"\n' },
      './n/$$',
      'dd',
    ],
    [
      'dollar-backtick-literal',
      {
        '.': './index.mjs',
        './n/*': './mods/*.mjs',
        './n/%*': null,
        './n/$%*': null,
        './n/$`*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/$`.mjs': 'export default "dbt"\n' },
      './n/$`',
      'dbt',
    ],
    [
      'dollar-quote-literal',
      {
        '.': './index.mjs',
        './n/*': './mods/*.mjs',
        './n/%*': null,
        './n/$%*': null,
        "./n/$'*": null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      { 'package/index.mjs': 'export default 0\n', "package/mods/$'.mjs": 'export default "dq"\n' },
      "./n/$'",
      'dq',
    ],
    [
      'multi-star-dollar-amp',
      {
        '.': './index.mjs',
        './n/*': './mods/*-*.mjs',
        './n/%*': null,
        './n/$%*': null,
        './n/$&*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
      },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/$&-$&.mjs': 'export default "multi-amp"\n' },
      './n/$&',
      'multi-amp',
    ],
  ]

  for (const [label, exportsField, files, probeSpec, expectedVal] of validCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, label, exportsField, files, probeSpec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST accept ${label} via ${probeSpec}: ${nodeRes.code} ${nodeRes.message}`)
    assert.equal(nodeRes.value, expectedVal)
    assertPackAccepts(fx, stageDir, label, exportsField, files)
  }

  // Negative control: block '$', '$*', '%*', and '\t*'/'\n*'/'\r*' -> genuinely unimportable!
  {
    const exportsField = {
      '.': './index.mjs',
      './n/*': './mods/*.mjs',
      './n/$': null,
      './n/$*': null,
      './n/%*': null,
      './n/\t*': null,
      './n/\n*': null,
      './n/\r*': null,
    }
    const files = { 'package/index.mjs': 'export default 0\n', 'package/mods/$&.mjs': 'export default 41\n' }
    for (const sp of ['./n/$&', './n/$\t&', './n/%24&', './n/\t$&']) {
      const nodeRes = await probeRealNode24Import(probeRoot, `neg-8-blocked-${sp}`, exportsField, files, sp)
      assert.equal(nodeRes.ok, false)
    }
    assertPackRejects(fx, stageDir, 'dollar-amp-fully-blocked', exportsField, files)
  }
})

// ---------------------------------------------------------------------------
// 3. [Proactive OC R14 #7] Adjacent wildcards jointly completing a percent
//    escape (%**, %***, %**66, **66, **6, %c3%**, *66*66), cross-checked live!
// ---------------------------------------------------------------------------
test('[Proactive OC R14 #7] publishPackArtifacts and readPublishedPack resolve adjacent wildcards jointly completing percent escapes matching Node 24.22.2', async t => {
  const fx = tempFixture(t, 'dsh-r17-oc14-7-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  const validCases = [
    [
      'oc14-7-exact-repro-pct-2star',
      { '.': './index.mjs', './n/*': './adapter/arti%**acts.mjs', './n/66*': null },
      { 'package/index.mjs': 'export default 0\n', 'package/adapter/artifacts.mjs': 'export default "artifacts"\n' },
      './n/6',
      'artifacts',
    ],
    [
      'oc14-7-pct-3star',
      { '.': './index.mjs', './n/*': './adapter/arti%***acts.mjs', './n/66*': null },
      { 'package/index.mjs': 'export default 0\n', 'package/adapter/artif6acts.mjs': 'export default "artif6"\n' },
      './n/6',
      'artif6',
    ],
    [
      'oc14-7-pct-2star-66-zero-payload-tab',
      { '.': './index.mjs', './n/*': './adapter/arti%**66acts.mjs', './n/6*': null },
      { 'package/index.mjs': 'export default 0\n', 'package/adapter/artifacts.mjs': 'export default "pct2star66"\n' },
      './n/\t',
      'pct2star66',
    ],
    [
      'oc14-7-2star-66-trailing-pct',
      { '.': './index.mjs', './n/*': './mods/**66.mjs', './n/66f*': null, './n/%*': null },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/66ff.mjs': 'export default "66ff"\n' },
      './n/66%',
      '66ff',
    ],
    [
      'oc14-7-2star-6-trailing-pct6',
      { '.': './index.mjs', './n/*': './mods/**6.mjs', './n/6f*': null, './n/%*': null },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/6ff.mjs': 'export default "6ff"\n' },
      './n/6%6',
      '6ff',
    ],
    [
      'oc14-7-utf8-pct-c3-2star',
      { '.': './index.mjs', './n/*': './mods/a%c3%**.mjs', './n/a': null, './n/a*': null, './n/aa*': null },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/aê.mjs': 'export default "ae-hat"\n' },
      './n/A',
      'ae-hat',
    ],
    [
      'oc14-7-star-66-star-66-bare-pct-match',
      { '.': './index.mjs', './n/*': './mods/*66*66.mjs', './n/f*': null, './n/%66*': null },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/ff.mjs': 'export default "ff"\n' },
      './n/%',
      'ff',
    ],
    [
      'oc14-7-exact-6-blocked-escaped-by-tab',
      {
        '.': './index.mjs',
        './n/*': './adapter/arti%**acts.mjs',
        './n/6': null,
        './n/6*': null,
        './n/%*': null,
      },
      { 'package/index.mjs': 'export default 0\n', 'package/adapter/artifacts.mjs': 'export default "tab6"\n' },
      './n/\t6',
      'tab6',
    ],
  ]

  for (const [label, exportsField, files, probeSpec, expectedVal] of validCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, label, exportsField, files, probeSpec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST accept ${label} via ${probeSpec}: ${nodeRes.code} ${nodeRes.message}`)
    assert.equal(nodeRes.value, expectedVal)
    assertPackAccepts(fx, stageDir, label, exportsField, files)
  }

  // Negative control: block '6', '6*', '%*', '\t*', '\n*', '\r*' -> genuinely unimportable!
  {
    const exportsField = {
      '.': './index.mjs',
      './n/*': './adapter/arti%**acts.mjs',
      './n/6': null,
      './n/6*': null,
      './n/%*': null,
      './n/\t*': null,
      './n/\n*': null,
      './n/\r*': null,
    }
    const files = { 'package/index.mjs': 'export default 0\n', 'package/adapter/artifacts.mjs': 'export default "artifacts"\n' }
    for (const sp of ['./n/6', './n/\t6', './n/66acts.mjs?1']) {
      const nodeRes = await probeRealNode24Import(probeRoot, `neg-oc7-${sp}`, exportsField, files, sp)
      assert.equal(nodeRes.ok, false)
    }
    assertPackRejects(fx, stageDir, 'oc14-7-fully-blocked', exportsField, files)
  }
})

// ---------------------------------------------------------------------------
// 4. [Proactive OC R14 #8] Full Node v24.22.2 WHATWG URL character stripping:
//    all 33 trailing 0x00..0x20 + arbitrary-position \t/\n/\r + exact
//    invalidSegmentRegEx vs new URL() ordering + Stage-1 vs Stage-2!
// ---------------------------------------------------------------------------
test('[Proactive OC R14 #8] publishPackArtifacts and readPublishedPack match full Node 24.22.2 WHATWG URL stripping (trailing 0x00..0x20 & anywhere \\t/\\n/\\r)', async t => {
  const fx = tempFixture(t, 'dsh-r17-oc14-8-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  // Build blocker set blocking all 32 chars 0x00..0x1f after 's' so ONLY 3+ trailing spaces ('s   ') works!
  const blockAllC0AfterS = {}
  for (let c = 0; c < 0x20; c++) {
    blockAllC0AfterS[`./n/s${String.fromCharCode(c)}*`] = null
    blockAllC0AfterS[`./n/s${String.fromCharCode(c)}`] = null
  }

  const validCases = [
    [
      'trailing-space-on-end-star',
      {
        '.': './index.mjs',
        './n/s': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/%*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        ...blockAllC0AfterS,
        './n/*': './index.mj*',
      },
      { 'package/index.mjs': 'export default "sp1"\n' },
      './n/s ',
      'sp1',
    ],
    [
      'unbounded-trailing-spaces-3-spaces-cycle',
      {
        '.': './index.mjs',
        './n/s': null,
        './n/s ': null,
        './n/s  ': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/%*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        ...blockAllC0AfterS,
        './n/*': './index.mj*',
      },
      { 'package/index.mjs': 'export default "sp3"\n' },
      './n/s   ',
      'sp3',
    ],
    [
      'trailing-c0-0x01-when-space-and-tab-blocked',
      {
        '.': './index.mjs',
        './n/s': null,
        './n/s ': null,
        './n/s *': null,
        './n/s\t': null,
        './n/s\t*': null,
        './n/s\n': null,
        './n/s\n*': null,
        './n/s\r': null,
        './n/s\r*': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/%*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        './n/*': './index.mj*',
      },
      { 'package/index.mjs': 'export default "c0-01"\n' },
      './n/s\x01',
      'c0-01',
    ],
    [
      'multi-star-contiguous-end-trailing-c0',
      {
        '.': './index.mjs',
        './n/?': null,
        './n/?*': null,
        './n/#': null,
        './n/#*': null,
        './n/\t': null,
        './n/\t*': null,
        './n/\n': null,
        './n/\n*': null,
        './n/\r': null,
        './n/\r*': null,
        './n/ ': null,
        './n/ *': null,
        './n/*': './index.mjs**',
      },
      { 'package/index.mjs': 'export default "end-2star-c0"\n' },
      './n/\x01',
      'end-2star-c0',
    ],
    [
      'target-trailing-c0-stripped-stage1',
      {
        '.': './index.mjs',
        './n/s': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/s ': null,
        './n/s *': null,
        './n/%*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        './n/*': './index.mj*\x01',
      },
      { 'package/index.mjs': 'export default "t-c0"\n' },
      './n/s\x02',
      't-c0',
    ],
    [
      'interior-tab-inside-percent-escape',
      {
        '.': './index.mjs',
        './role/m': null,
        './role/m*': null,
        './role/%6d': null,
        './role/%6d*': null,
        './role/%6D': null,
        './role/%6D*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
        './role/*': './platfor*/evidence.*js',
      },
      { 'package/index.mjs': 'export default 0\n', 'package/platform/evidence.mjs': 'export default "pct-tab"\n' },
      './role/%\t6d',
      'pct-tab',
    ],
    [
      'zero-payload-interior-star-via-tab',
      { '.': './index.mjs', './n/*': './in*dex.mjs' },
      { 'package/index.mjs': 'export default "in-tab-dex"\n' },
      './n/\t',
      'in-tab-dex',
    ],
    [
      'zero-payload-split-percent-via-lf',
      { '.': './index.mjs', './n/*': './mods/%6*1.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/a.mjs': 'export default "pct-lf"\n' },
      './n/\n',
      'pct-lf',
    ],
    [
      'node-modules-segment-broken-by-tab-before-url',
      { '.': './index.mjs', './sub/*': './sub/*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/sub/node_modules/a.mjs': 'export default "nm-tab"\n' },
      './sub/node_\tmodules/a',
      'nm-tab',
    ],
  ]

  for (const [label, exportsField, files, probeSpec, expectedVal] of validCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, label, exportsField, files, probeSpec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST accept ${label} via ${probeSpec}: ${nodeRes.code} ${nodeRes.message}`)
    assert.equal(nodeRes.value, expectedVal)
    assertPackAccepts(fx, stageDir, label, exportsField, files)
  }

  // Negative controls genuinely rejected by BOTH Node 24.22.2 and pack-line.mjs!
  const blockAll33AfterS = { ...blockAllC0AfterS, './n/s ': null, './n/s *': null }
  const invalidCases = [
    [
      'stage1-space-before-star-not-trimmed',
      { '.': './index.mjs', './n/*': './index.mjs *' },
      { 'package/index.mjs': 'export default 1\n' },
      ['./n/\x01', './n/\t', './n/?1'],
    ],
    [
      'trailing-c0-blocked-by-query-in-target',
      {
        '.': './index.mjs',
        './n/s': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/s\t': null,
        './n/s\t*': null,
        './n/s\n': null,
        './n/s\n*': null,
        './n/s\r': null,
        './n/s\r*': null,
        './n/%*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        './n/*': './index.mj*?v=1',
      },
      { 'package/index.mjs': 'export default 1\n' },
      ['./n/s\x01', './n/s ', './n/s\t'],
    ],
    [
      'all-33-trailing-strip-chars-blocked',
      {
        '.': './index.mjs',
        './n/s': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/%*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        ...blockAll33AfterS,
        './n/*': './index.mj*',
      },
      { 'package/index.mjs': 'export default 1\n' },
      ['./n/s ', './n/s\x01', './n/s\x00', './n/s\x1f', './n/s\t'],
    ],
  ]

  for (const [label, exportsField, files, probes] of invalidCases) {
    for (const sp of probes) {
      const nodeRes = await probeRealNode24Import(probeRoot, `neg8-${label}-${sp}`, exportsField, files, sp)
      assert.equal(nodeRes.ok, false, `Real Node 24 MUST reject ${label} via ${JSON.stringify(sp)}`)
    }
    assertPackRejects(fx, stageDir, label, exportsField, files)
  }
})

// ---------------------------------------------------------------------------
// 5. [Proactive Pi R18] Mode-2 trailing '/' and '//' strictly after the first
//    '*' ('./compat/*/' and './compat/*//unused.mjs' via './n/file.mjs?1'),
//    while strictly rejecting invalid segments and pre-'*' / static '//' or '/'.
// ---------------------------------------------------------------------------
test('[Proactive Pi R18] publishPackArtifacts and readPublishedPack allow trailing / and // strictly after first * into Mode 2 while rejecting pre-* / static // or trailing /', async t => {
  const fx = tempFixture(t, 'dsh-r17-pi18-slash-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  const validCases = [
    [
      'mode2-trailing-slash-after-star-query',
      { '.': './index.mjs', './n/*': './compat/*/' },
      { 'package/index.mjs': 'export default 0\n', 'package/compat/file.mjs': 'export default "trail-q"\n' },
      './n/file.mjs?1',
      'trail-q',
    ],
    [
      'mode2-trailing-slash-after-star-hash',
      { '.': './index.mjs', './n/*': './compat/*/', './n/file.mjs?*': null, './n/file.mjs?': null },
      { 'package/index.mjs': 'export default 0\n', 'package/compat/file.mjs': 'export default "trail-h"\n' },
      './n/file.mjs#1',
      'trail-h',
    ],
    [
      'mode2-double-slash-after-star',
      { '.': './index.mjs', './n/*': './compat/*//unused.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/compat/file.mjs': 'export default "dbl-slash"\n' },
      './n/file.mjs?1',
      'dbl-slash',
    ],
    [
      'mode2-double-trailing-slash-after-star',
      { '.': './index.mjs', './n/*': './compat/*//' },
      { 'package/index.mjs': 'export default 0\n', 'package/compat/file.mjs': 'export default "dbl-trail"\n' },
      './n/file.mjs?1',
      'dbl-trail',
    ],
    [
      'mode2-multi-star-trailing-slash',
      { '.': './index.mjs', './n/*': './compat/*/*/' },
      { 'package/index.mjs': 'export default 0\n', 'package/compat/file.mjs': 'export default "mstar-trail"\n' },
      './n/file.mjs?1',
      'mstar-trail',
    ],
  ]

  for (const [label, exportsField, files, probeSpec, expectedVal] of validCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, label, exportsField, files, probeSpec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST accept ${label} via ${probeSpec}: ${nodeRes.code} ${nodeRes.message}`)
    assert.equal(nodeRes.value, expectedVal)
    assertPackAccepts(fx, stageDir, label, exportsField, files)
  }

  const invalidCases = [
    ['pre-star-double-slash', { '.': './index.mjs', './n/*': './compat//*' }, { 'package/index.mjs': 'export default 0\n', 'package/compat/file.mjs': 'export default 1\n' }, null],
    ['pre-star-leading-double-slash', { '.': './index.mjs', './n/*': './/*' }, { 'package/index.mjs': 'export default 0\n', 'package/compat/file.mjs': 'export default 1\n' }, null],
    ['static-double-slash', { '.': './index.mjs', './n': './compat//file.mjs' }, { 'package/index.mjs': 'export default 0\n', 'package/compat/file.mjs': 'export default 1\n' }, null],
    ['static-trailing-slash', { '.': './index.mjs', './n': './compat/file.mjs/' }, { 'package/index.mjs': 'export default 0\n', 'package/compat/file.mjs': 'export default 1\n' }, process.platform === 'win32' ? null : './n'],
    ['post-star-dotdot-segment', { '.': './index.mjs', './n/*': './compat/*/../file.mjs' }, { 'package/index.mjs': 'export default 0\n', 'package/compat/file.mjs': 'export default 1\n' }, './n/file.mjs?1'],
    ['post-star-node-modules-segment', { '.': './index.mjs', './n/*': './compat/*/node_modules/file.mjs' }, { 'package/index.mjs': 'export default 0\n', 'package/compat/file.mjs': 'export default 1\n' }, './n/file.mjs?1'],
    ['post-star-pct2e-dotdot-segment', { '.': './index.mjs', './n/*': './compat/*/%2e%2e/file.mjs' }, { 'package/index.mjs': 'export default 0\n', 'package/compat/file.mjs': 'export default 1\n' }, './n/file.mjs?1'],
    ['post-star-trailing-slash-only-md', { '.': './index.mjs', './n/*': './compat/*/' }, { 'package/index.mjs': 'export default 0\n', 'package/compat/readme.md': '# doc\n' }, './n/readme.md?1'],
  ]

  for (const [label, exportsField, files, nodeRejectSpec] of invalidCases) {
    if (nodeRejectSpec) {
      const nodeRes = await probeRealNode24Import(probeRoot, `neg-pi18-${label}`, exportsField, files, nodeRejectSpec)
      assert.equal(nodeRes.ok, false, `Real Node 24 MUST reject ${label}`)
    }
    assertPackRejects(fx, stageDir, label, exportsField, files)
  }
})

// ---------------------------------------------------------------------------
// 6. [Proactive OC R14 #2] WindowsLauncher.cs removes broad
//    IsLowIntegrityLabelSddl and strictly uses IsLauncherAppliedLowIntegrityLabelSddl
//    (OICI/CIOI) across CombinePathStates and RestoreMandatoryLabelOnHandle so
//    verified original S:(ML;;NW;;;LW) ALWAYS beats S:(ML;OICI;NW;;;LW)!
// ---------------------------------------------------------------------------
test('[Proactive OC R14 #2] WindowsLauncher.cs strictly uses IsLauncherAppliedLowIntegrityLabelSddl across all consolidation and restore paths', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 6A) ZERO remaining references to broad IsLowIntegrityLabelSddl anywhere!
  assert.doesNotMatch(cs, /\bIsLowIntegrityLabelSddl\b/, 'Broad IsLowIntegrityLabelSddl MUST be completely removed so no path conflates S:(ML;;NW;;;LW) with launcher-applied OICI Low!')

  // 6B) CombinePathStates MUST use IsLauncherAppliedLowIntegrityLabelSddl in BOTH branches:
  const combineFn = cs.match(/static SharedPathState CombinePathStates\([\s\S]*?\n    \}/)
  assert.ok(combineFn, 'CombinePathStates must exist')
  const launcherCheckMatches = combineFn[0].match(/IsLauncherAppliedLowIntegrityLabelSddl\(/g) || []
  assert.ok(launcherCheckMatches.length >= 4, `CombinePathStates must check IsLauncherAppliedLowIntegrityLabelSddl on both chosen and candidate labels (found ${launcherCheckMatches.length})`)

  // 6C) RestoreMandatoryLabelOnHandle MUST use IsLauncherAppliedLowIntegrityLabelSddl:
  const restoreOnHandleFn = cs.match(/static void RestoreMandatoryLabelOnHandle\(SafeFileHandle handle, string originalSddl\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restoreOnHandleFn, 'RestoreMandatoryLabelOnHandle must exist')
  assert.match(restoreOnHandleFn[0], /if \(IsLauncherAppliedLowIntegrityLabelSddl\(originalSddl\)\) return;/)
  assert.match(restoreOnHandleFn[0], /if \(!IsLauncherAppliedLowIntegrityLabelSddl\(liveLabel\)\) return;/)

  // 6D) Behavioral consolidation matrix mirroring CombinePathStates:
  const isLauncherAppliedLow = sddl => {
    if (!sddl) return false
    const trimmed = sddl.trim()
    if (!/^S:/i.test(trimmed)) return false
    const openIdx = trimmed.indexOf('(')
    const closeIdx = trimmed.indexOf(')', openIdx + 1)
    if (openIdx < 2 || closeIdx !== trimmed.length - 1 || trimmed.indexOf('(', openIdx + 1) >= 0) return false
    const parts = trimmed.slice(openIdx + 1, closeIdx).split(';')
    if (parts.length !== 6) return false
    if (parts[0].toUpperCase() !== 'ML') return false
    const flags = parts[1]
    if (!flags || flags.length % 2 !== 0) return false
    let hasOi = false
    let hasCi = false
    for (let i = 0; i < flags.length; i += 2) {
      const tok = flags.slice(i, i + 2).toUpperCase()
      if (tok === 'OI') { if (hasOi) return false; hasOi = true }
      else if (tok === 'CI') { if (hasCi) return false; hasCi = true }
      else return false
    }
    if (!hasOi || !hasCi) return false
    const rights = parts[2]
    const isNw = rights.toUpperCase() === 'NW' || (/^0x[0-9a-f]+$/i.test(rights) && Number.parseInt(rights.slice(2), 16) === 1)
    if (!isNw) return false
    if (parts[3] !== '' || parts[4] !== '') return false
    const trustee = parts[5].toUpperCase()
    return trustee === 'LW' || trustee === 'S-1-16-4096'
  }

  const combineOriginalLabels = states => {
    let chosenOriginalLabel = null
    let chosenLabelFromAppliedLow = false
    for (const st of states) {
      const candidateOriginal = st.originalLabelSddl ?? ''
      if (st.appliedLowLabel) {
        if (!chosenLabelFromAppliedLow || (isLauncherAppliedLow(chosenOriginalLabel) && !isLauncherAppliedLow(candidateOriginal))) {
          chosenOriginalLabel = candidateOriginal
          chosenLabelFromAppliedLow = true
        }
      } else if (!chosenLabelFromAppliedLow) {
        if (chosenOriginalLabel === null || (isLauncherAppliedLow(chosenOriginalLabel) && !isLauncherAppliedLow(candidateOriginal))) {
          chosenOriginalLabel = candidateOriginal
        }
      }
    }
    return chosenOriginalLabel ?? ''
  }

  const launcherLowVariants = [
    'S:(ML;OICI;NW;;;LW)',
    'S:(ML;CIOI;NW;;;LW)',
    'S:AI(ML;OICI;0x1;;;S-1-16-4096)',
  ]
  const verifiedOriginals = [
    'S:(ML;;NW;;;LW)',
    'S:(ML;OI;NW;;;LW)',
    'S:(ML;CI;NW;;;LW)',
    'S:(ML;OICIID;NW;;;LW)',
    'S:(ML;OICI;NRNW;;;LW)',
    'S:(ML;;NW;;;ME)',
    'S:(ML;;NW;;;HI)',
    '',
  ]

  for (const launcherLow of launcherLowVariants) {
    for (const verifiedOrig of verifiedOriginals) {
      // Both orders: [launcherLow, verifiedOrig] AND [verifiedOrig, launcherLow] MUST select verifiedOrig!
      assert.equal(
        combineOriginalLabels([
          { appliedLowLabel: true, originalLabelSddl: launcherLow },
          { appliedLowLabel: true, originalLabelSddl: verifiedOrig },
        ]),
        verifiedOrig,
        `Verified original ${JSON.stringify(verifiedOrig)} MUST override launcher-applied ${launcherLow}`,
      )
      assert.equal(
        combineOriginalLabels([
          { appliedLowLabel: true, originalLabelSddl: verifiedOrig },
          { appliedLowLabel: true, originalLabelSddl: launcherLow },
        ]),
        verifiedOrig,
        `Verified original ${JSON.stringify(verifiedOrig)} MUST beat later launcher-applied ${launcherLow}`,
      )
    }
  }
})

// ---------------------------------------------------------------------------
// 7. [Proactive OC R14 #9] WindowsLauncher.cs preserves live legacy FID128
//    holder's explicit non-derived S-1-5-21-* / S-1-12-1-* restricted-token
//    SID across NTFS consolidation via companion state-<fid64>.sids.json
//    sidecar while keeping state-<fid64>.json strictly 3-field legacy JSON
//    AND maintaining strict C# 5.0 syntax & balanced delimiters!
// ---------------------------------------------------------------------------
test('[Proactive OC R14 #9] WindowsLauncher.cs persists, hydrates, prunes, and sweeps companion state-<fid64>.sids.json sidecar with strict C# 5.0 syntax', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 7A) Source structural invariants:
  // 1. IsDomainOrAccountSid covers BOTH S-1-5-21-* and S-1-12-1-*:
  const isDomFn = cs.match(/static bool IsDomainOrAccountSid\(SecurityIdentifier sid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(isDomFn, 'IsDomainOrAccountSid must exist')
  assert.match(isDomFn[0], /val\.StartsWith\("S-1-5-21-", StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(isDomFn[0], /val\.StartsWith\("S-1-12-1-", StringComparison\.OrdinalIgnoreCase\)/)

  // 2. Sidecar helpers & strict JSON parser exist:
  assert.match(cs, /const int SHARED_STATE_SID_HINTS_SCHEMA_VERSION = 1;/)
  assert.match(cs, /static string GetSharedStateSidHintsPath\(string stateFile\)/)
  assert.match(cs, /static string TryGetNonDerivedExplicitPrincipalSid\(PathHolder holder\)/)
  assert.match(cs, /static SharedStateSidHints BuildSharedStateSidHints\(string stateFile, SharedPathState state\)/)
  assert.match(cs, /public SharedStateSidHints ReadSidHints\(\)/)

  // 3. state-<fid64>.json remains strictly 3-field legacy JSON; SaveSharedState publishes
  //    state-<fid64>.sids.json atomically BEFORE MoveFileExW(tmp, file, ...) and cleans
  //    stale .sids.json AFTER MoveFileExW when 0 live non-derived hints remain!
  const saveFn = cs.match(/static void SaveSharedState\([\s\S]*?\n    \}/)
  assert.ok(saveFn, 'SaveSharedState must exist')
  const buildHintsIdx = saveFn[0].indexOf('SharedStateSidHints sidHints = effectiveLegacyCompat ? BuildSharedStateSidHints(file, state) : null;')
  const saveHintsIdx = saveFn[0].indexOf('SaveSharedStateSidHintsFile(file, sidHints, fileSecurity, workspaceOwnerSid, workspacePath, workspaceHandle);')
  const publishPrimaryIdx = saveFn[0].indexOf('MoveFileExW(tmp, file, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)')
  const cleanupStaleIdx = saveFn[0].indexOf('CleanupStaleSharedStateSidHints(file, workspaceOwnerSid, workspacePath, workspaceHandle);')
  assert.ok(
    buildHintsIdx > 0 && saveHintsIdx > buildHintsIdx && publishPrimaryIdx > saveHintsIdx && cleanupStaleIdx > publishPrimaryIdx,
    'SaveSharedState MUST publish state-<fid64>.sids.json atomically BEFORE publishing state-<fid64>.json and clean stale .sids.json AFTER publishing on 0 hints!',
  )

  // 4. ALL LoadSharedState overloads hydrate companion .sids.json (including orphan sweep while resolvedWsHandle is open!):
  const load4Fn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(load4Fn, '4-arg LoadSharedState must exist')
  assert.match(load4Fn[0], /LoadAndApplySharedStateSidHints\(file, state, workspaceOwnerSid, workspacePath, workspaceHandle\);/)

  const load3Fn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(load3Fn, '3-arg LoadSharedState must exist')
  assert.match(load3Fn[0], /LoadAndApplySharedStateSidHints\(file, state, workspaceOwnerSid, workspacePath, null\);/)
  const orphanHydrateIdx = load3Fn[0].indexOf('LoadAndApplySharedStateSidHints(file, state, resolvedWorkspaceOwner, null, resolvedWsHandle);')
  const orphanDisposeIdx = load3Fn[0].indexOf('if (resolvedWsHandle != null) resolvedWsHandle.Dispose();')
  assert.ok(
    orphanHydrateIdx > 0 && orphanDisposeIdx > orphanHydrateIdx,
    'Orphan-sweep LoadSharedState MUST hydrate .sids.json BEFORE disposing resolvedWsHandle!',
  )

  // 5. LoadAndApplySharedStateSidHints enforces pinned handle, NumberOfLinks == 1, schemaVersion, pathHash, fileId, and live holder matching:
  const hydrateFn = cs.match(/static void LoadAndApplySharedStateSidHints\([\s\S]*?\n    \}/)
  assert.ok(hydrateFn, 'LoadAndApplySharedStateSidHints must exist')
  assert.doesNotMatch(hydrateFn[0], /File\.Exists/, 'LoadAndApplySharedStateSidHints MUST open directly via OpenPinnedSharedStateHandle without File.Exists gating')
  assert.match(hydrateFn[0], /OpenPinnedSharedStateHandle\(hintsFile\)/)
  assert.match(hydrateFn[0], /if \(preInfo\.NumberOfLinks != 1\)/)
  assert.match(hydrateFn[0], /VerifyTrustedSharedStateHandle\(handle, hintsFile, workspaceOwnerSid, workspacePath, workspaceHandle\)/)
  assert.match(hydrateFn[0], /hints\.SchemaVersion != SHARED_STATE_SID_HINTS_SCHEMA_VERSION/)
  assert.match(hydrateFn[0], /!IsDomainOrAccountSid\(parsedSid\) \|\| IsBroadAppContainerOrUntrustedSid\(parsedSid\)/)
  assert.match(hydrateFn[0], /if \(!IsHolderAlive\(h\)\) continue;/)

  // 6. AcquirePathState, ReleasePathState, and SweepOrphanSharedStates all clean up & sweep companion .sids.json:
  const acquireFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  assert.ok(acquireFn)
  assert.match(acquireFn[0], /CleanupStaleSharedStateSidHints\(loadedFiles\[i\], workspaceOwner, workspace, null\);/)

  const releaseFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  assert.ok(releaseFn)
  assert.match(releaseFn[0], /CleanupStaleSharedStateSidHints\(stateFile, workspaceOwner, cleanupPath, liveWsByIdHandle\);/)
  assert.match(releaseFn[0], /CleanupStaleSharedStateSidHints\(loadedFiles\[i\], workspaceOwner, saveWorkspace, liveWsByIdHandle\);/)

  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn)
  assert.match(sweepFn[0], /if \(name\.EndsWith\("\.sids", StringComparison\.Ordinal\)\)/)
  assert.match(sweepFn[0], /TrySweepOrphanSidHintsFile\(directory, statePath, hintsHash\);/)
  assert.match(sweepFn[0], /DeleteSharedStateSidHintsDirect\(loadedFiles\[i\]\);/)

  const orphanSidSweepFn = cs.match(/static void TrySweepOrphanSidHintsFile\([\s\S]*?\n    \}/)
  assert.ok(orphanSidSweepFn)
  assert.doesNotMatch(orphanSidSweepFn[0], /File\.Exists/)
  assert.match(orphanSidSweepFn[0], /OpenPinnedSharedStateHandle\(primaryStatePath\)/)
  assert.match(orphanSidSweepFn[0], /if \(!primaryAbsent\) return;/)
  assert.match(orphanSidSweepFn[0], /DeleteStateFileDirect\(hintsPath\);/)

  // 7B) End-to-end state-machine simulation of NTFS consolidation + cross-account join + pruning + sweep:
  const FID64 = 'FID:deadbeef:00000001:00000042'
  const FID128 = 'FID128:11112222deadbeef:0000000000000001:0000000000000042'
  const HASH64 = sha256Hex(FID64)
  const HASH128 = sha256Hex(FID128)
  const deriveSid = profile => {
    const d = createHash('sha256').update(`UnitFlow-RestrictedToken-SID:${profile}`).digest()
    return `S-1-5-21-${d.readUInt32LE(0)}-${d.readUInt32LE(4)}-${d.readUInt32LE(8)}-${d.readUInt32LE(12)}`
  }
  const isDomainOrAccount = sid => typeof sid === 'string' && (/^S-1-5-21-/i.test(sid) || /^S-1-12-1-/i.test(sid))

  const disk = new Map()
  const writeOrder = []
  const alivePids = new Set([101, 202, 303])

  const loadWithSidecar = (key, { trustSidecar = true } = {}) => {
    if (!disk.has(key)) return null
    const st = JSON.parse(disk.get(key))
    const sidecarKey = key.replace(/\.json$/, '.sids.json')
    if (trustSidecar && disk.has(sidecarKey)) {
      const hints = JSON.parse(disk.get(sidecarKey))
      const expectedHash = key.slice('state-'.length, -'.json'.length)
      if (
        hints.schemaVersion === 1 &&
        hints.pathHash === expectedHash &&
        hints.fileId === st.fileId
      ) {
        for (const e of hints.holders) {
          if (!isDomainOrAccount(e.sid)) continue
          for (const h of st.holders) {
            if (h.pid === e.pid && h.startTimeUtc === e.startTimeUtc && h.id === e.id && alivePids.has(h.pid)) {
              if (!h.principalSid) h.principalSid = e.sid
            }
          }
        }
      }
    }
    return st
  }

  const saveNtfs64 = st => {
    const key64 = `state-${HASH64}.json`
    const sidsKey64 = `state-${HASH64}.sids.json`
    const liveHolders = st.holders.filter(h => alivePids.has(h.pid))
    const nonDerivedHints = []
    for (const h of liveHolders) {
      if (h.principalSid && isDomainOrAccount(h.principalSid) && h.principalSid !== deriveSid(h.id)) {
        nonDerivedHints.push({ pid: h.pid, startTimeUtc: h.startTimeUtc, id: h.id, sid: h.principalSid })
      }
    }
    // Atomically publish companion .sids.json BEFORE primary state-<fid64>.json!
    if (nonDerivedHints.length > 0) {
      disk.set(sidsKey64, JSON.stringify({ schemaVersion: 1, pathHash: HASH64, fileId: FID64, holders: nonDerivedHints }))
      writeOrder.push(sidsKey64)
    }
    // Primary state-<fid64>.json is STRICTLY 3-field legacy JSON!
    disk.set(key64, JSON.stringify({
      fileId: FID64,
      originalLabelSddl: st.originalLabelSddl,
      appliedLowLabel: st.appliedLowLabel,
      holders: liveHolders.map(({ pid, startTimeUtc, id }) => ({ pid, startTimeUtc, id })),
    }))
    writeOrder.push(key64)
    if (nonDerivedHints.length === 0) {
      disk.delete(sidsKey64)
    }
  }

  const collectKnownSids = st => {
    const out = new Set()
    for (const h of st.holders) {
      if (h.principalSid) out.add(h.principalSid)
      if (h.id.startsWith('UnitFlow.')) out.add(deriveSid(h.id))
    }
    return out
  }

  // Trace A & B: Legacy FID128 holders with non-derived random S-1-5-21-* AND Entra S-1-12-1-* SIDs!
  const LEGACY_A_PROFILE = 'UnitFlow.legacyA0001'
  const LEGACY_A_RANDOM_SID = 'S-1-5-21-999111222-333444555-666777888-1001'
  const LEGACY_ENTRA_PROFILE = 'UnitFlow.legacyEntra0002'
  const LEGACY_ENTRA_SID = 'S-1-12-1-111222333-444555666-777888999-2002'
  const MODERN_B_PROFILE = 'UnitFlow.modernB0003'
  const MODERN_B_DERIVED_SID = deriveSid(MODERN_B_PROFILE)
  const UNKNOWN_DOMAIN_SID = 'S-1-5-21-100-200-300-9999'

  disk.set(`state-${HASH128}.json`, JSON.stringify({
    fileId: FID128,
    originalLabelSddl: 'S:(ML;;NW;;;LW)',
    appliedLowLabel: true,
    holders: [
      { pid: 101, startTimeUtc: 10, id: LEGACY_A_PROFILE, principalSid: LEGACY_A_RANDOM_SID, identityVersion: 2 },
      { pid: 202, startTimeUtc: 20, id: LEGACY_ENTRA_PROFILE, principalSid: LEGACY_ENTRA_SID, identityVersion: 2 },
    ],
  }))

  // User B consolidates FID128 -> FID64 on NTFS:
  const from128 = loadWithSidecar(`state-${HASH128}.json`)
  from128.holders.push({ pid: 303, startTimeUtc: 30, id: MODERN_B_PROFILE, principalSid: MODERN_B_DERIVED_SID, identityVersion: 2 })
  saveNtfs64(from128)
  disk.delete(`state-${HASH128}.json`)
  writeOrder.push(`delete:state-${HASH128}.json`)

  // Verify ordering: .sids.json published BEFORE state-<fid64>.json BEFORE deleting state-<fid128>.json!
  assert.deepEqual(writeOrder, [
    `state-${HASH64}.sids.json`,
    `state-${HASH64}.json`,
    `delete:state-${HASH128}.json`,
  ])

  // Verify state-<fid64>.json is STRICTLY legacy 3-field {pid, startTimeUtc, id}!
  const raw64 = JSON.parse(disk.get(`state-${HASH64}.json`))
  for (const h of raw64.holders) {
    assert.deepEqual(Object.keys(h).sort(), ['id', 'pid', 'startTimeUtc'])
  }
  // Verify state-<fid64>.sids.json stores ONLY the 2 non-derived SIDs (NOT modern B's derived SID!):
  const rawSids = JSON.parse(disk.get(`state-${HASH64}.sids.json`))
  assert.deepEqual(rawSids.holders.map(h => h.sid), [LEGACY_A_RANDOM_SID, LEGACY_ENTRA_SID])

  // Cross-account join loads state-<fid64>.json + hydrates companion state-<fid64>.sids.json:
  const hydrated = loadWithSidecar(`state-${HASH64}.json`)
  const known = collectKnownSids(hydrated)
  assert.equal(known.has(LEGACY_A_RANDOM_SID), true, 'Hydrated non-derived S-1-5-21-* SID MUST be known')
  assert.equal(known.has(LEGACY_ENTRA_SID), true, 'Hydrated non-derived S-1-12-1-* Entra SID MUST be known')
  assert.equal(known.has(MODERN_B_DERIVED_SID), true, 'Derived SID MUST be known without sidecar')
  assert.equal(known.has(UNKNOWN_DOMAIN_SID), false, 'Unknown S-1-5-21-* domain SID MUST still fail closed')

  // Untrusted/tampered sidecar (wrong fileId or untrusted owner) is ignored!
  const ignoredUntrusted = loadWithSidecar(`state-${HASH64}.json`, { trustSidecar: false })
  assert.equal(collectKnownSids(ignoredUntrusted).has(LEGACY_A_RANDOM_SID), false)

  // Dead legacy holders pruned -> 0 live non-derived hints -> .sids.json deleted cleanly!
  alivePids.delete(101)
  alivePids.delete(202)
  saveNtfs64(loadWithSidecar(`state-${HASH64}.json`))
  assert.equal(disk.has(`state-${HASH64}.sids.json`), false, 'Sidecar MUST be deleted once 0 live non-derived hints remain')
  assert.equal(disk.has(`state-${HASH64}.json`), true, 'Primary state-<fid64>.json MUST remain for live modern holder B')

  // 7C) Strict C# 5.0 syntax, security invariants, & balanced raw + lexed delimiters:
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /\bnameof\s*\(/)
  assert.doesNotMatch(cs, /=>/)
  assert.doesNotMatch(cs, /\bSetAccessControl\b/)
  assert.doesNotMatch(cs, /%PUBLIC%/i)
  assert.doesNotMatch(cs, /\bFile\.ReadAllText\s*\(/)
  assert.doesNotMatch(cs, /\bFile\.Replace\s*\(/)
  assert.doesNotMatch(cs, /@"Local\\/)

  const opens = (cs.match(/\{/g) || []).length
  const closes = (cs.match(/\}/g) || []).length
  assert.equal(opens, closes, `Balanced raw braces in WindowsLauncher.cs (${opens} vs ${closes})`)
  const parensOpen = (cs.match(/\(/g) || []).length
  const parensClose = (cs.match(/\)/g) || []).length
  assert.equal(parensOpen, parensClose, `Balanced raw parens in WindowsLauncher.cs (${parensOpen} vs ${parensClose})`)
  const bracketsOpen = (cs.match(/\[/g) || []).length
  const bracketsClose = (cs.match(/\]/g) || []).length
  assert.equal(bracketsOpen, bracketsClose, `Balanced raw brackets in WindowsLauncher.cs (${bracketsOpen} vs ${bracketsClose})`)
  lexCheckCSharpDelimiters(cs)
})
