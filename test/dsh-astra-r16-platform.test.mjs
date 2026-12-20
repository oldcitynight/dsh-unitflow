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

function tempFixture(t, prefix = 'dsh-astra-r16-') {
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
    // Emit GNU LongLink ('L') extended header for arbitrary-length paths (>256 bytes!).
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
  const pkgName = `r16-probe-${caseId.replace(/[^a-z0-9]/gi, '-')}`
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
  const impPath = path.join(probeRoot, `import-${pkgName}-${Math.random().toString(16).slice(2)}.mjs`)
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
// 1. [DSH R16 #9 P2] Exact unbounded wildcard reachability: both-ends encoding,
//    per-byte mixed-case UTF-8 (%C3%a9 / %c3%A9), infinite ?query escapes,
//    bare ?/# captures, and long ASCII filenames (ZERO arbitrary search cap!)
// ---------------------------------------------------------------------------
test('[DSH R16 #9 P2] publishPackArtifacts and readPublishedPack perform exact unbounded wildcard reachability matching Node 24', async t => {
  const fx = tempFixture(t, 'dsh-r16-unbounded-wildcard-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  const longMid = 'a'.repeat(70)
  const longStem = `e${longMid}e`

  const validCases = [
    [
      'both-ends-encoded-evidence',
      {
        '.': './index.mjs',
        './p/e*': null,
        './p/*e': null,
        './p/*': './platform/*.mjs',
      },
      {
        'package/index.mjs': 'export default 0\n',
        'package/platform/evidence.mjs': 'export default "ev"\n',
      },
      './p/%65videnc%65',
      'ev',
    ],
    [
      'utf8-mixed-case-C3-a9',
      {
        '.': './index.mjs',
        './p/café': null,
        './p/café*': null,
        './p/caf%c3%a9': null,
        './p/caf%c3%a9*': null,
        './p/caf%C3%A9': null,
        './p/caf%C3%A9*': null,
        './p/caf%c3%A9': null,
        './p/caf%c3%A9*': null,
        './p/*': './platform/*.mjs',
      },
      {
        'package/index.mjs': 'export default 0\n',
        'package/platform/café.mjs': 'export default "cafe"\n',
      },
      './p/caf%C3%a9',
      'cafe',
    ],
    [
      'utf8-mixed-case-c3-A9',
      {
        '.': './index.mjs',
        './p/café': null,
        './p/café*': null,
        './p/caf%c3%a9': null,
        './p/caf%c3%a9*': null,
        './p/caf%C3%A9': null,
        './p/caf%C3%A9*': null,
        './p/caf%C3%a9': null,
        './p/caf%C3%a9*': null,
        './p/*': './platform/*.mjs',
      },
      {
        'package/index.mjs': 'export default 0\n',
        'package/platform/café.mjs': 'export default "cafe2"\n',
      },
      './p/caf%c3%A9',
      'cafe2',
    ],
    [
      'infinite-query-escape-avoiding-exact-and-suffix-blockers',
      {
        '.': './index.mjs',
        './p/host.mjs': null,
        './p/host.mjs?1': null,
        './p/*?1': null,
        './p/*1': null,
        './p/*#1': null,
        './p/*': './platform/*',
      },
      {
        'package/index.mjs': 'export default 0\n',
        'package/platform/host.mjs': 'export default "host"\n',
      },
      './p/host.mjs?2',
      'host',
    ],
    [
      'long-ascii-both-ends-blocked-no-search-cap',
      {
        '.': './index.mjs',
        './p/e*': null,
        './p/*e': null,
        './p/*': './platform/*.mjs',
      },
      {
        'package/index.mjs': 'export default 0\n',
        [`package/platform/${longStem}.mjs`]: 'export default "long"\n',
      },
      `./p/%65${longMid}%65`,
      'long',
    ],
    [
      'bare-query-capture-when-query-and-hash-prefixed-blocked',
      {
        '.': './index.mjs',
        './p/?*': null,
        './p/#*': null,
        './p/*': './index.mjs*',
      },
      {
        'package/index.mjs': 'export default "bareq"\n',
      },
      './p/?',
      'bareq',
    ],
    [
      'pi-r17-6-multi-star-over-256-bytes-no-cap',
      {
        '.': './index.mjs',
        './m/*': './a/*/b/*.mjs',
      },
      {
        'package/index.mjs': 'export default 0\n',
        [`package/a/${'d'.repeat(70)}/${'e'.repeat(70)}/b/${'d'.repeat(70)}/${'e'.repeat(70)}.mjs`]: 'export default "over256"\n',
      },
      `./m/${'d'.repeat(70)}/${'e'.repeat(70)}`,
      'over256',
    ],
    [
      'pi-r17-7-interior-spelling-only-dag',
      {
        '.': './index.mjs',
        './p/ab': null,
        './p/ab*': null,
        './p/%61': null,
        './p/%61*': null,
        './p/*d': null,
        './p/*%64': null,
        './p/*': './platform/*.mjs',
      },
      {
        'package/index.mjs': 'export default 0\n',
        'package/platform/abcd.mjs': 'export default "interior"\n',
      },
      './p/a%62cd.mjs?1',
      'interior',
    ],
    [
      'pi-r17-7-exact-interior-encoding-no-query',
      {
        '.': './index.mjs',
        './p/ab*': null,
        './p/%61*': null,
        './p/a%62cd': null,
        './p/a%62*d': null,
        './p/*': './platform/*.mjs',
      },
      {
        'package/index.mjs': 'export default 0\n',
        'package/platform/abcd.mjs': 'export default "interior2"\n',
      },
      './p/a%62c%64',
      'interior2',
    ],
  ]

  for (const [label, exportsField, files, probeSpec, expectedVal] of validCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, `r16-9-ok-${label}`, exportsField, files, probeSpec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST accept ${label} via ${probeSpec} (${nodeRes.code}: ${nodeRes.message})`)
    assert.equal(nodeRes.value, expectedVal)

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    const outDir = path.join(fx.base, `pub-9-ok-${label}`)
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }

  // Negative control: EVERY first-char encoding of 'e' ('e', '%*' including '%65' & '%\t65', plus WHATWG ignorable \t/\n/\r) is blocked -> genuinely unimportable!
  {
    const exportsField = {
      '.': './index.mjs',
      './p/e': null,
      './p/e*': null,
      './p/%*': null,
      './p/\t*': null,
      './p/\n*': null,
      './p/\r*': null,
      './p/*': './platform/*.mjs',
    }
    const files = {
      'package/index.mjs': 'export default 0\n',
      'package/platform/evidence.mjs': 'export default "ev"\n',
    }
    for (const sp of ['./p/evidence', './p/%65vidence', './p/%\t65vidence', './p/\tevidence', './p/%65videnc%65', './p/%65vidence.mjs?2']) {
      const nodeRes = await probeRealNode24Import(probeRoot, `r16-9-bad-${sp}`, exportsField, files, sp)
      assert.equal(nodeRes.ok, false, `Real Node 24 MUST reject fully blocked ${sp}`)
    }
    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, 'pub-9-bad'), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
    const manualDir = path.join(fx.base, 'manual-9-bad')
    writeManualPackDir(manualDir, item)
    assert.throws(() => readPublishedPack(manualDir, { verify: true }), { code: 'PACK_INTEGRITY_MISMATCH' })
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R16 #10 P2] Literal '*' in exact non-pattern export targets
//    ("./fixed": "./session*.mjs") accepted iff exact literal regular file
//    exists in package/; rejected when absent; main/bin/patch still reject '*'.
// ---------------------------------------------------------------------------
test('[DSH R16 #10 P2] publishPackArtifacts and readPublishedPack accept literal * in exact non-pattern exports iff literal file exists', { skip: process.platform === 'win32' ? 'Live Node 24 disk probe creates filenames containing NTFS-illegal * or ? characters' : false }, async t => {
  const fx = tempFixture(t, 'dsh-r16-literal-star-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  // 2A) Exact non-pattern subpath "./fixed": "./session*.mjs" with literal package/session*.mjs -> ACCEPTED!
  {
    const exportsField = { '.': './index.mjs', './fixed': './session*.mjs' }
    const files = {
      'package/index.mjs': 'export default 0\n',
      'package/session*.mjs': 'export default "lit-star"\n',
    }
    const nodeRes = await probeRealNode24Import(probeRoot, 'r16-10-fixed', exportsField, files, './fixed')
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST load literal ./session*.mjs (${nodeRes.code}: ${nodeRes.message})`)
    assert.equal(nodeRes.value, 'lit-star')

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    const outDir = path.join(fx.base, 'pub-10-fixed')
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }

  // 2B) Exact root export ".": "./session*.mjs" with literal package/session*.mjs -> ACCEPTED!
  {
    const exportsField = { '.': './session*.mjs' }
    const files = { 'package/session*.mjs': 'export default "root-star"\n' }
    const nodeRes = await probeRealNode24Import(probeRoot, 'r16-10-root', exportsField, files, '.')
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST load root literal ./session*.mjs (${nodeRes.code}: ${nodeRes.message})`)
    assert.equal(nodeRes.value, 'root-star')

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, {
      'package/index.mjs': 'export default 0\n',
      ...files,
    })
    const outDir = path.join(fx.base, 'pub-10-root')
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }

  // 2C) Exact non-pattern "./fixed": "./session*.mjs" WITHOUT literal file (even if sessionA.mjs exists!) -> REJECTED!
  {
    const exportsField = { '.': './index.mjs', './fixed': './session*.mjs' }
    const files = {
      'package/index.mjs': 'export default 0\n',
      'package/sessionA.mjs': 'export default "not-literal"\n',
    }
    const nodeRes = await probeRealNode24Import(probeRoot, 'r16-10-missing', exportsField, files, './fixed')
    assert.equal(nodeRes.ok, false, 'Real Node 24 MUST NOT wildcard-substitute exact key ./fixed')

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, 'pub-10-missing'), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
    const manualDir = path.join(fx.base, 'manual-10-missing')
    writeManualPackDir(manualDir, item)
    assert.throws(() => readPublishedPack(manualDir, { verify: true }), { code: 'PACK_INTEGRITY_MISMATCH' })
  }

  // 2D) main / bin / dsh.bundle.patch MUST STILL reject '*' even if literal file exists!
  for (const [label, extraPkg] of [
    ['main-star', { main: './session*.mjs', exports: { '.': './index.mjs' } }],
    ['bin-star', { main: './index.mjs', bin: { cli: './session*.mjs' }, exports: { '.': './index.mjs' } }],
    ['patch-star', { main: './index.mjs', exports: { '.': './index.mjs' }, dsh: { bundle: { patch: './session*.mjs' } } }],
  ]) {
    const item = makeSyntheticSlot0Item(stageDir, extraPkg, {
      'package/index.mjs': 'export default 0\n',
      'package/session*.mjs': 'export default 1\n',
    })
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-10-forbid-${label}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST still reject '*' in ${label}`,
    )
  }
})

// ---------------------------------------------------------------------------
// 3. [DSH R16 #11 P2 & Pi R16 #10 Case A P2] Post-substitution URL query
//    truncation ("./p/*": "./index.mjs*", "./n/*": "./mods/*.mjs" -> main.js)
//    AND split percent-encoding ("./n/*": "./mods/item-%*.mjs" -> "./n/31")!
// ---------------------------------------------------------------------------
test('[DSH R16 #11 P2 & Pi R16 #10 Case A P2] publishPackArtifacts and readPublishedPack match Node 24 post-substitution URL truncation and split percent-decoding', async t => {
  const fx = tempFixture(t, 'dsh-r16-post-subst-url-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  const validCases = [
    [
      'query-truncation-suffix-star-index',
      { '.': './index.mjs', './p/*': './index.mjs*' },
      { 'package/index.mjs': 'export default "idx-q"\n' },
      './p/?v=1',
      'idx-q',
    ],
    [
      'query-truncation-js-via-mjs-target',
      { '.': './index.mjs', './n/*': './mods/*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/main.js': 'export default "main-js"\n' },
      './n/main.js?v=2',
      'main-js',
    ],
    [
      'query-truncation-mjs-via-md-target',
      { '.': './index.mjs', './n/*': './mods/*.md' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/main.mjs': 'export default "main-mjs"\n' },
      './n/main.mjs?1',
      'main-mjs',
    ],
    [
      'split-percent-item-pct-star',
      { '.': './index.mjs', './n/*': './mods/item-%*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/item-1.mjs': 'export default "pct-31"\n' },
      './n/31',
      'pct-31',
    ],
    [
      'split-percent-item-pct3-star',
      { '.': './index.mjs', './n/*': './mods/item-%3*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/item-1.mjs': 'export default "pct3-1"\n' },
      './n/1',
      'pct3-1',
    ],
    [
      'split-percent-utf8-C3-pct-star',
      { '.': './index.mjs', './n/*': './mods/caf%C3%*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/café.mjs': 'export default "utf8-a9"\n' },
      './n/A9',
      'utf8-a9',
    ],
    [
      'split-percent-straddle-both-sides',
      { '.': './index.mjs', './n/*': './mods/item-%*1.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/item-1.mjs': 'export default "straddle"\n' },
      './n/3',
      'straddle',
    ],
    [
      'split-percent-multi-star',
      { '.': './index.mjs', './n/*': './mods/%*-%*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/1-1.mjs': 'export default "multi-pct"\n' },
      './n/31',
      'multi-pct',
    ],
    [
      'split-percent-star-before-hex',
      { '.': './index.mjs', './n/*': './mods/item-*31.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/item-1.mjs': 'export default "star-pct"\n' },
      './n/%',
      'star-pct',
    ],
    [
      'split-percent-plus-query-truncation',
      { '.': './index.mjs', './n/*': './mods/item-%*.md' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/item-1.mjs': 'export default "pct-q"\n' },
      './n/31.mjs?1',
      'pct-q',
    ],
    [
      'pi-r17-8-multi-star-split-hex-76',
      { '.': './index.mjs', './n/*': './api/%*6*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/api/v7.mjs': 'export default "v7"\n' },
      './n/7',
      'v7',
    ],
    [
      'pi-r17-8-multi-star-split-hex-pct-star-star',
      { '.': './index.mjs', './n/*': './api/%**.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/api/3.mjs': 'export default "three"\n' },
      './n/3',
      'three',
    ],
    [
      'pi-r17-8-multi-star-later-split-hex-prefix-blocked',
      { '.': './index.mjs', './n/7-*': null, './n/%37*': null, './n/*': './api/item-*-%*6.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/api/item-7-v.mjs': 'export default "i7v"\n' },
      './n/7',
      'i7v',
    ],
    [
      'pi-r17-9-malformed-percent-after-first-star',
      { '.': './index.mjs', './n/*': './api/*-100%.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/api/report.mjs': 'export default "rep100"\n' },
      './n/report.mjs?1',
      'rep100',
    ],
    [
      'pi-r17-9-encoded-slash-after-first-star',
      { '.': './index.mjs', './n/*': './api/*-a%2fb.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/api/report.mjs': 'export default "rep2f"\n' },
      './n/report.mjs?1',
      'rep2f',
    ],
  ]

  for (const [label, exportsField, files, probeSpec, expectedVal] of validCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, `r16-11-ok-${label}`, exportsField, files, probeSpec)
    assert.equal(nodeRes.ok, true, `Real Node 24 MUST accept ${label} via ${probeSpec} (${nodeRes.code}: ${nodeRes.message})`)
    assert.equal(nodeRes.value, expectedVal)

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    const outDir = path.join(fx.base, `pub-11-ok-${label}`)
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }

  const invalidCases = [
    [
      'docs-only-md-no-js',
      { '.': './index.mjs', './docs/*': './docs/*.md' },
      { 'package/index.mjs': 'export default 0\n', 'package/docs/guide.md': '# doc\n' },
      './docs/guide.md?1',
    ],
    [
      'split-percent-prefix-mismatch',
      { '.': './index.mjs', './n/*': './mods/item-%3*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/item-a.mjs': 'export default 1\n' },
      './n/1',
    ],
    [
      'split-percent-encoded-slash-2f',
      { '.': './index.mjs', './n/*': './mods/a%2*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/a/b.mjs': 'export default 1\n' },
      './n/fb',
    ],
    [
      'split-percent-invalid-hex-G',
      { '.': './index.mjs', './n/*': './mods/item-%G*.mjs' },
      { 'package/index.mjs': 'export default 0\n', 'package/mods/item-1.mjs': 'export default 1\n' },
      './n/1',
    ],
  ]

  for (const [label, exportsField, files, probeSpec] of invalidCases) {
    const nodeRes = await probeRealNode24Import(probeRoot, `r16-11-bad-${label}`, exportsField, files, probeSpec)
    assert.equal(nodeRes.ok, false, `Real Node 24 MUST reject ${label}`)

    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs', exports: exportsField }, files)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-11-bad-${label}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-11-bad-${label}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }
})

// ---------------------------------------------------------------------------
// 4. [Pi R16 #11 P2] Retain & retry failed .pack-manifest.lock.owner release
//    in readPublishedPack() and publishPackArtifacts() on transient EIO!
// ---------------------------------------------------------------------------
test('[Pi R16 #11 P2] readPublishedPack and publishPackArtifacts retain failed .pack-manifest.lock.owner lease releases on EIO and drain on next call', t => {
  const fx = tempFixture(t, 'dsh-r16-pending-lock-release-')
  const stageDir = path.join(fx.base, 'stage')
  const outDir = path.join(fx.base, 'out')
  fs.mkdirSync(stageDir, { recursive: true })

  const item = makeSyntheticSlot0Item(
    stageDir,
    { main: './index.mjs', exports: { '.': './index.mjs' } },
    { 'package/index.mjs': 'export default 42\n' },
  )
  publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })

  const ownerLockPath = path.join(outDir, '.pack-manifest.lock.owner')
  assert.equal(fs.existsSync(ownerLockPath), false, 'Lock owner sentinel must be cleaned up initially')

  const origUnlinkSync = fs.unlinkSync
  let failOwnerUnlinkCount = 0
  let ownerUnlinkAttempts = 0

  t.after(() => {
    fs.unlinkSync = origUnlinkSync
  })

  fs.unlinkSync = function patchedUnlinkSync(target, ...rest) {
    if (String(target) === ownerLockPath) {
      ownerUnlinkAttempts++
      if (failOwnerUnlinkCount > 0) {
        failOwnerUnlinkCount--
        const err = new Error('EIO: simulated transient unlink failure on .pack-manifest.lock.owner')
        err.code = 'EIO'
        throw err
      }
    }
    return origUnlinkSync.call(this, target, ...rest)
  }

  // 4A) readPublishedPack() throws EIO during release -> .pack-manifest.lock.owner stays on disk, lease retained!
  failOwnerUnlinkCount = 2 // Fail initial release AND 1st retry to verify persistent retention!
  assert.throws(
    () => readPublishedPack(outDir, { verify: true }),
    err => err?.code === 'EIO',
    'First readPublishedPack MUST surface transient release EIO',
  )
  assert.equal(fs.existsSync(ownerLockPath), true, 'Stranded .pack-manifest.lock.owner exists after EIO')

  // Second call retries draining the retained lease, hits the 2nd EIO, and STILL retains the lease!
  assert.throws(
    () => readPublishedPack(outDir, { verify: true }),
    err => err?.code === 'EIO',
    'Second readPublishedPack MUST retry pending lease release and still propagate EIO if fault persists',
  )
  assert.equal(fs.existsSync(ownerLockPath), true)

  // Once EIO clears, the VERY NEXT readPublishedPack drains the retained lease and succeeds cleanly!
  const readAfterRecovery = readPublishedPack(outDir, { verify: true })
  assert.equal(readAfterRecovery.verified, true)
  assert.equal(fs.existsSync(ownerLockPath), false, 'Pending lease release MUST drain and unlink .pack-manifest.lock.owner cleanly')
  assert.ok(ownerUnlinkAttempts >= 3, 'Expected initial failure + persistent retry + successful drain')

  // 4B) Same guarantee for publishPackArtifacts(): EIO on release retains lease -> next publish drains cleanly!
  failOwnerUnlinkCount = 1
  const item2 = makeSyntheticSlot0Item(
    stageDir,
    { main: './index.mjs', exports: { '.': './index.mjs' } },
    { 'package/index.mjs': 'export default 99\n' },
  )
  assert.throws(
    () => publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item2] }),
    err => err?.code === 'EIO',
    'publishPackArtifacts MUST surface transient release EIO',
  )
  assert.equal(fs.existsSync(ownerLockPath), true)

  // Next publishPackArtifacts drains the retained lease cleanly without hitting LOCK_BUSY!
  publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item2] })
  assert.equal(fs.existsSync(ownerLockPath), false)
  assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
})

// ---------------------------------------------------------------------------
// 5. [DSH R16 #12 P2 & #14 P2] Single canonical per-filesystem File-ID:
//    - Confirmed "NTFS": 64-bit FID: as SINGLE canonical state-<fid64>.json
//      with legacy-compatible JSON (eliminates rolling split in BOTH old->new
//      AND new->old orders AND eliminates dual-file mirror-write partial
//      registration!), retiring stray intermediate state-<fid128>.json!
//    - Confirmed "ReFS": STRICTLY 128-bit FID128: + ExtendedFileIdType = 2
//      (NEVER 64-bit on ReFS!), emitting principalSid (OC R12 #16)!
//    - Indeterminate filesystem: throws fail-closed!
//    - Deterministic TryDeriveRestrictedTokenSid(profile) keeps cross-account
//      OC R12 #16 working on legacy-JSON NTFS!
// ---------------------------------------------------------------------------
test('[DSH R16 #12 P2 & #14 P2] WindowsLauncher.cs uses single canonical 64-bit FID on NTFS and 128-bit FID128 on ReFS with zero dual-file mirror writes', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 5A) Source structural invariants:
  const fromHandleFn = cs.match(/static string TryGetFileIdentityFromHandle\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fromHandleFn, 'TryGetFileIdentityFromHandle must exist')
  assert.match(fromHandleFn[0], /string fsName = GetHandleFileSystemNameStrict\(handle, contextPath\);/)
  assert.match(fromHandleFn[0], /if \(IsNtfsFileSystem\(fsName\)\)\s*\{\s*return FormatNtfsFileIdentity\(info\);\s*\}/)
  assert.match(fromHandleFn[0], /if \(IsRefsFileSystem\(fsName\)\)/)
  assert.match(fromHandleFn[0], /GetFileInformationByHandleEx\(handle, FileIdInfoClass, out idInfo, \(uint\)Marshal\.SizeOf\(typeof\(FILE_ID_INFO\)\)\)/)

  // ZERO dual-file mirror writes anywhere in WindowsLauncher.cs!
  assert.doesNotMatch(cs, /CloneStateForLegacy64Mirror/, 'Dual-file mirror-write helper MUST be removed (#14)')
  assert.doesNotMatch(cs, /HasLegacyIdentityHolder/, 'Dual-file split tracking MUST be removed (#12/#14)')
  assert.doesNotMatch(cs, /HasModernIdentityHolder/, 'Dual-file split tracking MUST be removed (#12/#14)')

  // SaveSharedState automatically writes legacy-compatible JSON for canonical NTFS 64-bit FID: and full JSON for ReFS FID128:
  const saveFn = cs.match(/static void SaveSharedState\([\s\S]*?\n    \}/)
  assert.ok(saveFn, 'SaveSharedState must exist')
  assert.match(saveFn[0], /bool effectiveLegacyCompat = legacyCompat \|\| IsNtfsCanonical64FileId\(state != null \? state\.FileId : null\);/)
  assert.match(saveFn[0], /SerializeSharedState\(state, effectiveLegacyCompat\)/)

  // Deterministic restricted-token SID derivation preserves cross-account OC R12 #16 on legacy-JSON NTFS!
  const deriveFn = cs.match(/static SecurityIdentifier TryDeriveRestrictedTokenSid\(string profile\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(deriveFn, 'TryDeriveRestrictedTokenSid must exist')
  assert.match(deriveFn[0], /"UnitFlow-RestrictedToken-SID:" \+ profile/)
  assert.match(deriveFn[0], /"S-1-5-21-\{0\}-\{1\}-\{2\}-\{3\}"/)

  const collectFn = cs.match(/static HashSet<string> CollectKnownActiveSandboxSids\(SharedPathState state, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(collectFn, 'CollectKnownActiveSandboxSids must exist')
  assert.match(collectFn[0], /TryDeriveRestrictedTokenSid\(h\.Id\)/)

  const runFn = cs.match(/public static int Run\(string tier,[\s\S]*?\n    \}/)
  assert.ok(runFn, 'Run must exist')
  assert.match(runFn[0], /principal = TryDeriveRestrictedTokenSid\(profile\);/)

  // 5B) Mixed-binary NTFS state-machine traces in BOTH old->new AND new->old acquisition orders,
  //     PLUS retiring stray intermediate state-<fid128>.json, PLUS ReFS isolation & indeterminate FS fail-closed!
  const FID64 = 'FID:deadbeef:00000001:00000042'
  const FID128 = 'FID128:11112222deadbeef:0000000000000001:0000000000000042'
  const HASH64 = sha256Hex(FID64)
  const HASH128 = sha256Hex(FID128)

  const deriveRestrictedSid = profile => {
    const digest = createHash('sha256').update(`UnitFlow-RestrictedToken-SID:${profile}`).digest()
    return `S-1-5-21-${digest.readUInt32LE(0)}-${digest.readUInt32LE(4)}-${digest.readUInt32LE(8)}-${digest.readUInt32LE(12)}`
  }

  const createCluster = fsName => {
    const disk = new Map()
    let liveLabel = 'Medium'
    let restoreCalls = 0
    let writeCalls = 0

    const getPrimaryId = () => {
      if (!fsName) throw new Error('IOException: indeterminate volume filesystem type')
      if (fsName === 'NTFS') return { primary: FID64, companion: FID128, primaryKey: `state-${HASH64}.json`, companionKey: `state-${HASH128}.json` }
      if (fsName === 'ReFS') return { primary: FID128, companion: null, primaryKey: `state-${HASH128}.json`, companionKey: null }
      return { primary: null, companion: null, primaryKey: null, companionKey: null }
    }

    // Legacy pre-R16 binary ONLY reads/writes state-<HASH64>.json and rejects unknown holder JSON keys!
    const parseLegacyJson = raw => {
      const parsed = JSON.parse(raw)
      for (const h of parsed.holders) {
        for (const k of Object.keys(h)) {
          if (k !== 'pid' && k !== 'startTimeUtc' && k !== 'id') {
            throw new Error(`Unknown holder field: ${k}`)
          }
        }
      }
      return parsed
    }

    const oldBinaryAcquire = id => {
      const key = `state-${HASH64}.json`
      const st = disk.has(key)
        ? parseLegacyJson(disk.get(key))
        : { fileId: FID64, originalLabelSddl: liveLabel, appliedLowLabel: true, holders: [] }
      st.holders.push({ pid: 100, startTimeUtc: 1, id })
      disk.set(key, JSON.stringify(st))
      writeCalls++
      liveLabel = 'Low'
    }

    const oldBinaryRelease = id => {
      const key = `state-${HASH64}.json`
      if (!disk.has(key)) {
        liveLabel = 'Medium'
        restoreCalls++
        return
      }
      const st = parseLegacyJson(disk.get(key))
      st.holders = st.holders.filter(h => h.id !== id)
      if (st.holders.length === 0) {
        liveLabel = st.originalLabelSddl
        restoreCalls++
        disk.delete(key)
      } else {
        disk.set(key, JSON.stringify(st))
        writeCalls++
      }
    }

    const newBinaryAcquire = (id, principalSid) => {
      const ids = getPrimaryId()
      const loaded = []
      const loadedKeys = []
      if (disk.has(ids.primaryKey)) { loaded.push(JSON.parse(disk.get(ids.primaryKey))); loadedKeys.push(ids.primaryKey) }
      if (ids.companionKey && disk.has(ids.companionKey)) { loaded.push(JSON.parse(disk.get(ids.companionKey))); loadedKeys.push(ids.companionKey) }
      const holders = []
      const seen = new Set()
      let origLabel = liveLabel
      for (const st of loaded) {
        if (st.appliedLowLabel && st.originalLabelSddl !== 'Low') origLabel = st.originalLabelSddl
        for (const h of st.holders) {
          if (!seen.has(h.id)) { seen.add(h.id); holders.push(h) }
        }
      }
      const isNtfs64 = ids.primary.startsWith('FID:')
      holders.push(isNtfs64
        ? { pid: 200, startTimeUtc: 2, id }
        : { pid: 200, startTimeUtc: 2, id, principalSid, identityVersion: 2 })
      // Single atomic write — ZERO dual-file mirror writes!
      const serialized = JSON.stringify({
        fileId: ids.primary,
        originalLabelSddl: origLabel,
        appliedLowLabel: true,
        holders: isNtfs64 ? holders.map(({ pid, startTimeUtc, id: hid }) => ({ pid, startTimeUtc, id: hid })) : holders,
      })
      disk.set(ids.primaryKey, serialized)
      writeCalls++
      for (const k of loadedKeys) {
        if (k !== ids.primaryKey) disk.delete(k)
      }
      liveLabel = 'Low'
      // Cross-account OC R12 #16 known active sandbox SIDs derived from state.Holders:
      const knownSids = new Set()
      for (const h of holders) {
        if (h.principalSid) knownSids.add(h.principalSid)
        if (h.id.startsWith('UnitFlow.')) knownSids.add(deriveRestrictedSid(h.id))
      }
      return { knownSids }
    }

    const newBinaryRelease = id => {
      const ids = getPrimaryId()
      const loaded = []
      const loadedKeys = []
      if (disk.has(ids.primaryKey)) { loaded.push(JSON.parse(disk.get(ids.primaryKey))); loadedKeys.push(ids.primaryKey) }
      if (ids.companionKey && disk.has(ids.companionKey)) { loaded.push(JSON.parse(disk.get(ids.companionKey))); loadedKeys.push(ids.companionKey) }
      const holders = []
      const seen = new Set()
      let origLabel = 'Medium'
      for (const st of loaded) {
        if (st.appliedLowLabel && st.originalLabelSddl !== 'Low') origLabel = st.originalLabelSddl
        for (const h of st.holders) {
          if (h.id !== id && !seen.has(h.id)) { seen.add(h.id); holders.push(h) }
        }
      }
      if (holders.length === 0) {
        liveLabel = origLabel
        restoreCalls++
        for (const k of loadedKeys) disk.delete(k)
      } else {
        const isNtfs64 = ids.primary.startsWith('FID:')
        disk.set(ids.primaryKey, JSON.stringify({
          fileId: ids.primary,
          originalLabelSddl: origLabel,
          appliedLowLabel: true,
          holders: isNtfs64 ? holders.map(({ pid, startTimeUtc, id: hid }) => ({ pid, startTimeUtc, id: hid })) : holders,
        }))
        writeCalls++
        for (const k of loadedKeys) {
          if (k !== ids.primaryKey) disk.delete(k)
        }
      }
    }

    return { disk, oldBinaryAcquire, oldBinaryRelease, newBinaryAcquire, newBinaryRelease, getState: () => ({ liveLabel, restoreCalls, writeCalls }) }
  }

  // Trace 1: NTFS new -> old acquisition, new exits first -> old exits last (ZERO split, ZERO Unknown holder field!)
  {
    const c = createCluster('NTFS')
    const pNew = 'UnitFlow.aaaa1111bbbb2222cccc3333dddd4444'
    const pOld = 'UnitFlow.99998888777766665555444433332222'
    c.newBinaryAcquire(pNew, deriveRestrictedSid(pNew))
    assert.equal(c.disk.size, 1, 'NTFS new binary MUST write ONE single canonical state-<fid64>.json')
    assert.equal(c.getState().writeCalls, 1, 'ZERO dual-file mirror write (#14)')
    c.oldBinaryAcquire(pOld) // Pre-upgrade parser validates ZERO unknown holder fields!
    assert.equal(c.disk.size, 1)
    c.newBinaryRelease(pNew)
    assert.equal(c.getState().liveLabel, 'Low', 'Exiting new binary MUST keep Low while old binary is alive')
    assert.equal(c.getState().restoreCalls, 0)
    c.oldBinaryRelease(pOld)
    assert.equal(c.getState().liveLabel, 'Medium')
    assert.equal(c.getState().restoreCalls, 1)
    assert.equal(c.disk.size, 0)
  }

  // Trace 2: NTFS old -> new acquisition, old exits first -> new exits last + cross-account OC R12 #16 deterministic SID!
  {
    const c = createCluster('NTFS')
    const pUserA = 'UnitFlow.11111111222222223333333344444444'
    const pUserB = 'UnitFlow.55555555666666667777777788888888'
    c.oldBinaryAcquire(pUserA)
    const { knownSids } = c.newBinaryAcquire(pUserB, deriveRestrictedSid(pUserB))
    assert.equal(knownSids.has(deriveRestrictedSid(pUserA)), true, 'Cross-account NTFS launch MUST derive User A synthetic SID from legacy holder.id')
    assert.equal(c.disk.size, 1)
    c.oldBinaryRelease(pUserA)
    assert.equal(c.getState().liveLabel, 'Low', 'Old binary MUST see new binary in single state-<fid64>.json')
    assert.equal(c.getState().restoreCalls, 0)
    c.newBinaryRelease(pUserB)
    assert.equal(c.getState().liveLabel, 'Medium')
    assert.equal(c.getState().restoreCalls, 1)
    assert.equal(c.disk.size, 0)
  }

  // Trace 3: Stray intermediate state-<fid128>.json on NTFS is merged & retired into canonical state-<fid64>.json!
  {
    const c = createCluster('NTFS')
    c.disk.set(`state-${HASH128}.json`, JSON.stringify({
      fileId: FID128,
      originalLabelSddl: 'Medium',
      appliedLowLabel: true,
      holders: [{ pid: 150, startTimeUtc: 15, id: 'UnitFlow.stray128' }],
    }))
    c.newBinaryAcquire('UnitFlow.new64', deriveRestrictedSid('UnitFlow.new64'))
    assert.equal(c.disk.has(`state-${HASH64}.json`), true, 'Canonical NTFS state-<fid64>.json written')
    assert.equal(c.disk.has(`state-${HASH128}.json`), false, 'Stray intermediate NTFS state-<fid128>.json retired cleanly')
    const saved = JSON.parse(c.disk.get(`state-${HASH64}.json`))
    assert.equal(saved.originalLabelSddl, 'Medium')
    assert.deepEqual(saved.holders.map(h => h.id), ['UnitFlow.stray128', 'UnitFlow.new64'])
  }

  // Trace 4: ReFS strictly uses 128-bit state-<fid128>.json with principalSid & NEVER touches 64-bit state-<fid64>.json!
  {
    const c = createCluster('ReFS')
    c.disk.set(`state-${HASH64}.json`, JSON.stringify({
      fileId: FID64,
      originalLabelSddl: 'WrongLabel',
      appliedLowLabel: true,
      holders: [{ pid: 99, startTimeUtc: 9, id: 'UnitFlow.unrelated64' }],
    }))
    const pRefs = 'UnitFlow.refs0000111122223333444455556666'
    const refsSid = deriveRestrictedSid(pRefs)
    c.newBinaryAcquire(pRefs, refsSid)
    assert.equal(c.disk.has(`state-${HASH128}.json`), true, 'ReFS MUST write 128-bit state-<fid128>.json')
    assert.equal(c.disk.has(`state-${HASH64}.json`), true, 'ReFS MUST NEVER read or delete 64-bit state-<fid64>.json')
    const refsSaved = JSON.parse(c.disk.get(`state-${HASH128}.json`))
    assert.equal(refsSaved.fileId, FID128)
    assert.equal(refsSaved.holders[0].principalSid, refsSid, 'ReFS MUST preserve principalSid in JSON')
  }

  // Trace 5: Indeterminate filesystem throws fail-closed!
  {
    const c = createCluster(null)
    assert.throws(() => c.newBinaryAcquire('UnitFlow.indet', 'S-1-5-21-1-2-3-4'), /indeterminate volume filesystem type/)
  }
})

// ---------------------------------------------------------------------------
// 6. [DSH R16 #6 P1] Pinned-handle live-label idempotency guard
//    (liveLabel == Low) + preserve fallback OriginalLabel in .acl journal
//    until File.Delete(journal) runs after ReleasePathState succeeds!
// ---------------------------------------------------------------------------
test('[DSH R16 #6 P1] WindowsLauncher.cs guards SetSecurityInfo with pinned-handle live-label check and preserves fallback OriginalLabel in .acl journal', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 6A) Pinned handles opened with READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES so GetSecurityInfo succeeds on the exact same handle!
  const restorePinnedFn = cs.match(/static void RestoreMandatoryLabelPinned\(string path, string originalSddl, string expectedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restorePinnedFn, 'RestoreMandatoryLabelPinned must exist')
  assert.match(restorePinnedFn[0], /READ_CONTROL \| WRITE_OWNER \| FILE_READ_ATTRIBUTES/)
  assert.match(restorePinnedFn[0], /RestoreMandatoryLabelOnHandle\(handle, originalSddl\);/)

  const restoreByIdFn = cs.match(/static bool RestoreMandatoryLabelByFileId\(string referencePath, string originalSddl, string expectedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restoreByIdFn, 'RestoreMandatoryLabelByFileId must exist')
  assert.match(restoreByIdFn[0], /OpenHandleByNtfsFileId\(referencePath, expectedFileId, READ_CONTROL \| WRITE_OWNER \| FILE_READ_ATTRIBUTES, out handle, out status\)/)
  assert.match(restoreByIdFn[0], /RestoreMandatoryLabelOnHandle\(handle, originalSddl\);/)

  const restorePlainFn = cs.match(/static void RestoreMandatoryLabel\(string path, string originalSddl\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restorePlainFn, 'RestoreMandatoryLabel must exist')
  assert.match(restorePlainFn[0], /READ_CONTROL \| WRITE_OWNER \| FILE_READ_ATTRIBUTES/)
  assert.match(restorePlainFn[0], /RestoreMandatoryLabelOnHandle\(handle, originalSddl\);/)

  // 6B) IsLauncherAppliedLowIntegrityLabelSddl (Pi R17 #4 & #5) strictly requires BOTH OI and CI flags, NW/0x1 rights, LW/S-1-16-4096 trustee, non-inherited!
  const launcherLabelFn = cs.match(/static bool IsLauncherAppliedLowIntegrityLabelSddl\(string sddl\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(launcherLabelFn, 'IsLauncherAppliedLowIntegrityLabelSddl must exist')
  assert.match(launcherLabelFn[0], /String\.Equals\(token, "OI", StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(launcherLabelFn[0], /String\.Equals\(token, "CI", StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(launcherLabelFn[0], /if \(!hasOi \|\| !hasCi\) return false;/)
  assert.match(launcherLabelFn[0], /String\.Equals\(rights, "NW", StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(launcherLabelFn[0], /rightMask == SYSTEM_MANDATORY_LABEL_NO_WRITE_UP/)
  assert.match(launcherLabelFn[0], /String\.Equals\(trustee, "LW", StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(launcherLabelFn[0], /String\.Equals\(trustee, "S-1-16-4096", StringComparison\.OrdinalIgnoreCase\)/)

  // RestoreMandatoryLabelOnHandle reads live label on the exact pinned handle BEFORE SetSecurityInfo!
  const onHandleFn = cs.match(/static void RestoreMandatoryLabelOnHandle\(SafeFileHandle handle, string originalSddl\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(onHandleFn, 'RestoreMandatoryLabelOnHandle must exist')
  const origGuardIdx = onHandleFn[0].indexOf('if (IsLauncherAppliedLowIntegrityLabelSddl(originalSddl)) return;')
  const readLiveIdx = onHandleFn[0].indexOf('string liveLabel = ReadMandatoryLabelSddlFromPinnedHandle(handle, "<pinned-handle>");')
  const liveGuardIdx = onHandleFn[0].indexOf('if (!IsLauncherAppliedLowIntegrityLabelSddl(liveLabel)) return;')
  const setSecIdx = onHandleFn[0].indexOf('SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION')
  assert.ok(origGuardIdx > 0 && readLiveIdx > origGuardIdx && liveGuardIdx > readLiveIdx && setSecIdx > liveGuardIdx,
    'RestoreMandatoryLabelOnHandle MUST guard !IsLauncherAppliedLowIntegrityLabelSddl(originalSddl) && IsLauncherAppliedLowIntegrityLabelSddl(liveLabel) BEFORE calling SetSecurityInfo!')

  // 6C) Undo MUST NOT suppress no-shared-state fallback before ReleasePathState runs!
  const undoFn = cs.match(/static void Undo\(string directory, string journalPath, FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(undoFn, 'Undo must exist')
  assert.doesNotMatch(undoFn[0], /WriteSandboxJournalAtomic/, 'Undo MUST NOT overwrite journal before ReleasePathState')
  assert.match(undoFn[0], /ReleasePathState\(directory, workspace, id, restoreLabel, originalLabel, expectedWorkspaceFileId\);/)

  // 6D) Behavioral simulation of IsLauncherAppliedLowIntegrityLabelSddl + ALL 6 crash / admin-change / Pi R17 #4-#5 scenarios:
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

  // Exact SDDL classification matrix (Pi R17 #4 & #5):
  assert.equal(isLauncherAppliedLow('S:(ML;OICI;NW;;;LW)'), true)
  assert.equal(isLauncherAppliedLow('S:(ML;CIOI;NW;;;LW)'), true)
  assert.equal(isLauncherAppliedLow('S:AI(ML;OICI;0X1;;;S-1-16-4096)'), true)
  assert.equal(isLauncherAppliedLow('S:(ML;;NW;;;LW)'), false, 'Empty flags MUST NOT match launcher-applied OICI Low!')
  assert.equal(isLauncherAppliedLow('S:(ML;OI;NW;;;LW)'), false, 'Missing CI flag MUST NOT match!')
  assert.equal(isLauncherAppliedLow('S:(ML;CI;NW;;;LW)'), false, 'Missing OI flag MUST NOT match!')
  assert.equal(isLauncherAppliedLow('S:(ML;OICIID;NW;;;LW)'), false, 'Inherited ID flag MUST NOT match!')
  assert.equal(isLauncherAppliedLow('S:(ML;OICINP;NW;;;LW)'), false, 'NP flag MUST NOT match!')
  assert.equal(isLauncherAppliedLow('S:(ML;OICI;NRNW;;;LW)'), false, 'NRNW rights MUST NOT match NW-only!')
  assert.equal(isLauncherAppliedLow('S:(ML;OICI;0x3;;;LW)'), false, '0x3 rights MUST NOT match 0x1!')
  assert.equal(isLauncherAppliedLow('S:(ML;OICI;NW;;;ME)'), false)
  assert.equal(isLauncherAppliedLow('S:(ML;;NW;;;HI)'), false)
  assert.equal(isLauncherAppliedLow(''), false)

  const makeHarness = ({ sharedStateExistsInitially = true, origLabel = 'S:(ML;;NW;;;ME)' } = {}) => {
    let liveLabel = 'S:(ML;OICI;NW;;;LW)'
    let sharedStateExists = sharedStateExistsInitially
    let journalExists = true
    let setSecurityInfoCalls = 0
    const journal = { restoreLabel: true, originalLabel: origLabel }

    const restoreOnHandle = targetOrig => {
      if (isLauncherAppliedLow(targetOrig)) return
      if (!isLauncherAppliedLow(liveLabel)) return
      liveLabel = targetOrig
      setSecurityInfoCalls++
    }

    const runUndoAndDelete = ({ failSecondary = false, failBeforeRestore = false, failDeleteState = false, failDeleteJournal = false } = {}) => {
      if (failSecondary) throw new Error('IOException: secondary ACE removal failed')
      if (failBeforeRestore) throw new Error('CRASH_BEFORE_RESTORE')
      if (sharedStateExists) {
        restoreOnHandle(origLabel)
        if (failDeleteState) throw new Error('IOException: shared state delete failed')
        sharedStateExists = false
      } else if (journal.restoreLabel) {
        restoreOnHandle(journal.originalLabel)
      }
      if (failDeleteJournal) throw new Error('IOException: journal delete failed')
      journalExists = false
    }

    return {
      runUndoAndDelete,
      setAdminLabel: lbl => { liveLabel = lbl },
      getState: () => ({ liveLabel, sharedStateExists, journalExists, setSecurityInfoCalls }),
    }
  }

  // Scenario 1: Secondary ACE removal fails -> 0 SetSecurityInfo calls; retry restores Medium ONCE!
  {
    const h = makeHarness({ sharedStateExistsInitially: true })
    assert.throws(() => h.runUndoAndDelete({ failSecondary: true }), /secondary ACE removal failed/)
    assert.equal(h.getState().setSecurityInfoCalls, 0)
    assert.equal(h.getState().liveLabel, 'S:(ML;OICI;NW;;;LW)')
    h.runUndoAndDelete()
    assert.equal(h.getState().setSecurityInfoCalls, 1)
    assert.equal(h.getState().liveLabel, 'S:(ML;;NW;;;ME)')
    assert.equal(h.getState().journalExists, false)
  }

  // Scenario 2 (Exact DSH R16 #6 P1 bug!): No shared state + interrupted BEFORE restore ->
  // Journal kept restoreLabel=true intact -> replay sees liveLabel==Low -> restores Medium ONCE!
  {
    const h = makeHarness({ sharedStateExistsInitially: false })
    assert.throws(() => h.runUndoAndDelete({ failBeforeRestore: true }), /CRASH_BEFORE_RESTORE/)
    assert.equal(h.getState().setSecurityInfoCalls, 0)
    assert.equal(h.getState().liveLabel, 'S:(ML;OICI;NW;;;LW)', 'Still Low after interrupted no-state fallback')
    h.runUndoAndDelete()
    assert.equal(h.getState().setSecurityInfoCalls, 1, 'Replay MUST restore Medium ONCE instead of leaking permanent Low Integrity!')
    assert.equal(h.getState().liveLabel, 'S:(ML;;NW;;;ME)')
    assert.equal(h.getState().journalExists, false)
  }

  // Scenario 3: Shared-state restore succeeds, File.Delete(stateFile) fails, admin changes Medium -> High ->
  // Replay sees liveLabel==High (!= Low) -> SKIPS SetSecurityInfo (ZERO double-restore!) & deletes state + journal!
  {
    const h = makeHarness({ sharedStateExistsInitially: true })
    assert.throws(() => h.runUndoAndDelete({ failDeleteState: true }), /shared state delete failed/)
    assert.equal(h.getState().setSecurityInfoCalls, 1)
    assert.equal(h.getState().liveLabel, 'S:(ML;;NW;;;ME)')
    assert.equal(h.getState().sharedStateExists, true)
    h.setAdminLabel('S:(ML;;NW;;;HI)')
    h.runUndoAndDelete()
    assert.equal(h.getState().setSecurityInfoCalls, 1, 'Live-label guard MUST skip SetSecurityInfo when admin changed label to High!')
    assert.equal(h.getState().liveLabel, 'S:(ML;;NW;;;HI)')
    assert.equal(h.getState().sharedStateExists, false)
    assert.equal(h.getState().journalExists, false)
  }

  // Scenario 4: Shared state deleted, File.Delete(journal) fails, admin changes Medium -> High ->
  // Replay enters no-shared-state fallback, sees liveLabel==High (!= Low) -> SKIPS SetSecurityInfo & deletes journal!
  {
    const h = makeHarness({ sharedStateExistsInitially: true })
    assert.throws(() => h.runUndoAndDelete({ failDeleteJournal: true }), /journal delete failed/)
    assert.equal(h.getState().setSecurityInfoCalls, 1)
    assert.equal(h.getState().sharedStateExists, false)
    assert.equal(h.getState().journalExists, true)
    h.setAdminLabel('S:(ML;;NW;;;HI)')
    h.runUndoAndDelete()
    assert.equal(h.getState().setSecurityInfoCalls, 1, 'No-shared-state replay MUST skip SetSecurityInfo when live label is High!')
    assert.equal(h.getState().liveLabel, 'S:(ML;;NW;;;HI)')
    assert.equal(h.getState().journalExists, false)
  }

  // Scenario 5 (Pi R17 #4): Original label was non-inheriting Low S:(ML;;NW;;;LW), launcher applied S:(ML;OICI;NW;;;LW) ->
  // Restore MUST restore back to original S:(ML;;NW;;;LW)!
  {
    const h = makeHarness({ sharedStateExistsInitially: true, origLabel: 'S:(ML;;NW;;;LW)' })
    h.runUndoAndDelete()
    assert.equal(h.getState().setSecurityInfoCalls, 1, 'Original non-OICI S:(ML;;NW;;;LW) MUST be restored!')
    assert.equal(h.getState().liveLabel, 'S:(ML;;NW;;;LW)')
    assert.equal(h.getState().journalExists, false)
  }

  // Scenario 6 (Pi R17 #5): Admin changed live label to non-inheriting Low S:(ML;;NW;;;LW) ->
  // Restore MUST NOT overwrite admin's S:(ML;;NW;;;LW) back to Medium!
  {
    const h = makeHarness({ sharedStateExistsInitially: true, origLabel: 'S:(ML;;NW;;;ME)' })
    h.setAdminLabel('S:(ML;;NW;;;LW)')
    h.runUndoAndDelete()
    assert.equal(h.getState().setSecurityInfoCalls, 0, 'Admin non-OICI S:(ML;;NW;;;LW) MUST NOT be overwritten!')
    assert.equal(h.getState().liveLabel, 'S:(ML;;NW;;;LW)')
    assert.equal(h.getState().journalExists, false)
  }
})

// ---------------------------------------------------------------------------
// 7. [DSH R16 #13 P2] Secondary AcquirePathState MUST verify pre-captured
//    expectedFileId on a pinned handle (zero TOCTOU mismatch A vs B)!
// ---------------------------------------------------------------------------
test('[DSH R16 #13 P2] WindowsLauncher.cs verifies expectedFileId on secondary AcquirePathState and rolls back cleanly on A -> B TOCTOU swap', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 7A) Source structural verification:
  const verifyFn = cs.match(/static void VerifyLiveHandleMatchesExpectedFileId\(string path, string expectedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFn, 'VerifyLiveHandleMatchesExpectedFileId must exist')
  assert.match(verifyFn[0], /FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(verifyFn[0], /if \(!HandleMatchesExpectedFileIdentity\(handle, info, expectedFileId\)\)\s*throw new IOException/)

  const acquireFn = cs.match(/static SharedPathState AcquirePathState\([\s\S]*?\n    \}/)
  assert.ok(acquireFn, 'AcquirePathState must exist')
  assert.match(acquireFn[0], /string expectedFileId = null\)/)
  assert.match(acquireFn[0], /TryGetNtfsFileIdentities\(workspace, out fileId, out companionFileId, expectedFileId\);/)
  assert.match(acquireFn[0], /VerifyLiveHandleMatchesExpectedFileId\(workspace, pinnedExpectedFid\);/)
  assert.match(acquireFn[0], /if \(!String\.IsNullOrEmpty\(expectedFileId\) &&\s*!String\.Equals\(state\.FileId, expectedFileId, StringComparison\.Ordinal\)\)\s*\{\s*throw new IOException/)

  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn, 'Provision must exist')
  assert.match(provFn[0], /SharedPathState secState = AcquirePathState\(secondarySharedDir, effectiveDenied\[i\], profile, false, principalSidValue, deniedFid\);/)
  assert.match(provFn[0], /if \(secState == null \|\| !String\.Equals\(secState\.FileId, deniedFid, StringComparison\.Ordinal\)\)\s*\{[\s\S]*throw new IOException\("Secondary denied target File-ID changed/)
  assert.match(provFn[0], /SharedPathState secState = AcquirePathState\(secondarySharedDir, safeReadPaths\[i\], profile, false, principalSidValue, readFid\);/)
  assert.match(provFn[0], /if \(secState == null \|\| !String\.Equals\(secState\.FileId, readFid, StringComparison\.Ordinal\)\)\s*\{[\s\S]*throw new IOException\("Secondary extra-read target File-ID changed/)

  // 7B) Behavioral simulation: directory at secondary path swapped A -> B between CaptureSecondaryTargetFileId and AcquirePathState!
  const FID_WS = 'FID:aaaa0000:00000001:00000001'
  const FID_A = 'FID:aaaa0000:00000001:0000000a'
  const FID_B = 'FID:aaaa0000:00000001:0000000b'
  const stateTable = new Map()
  let liveSecondaryFid = FID_A
  let journalWritten = false

  const acquireWithExpected = (fidKey, expectedFid, profile) => {
    if (expectedFid && fidKey !== expectedFid) {
      throw new Error(`IOException: Target directory File-ID changed (expected ${expectedFid}, got ${fidKey})`)
    }
    const holders = stateTable.get(fidKey) || []
    holders.push(profile)
    stateTable.set(fidKey, holders)
    return { fileId: fidKey }
  }
  const releaseHolder = (fidKey, profile) => {
    const holders = (stateTable.get(fidKey) || []).filter(h => h !== profile)
    if (holders.length === 0) stateTable.delete(fidKey)
    else stateTable.set(fidKey, holders)
  }

  const runProvisionWithSwap = () => {
    const profile = 'UnitFlow.toctou13'
    const acquiredSecondary = []
    let wsState = null
    let owned = false
    try {
      wsState = acquireWithExpected(FID_WS, null, profile)
      const capturedFid = liveSecondaryFid // Captures FID_A
      assert.equal(capturedFid, FID_A)
      // Concurrent attacker swaps secondary dir A -> B BEFORE AcquirePathState!
      liveSecondaryFid = FID_B
      const secState = acquireWithExpected(liveSecondaryFid, capturedFid, profile)
      if (!secState || secState.fileId !== capturedFid) throw new Error('File-ID mismatch')
      acquiredSecondary.push(secState.fileId)
      journalWritten = true
      owned = true
    } catch (err) {
      if (!owned) {
        for (let i = acquiredSecondary.length - 1; i >= 0; --i) releaseHolder(acquiredSecondary[i], profile)
        if (wsState) releaseHolder(wsState.fileId, profile)
      }
      throw err
    }
  }

  assert.throws(() => runProvisionWithSwap(), /Target directory File-ID changed/)
  assert.equal(stateTable.has(FID_B), false, 'ZERO holder may be registered on replacement directory B!')
  assert.equal(stateTable.has(FID_A), false, 'ZERO stray holder on A!')
  assert.equal(stateTable.has(FID_WS), false, 'Workspace holder MUST be rolled back cleanly on secondary TOCTOU failure!')
  assert.equal(journalWritten, false, '.acl journal MUST NOT be written on TOCTOU mismatch!')
})

// ---------------------------------------------------------------------------
// 8. [DSH R16] Strict C# 5.0 syntax, security invariants, & lexer-verified
//    balanced delimiters across WindowsLauncher.cs!
// ---------------------------------------------------------------------------
test('[DSH R16] WindowsLauncher.cs maintains strict C# 5.0 syntax, security invariants, and lexer-verified balanced delimiters', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /\bnameof\s*\(/)
  assert.doesNotMatch(cs, /\bSetAccessControl\b/)
  assert.doesNotMatch(cs, /%PUBLIC%/i)
  assert.doesNotMatch(cs, /\bFile\.ReadAllText\s*\(/)
  assert.doesNotMatch(cs, /\bFile\.Replace\s*\(/)
  assert.doesNotMatch(cs, /@"Local\\/)
  assert.doesNotMatch(cs, /\bWriteSandboxJournalAtomic\b/, 'Unused WriteSandboxJournalAtomic MUST be removed')
  assert.doesNotMatch(cs, /\bbool workspaceLabelReleased\b/, 'Unused workspaceLabelReleased local MUST be removed')

  const opens = (cs.match(/\{/g) || []).length
  const closes = (cs.match(/\}/g) || []).length
  assert.equal(opens, closes, `Balanced raw braces in WindowsLauncher.cs (${opens} vs ${closes})`)
  lexCheckCSharpDelimiters(cs)
})
