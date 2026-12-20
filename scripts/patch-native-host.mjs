#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
// Unified byte-verified SHA-256 native host patcher covering all 22 DSH host
// versions across all 3 patch families:
//   1. dsh-client-ui-renderer (minified & unminified presentation bridge)
//   2. 0.2.2-alpha.2 dsh-agent-preset-registry + dsh-app-boot
//   3. <= 0.2.1-alpha.1 dsh-session appendPluginRecord backport
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { pathToFileURL } from 'node:url'

const sha256 = value => createHash('sha256').update(value).digest('hex')

const RENDERER_VARIANTS = Object.freeze({
  minified: Object.freeze({
    component: 'const Comp=entry.component;',
    componentBridge: 'const Comp=host.presentation?.component(slotKey,entry)??entry.component;',
    locale: 'get locale(){',
    getter: '/* dsh-dynamic-context native-presentation-v1 */get presentation(){return service.ctx.get("dynamicContextPresentation")},',
  }),
  unminified: Object.freeze({
    component: 'const Comp = entry.component;',
    componentBridge: 'const Comp = host.presentation?.component(slotKey, entry) ?? entry.component;',
    locale: '\t\t\t\t\tget locale() {',
    getter: '\t\t\t\t\t// dsh-dynamic-context native-presentation-v1: optional, display-only.\n'
      + '\t\t\t\t\tget presentation() { return service.ctx.get("dynamicContextPresentation"); },\n',
  }),
})

const PRESET_ORIGINAL = 'impl.fiber'
const PRESET_REPLACEMENT = '(impl.fiber ?? impl.ctx?.fiber)'

const BOOT_CHANGES = Object.freeze([
  ['ctx.on("internal/update", (config, _, next) => {', 'ctx.on("internal/update", (config, next) => {'],
  ['ctx.on("internal/update", (_config, _noSave, next) => {', 'ctx.on("internal/update", (_config, next) => {'],
  ['Promise.resolve(next()).catch((error) => {', 'return Promise.resolve(next()).catch((error) => {'],
  [
    'this.root.update(this.applyPatches(this.data, config.patches)).catch((error) => {',
    'return this.root.update(this.applyPatches(this.data, config.patches)).catch((error) => {',
  ],
])

const SESSION_METHOD_START = '\n\t/* dsh-plugin-record-backport-v1:start */\n'
const SESSION_METHOD_END = '\n\t/* dsh-plugin-record-backport-v1:end */\n'
const SESSION_EXPORT_START = '\n/* dsh-plugin-record-backport-export-v1:start */\n'
const SESSION_EXPORT_END = '\n/* dsh-plugin-record-backport-export-v1:end */\n'

const RENDERER_ENTRIES = Object.freeze({
  '0.3.0-rc.1': Object.freeze({ variant: 'minified', upstreamSHA256: '5eef849ab1d558c051a4c254d10dfae7b41a856171f2b10404279a8e7be09689' }),
  '0.3.0-alpha.1': Object.freeze({ variant: 'minified', upstreamSHA256: '5eef849ab1d558c051a4c254d10dfae7b41a856171f2b10404279a8e7be09689' }),
  '0.2.3-alpha.4': Object.freeze({ variant: 'minified', upstreamSHA256: '5eef849ab1d558c051a4c254d10dfae7b41a856171f2b10404279a8e7be09689' }),
  '0.2.3-alpha.3': Object.freeze({ variant: 'minified', upstreamSHA256: 'f09023b0b0eed5f9a1020ff50c26b26f72c84084c302654044d4d7bef8d8f042' }),
  '0.2.3-alpha.2': Object.freeze({ variant: 'minified', upstreamSHA256: '07e0aedc6e9be4173efe36576536d9660afb557117ceec584318ba83632e5b3c' }),
  '0.2.2-rc.5': Object.freeze({ variant: 'minified', upstreamSHA256: '6facb89754f0d21af91491a32646be87ff1b4a25891e44cce1732b02b0fe123b' }),
  '0.2.2-rc.4': Object.freeze({ variant: 'minified', upstreamSHA256: '6facb89754f0d21af91491a32646be87ff1b4a25891e44cce1732b02b0fe123b' }),
  '0.2.2-rc.3': Object.freeze({ variant: 'minified', upstreamSHA256: '6facb89754f0d21af91491a32646be87ff1b4a25891e44cce1732b02b0fe123b' }),
  '0.2.2-rc.2': Object.freeze({ variant: 'minified', upstreamSHA256: '6facb89754f0d21af91491a32646be87ff1b4a25891e44cce1732b02b0fe123b' }),
  '0.2.2-rc.1': Object.freeze({ variant: 'unminified', upstreamSHA256: 'dbdb3f26bfbc1d143bc8a0eed5982a2507c4f0cf8027e7c170f3bed3604be356' }),
  '0.2.2-alpha.3': Object.freeze({ variant: 'unminified', upstreamSHA256: 'dbdb3f26bfbc1d143bc8a0eed5982a2507c4f0cf8027e7c170f3bed3604be356' }),
  '0.2.1-rc.5': Object.freeze({ variant: 'unminified', upstreamSHA256: 'dbdb3f26bfbc1d143bc8a0eed5982a2507c4f0cf8027e7c170f3bed3604be356' }),
  '0.2.1-rc.4': Object.freeze({ variant: 'unminified', upstreamSHA256: 'dbdb3f26bfbc1d143bc8a0eed5982a2507c4f0cf8027e7c170f3bed3604be356' }),
  '0.2.1-rc.3': Object.freeze({ variant: 'unminified', upstreamSHA256: 'dbdb3f26bfbc1d143bc8a0eed5982a2507c4f0cf8027e7c170f3bed3604be356' }),
  '0.2.1-rc.2': Object.freeze({ variant: 'unminified', upstreamSHA256: 'dbdb3f26bfbc1d143bc8a0eed5982a2507c4f0cf8027e7c170f3bed3604be356' }),
  '0.2.1-rc.1': Object.freeze({ variant: 'unminified', upstreamSHA256: 'dbdb3f26bfbc1d143bc8a0eed5982a2507c4f0cf8027e7c170f3bed3604be356' }),
  '0.2.1-alpha.5': Object.freeze({ variant: 'unminified', upstreamSHA256: 'dbdb3f26bfbc1d143bc8a0eed5982a2507c4f0cf8027e7c170f3bed3604be356' }),
  '0.2.2-alpha.2': Object.freeze({ variant: 'unminified', upstreamSHA256: 'dbdb3f26bfbc1d143bc8a0eed5982a2507c4f0cf8027e7c170f3bed3604be356' }),
  '0.2.1-alpha.4': Object.freeze({ variant: 'unminified', upstreamSHA256: 'dbdb3f26bfbc1d143bc8a0eed5982a2507c4f0cf8027e7c170f3bed3604be356' }),
  '0.2.1-alpha.3': Object.freeze({ variant: 'unminified', upstreamSHA256: 'dbdb3f26bfbc1d143bc8a0eed5982a2507c4f0cf8027e7c170f3bed3604be356' }),
  '0.2.1-alpha.2': Object.freeze({ variant: 'unminified', upstreamSHA256: 'e40ba7ee84a5d93f5f0894bab866a76bc0879ee6631d5d8c17269696754e3c4b' }),
  '0.2.1-alpha.1': Object.freeze({ variant: 'unminified', upstreamSHA256: 'ff99042d53a034cadad511ace442acfb3fa92f0ce86581de8611244e7664fb78' }),
  '0.2.0-rc.2': Object.freeze({ variant: 'unminified', upstreamSHA256: 'ff99042d53a034cadad511ace442acfb3fa92f0ce86581de8611244e7664fb78' }),
  '0.2.0-rc.1': Object.freeze({ variant: 'unminified', upstreamSHA256: 'd92aaa305d56631110f46d7b9cd3b21547eaf2cb0c5ed34055391e0a46d9e2ce' }),
})

const PRESET_ENTRIES = Object.freeze({
  '0.2.2-alpha.2': Object.freeze({
    upstreamSHA256: '915beda32ca891954505d8a5425e53893ce0579305fe9fb6dd3be921976b182c',
  }),
})

const BOOT_ENTRIES = Object.freeze({
  '0.2.2-alpha.2': Object.freeze({
    upstreamSHA256: 'dbe13b8cbfe6a183efab4cb363bbcbc35e4ee171b5f8c798390d0371ca9ea4ff',
  }),
})

const SESSION_ENTRIES = Object.freeze({
  '0.2.1-alpha.1': Object.freeze({
    upstreamSHA256: 'b847e7ec736ce4049ec40ea0b20753bad5d7c2388785b4369d2bf00baa32472b',
  }),
  '0.2.0-rc.2': Object.freeze({
    upstreamSHA256: '87ea85e2fb5318bf1f826db9a1c88c1b26d3ea328027a7f32b211880c4d62b9d',
  }),
  '0.2.0-rc.1': Object.freeze({
    upstreamSHA256: '87ea85e2fb5318bf1f826db9a1c88c1b26d3ea328027a7f32b211880c4d62b9d',
  }),
})

export const SUPPORTED_HOST_VERSIONS = Object.freeze(Object.keys(RENDERER_ENTRIES))

export const PATCH_FAMILIES = Object.freeze({
  RENDERER: 'dsh-client-ui-renderer',
  PRESET_REGISTRY: 'dsh-agent-preset-registry',
  APP_BOOT: 'dsh-app-boot',
  SESSION: 'dsh-session',
})

function buildRegistry() {
  const registry = {}
  for (const version of SUPPORTED_HOST_VERSIONS) {
    const patches = []
    const renderer = RENDERER_ENTRIES[version]
    patches.push(Object.freeze({
      family: PATCH_FAMILIES.RENDERER,
      package: '@deepseek-ai/dsh-client-ui-renderer',
      relativeFile: 'lib/client.js',
      variant: renderer.variant,
      upstreamSHA256: renderer.upstreamSHA256,
    }))
    if (Object.hasOwn(PRESET_ENTRIES, version)) {
      patches.push(Object.freeze({
        family: PATCH_FAMILIES.PRESET_REGISTRY,
        package: '@deepseek-ai/dsh-agent-preset-registry',
        relativeFile: 'lib/index.js',
        upstreamSHA256: PRESET_ENTRIES[version].upstreamSHA256,
      }))
    }
    if (Object.hasOwn(BOOT_ENTRIES, version)) {
      patches.push(Object.freeze({
        family: PATCH_FAMILIES.APP_BOOT,
        package: '@deepseek-ai/dsh-app-boot',
        relativeFile: 'lib/index.js',
        upstreamSHA256: BOOT_ENTRIES[version].upstreamSHA256,
      }))
    }
    if (Object.hasOwn(SESSION_ENTRIES, version)) {
      patches.push(Object.freeze({
        family: PATCH_FAMILIES.SESSION,
        package: '@deepseek-ai/dsh-session',
        relativeFile: 'lib/index.js',
        upstreamSHA256: SESSION_ENTRIES[version].upstreamSHA256,
      }))
    }
    registry[version] = Object.freeze({
      version,
      families: Object.freeze(patches.map(p => p.family)),
      patches: Object.freeze(patches),
    })
  }
  return Object.freeze(registry)
}

export const PATCH_REGISTRY = buildRegistry()

function failCode(code, message) {
  return Object.assign(new Error(message ? `${code}: ${message}` : code), { code })
}

function removeBlock(source, start, end) {
  const a = source.indexOf(start)
  const b = source.indexOf(end)
  if (a < 0 && b < 0) return source
  if (a < 0 || b < a || source.indexOf(start, a + start.length) >= 0 || source.indexOf(end, b + end.length) >= 0) {
    throw failCode('NATIVE_SESSION_ADAPTER_PARTIAL_PATCH')
  }
  return source.slice(0, a) + source.slice(b + end.length)
}

function restoreSessionSource(source) {
  return removeBlock(removeBlock(source, SESSION_METHOD_START, SESSION_METHOD_END), SESSION_EXPORT_START, SESSION_EXPORT_END)
}

function buildPatchedSession(restored) {
  const head = '\tappend(type, data, ...opts) {'
  const start = restored.indexOf(head)
  const end = start >= 0 ? restored.indexOf('\n\t}', start) + 3 : -1
  if (start < 0 || end <= start || restored.indexOf(head, start + head.length) >= 0) {
    throw failCode('NATIVE_SESSION_ADAPTER_LAYOUT_CHANGED')
  }
  const original = restored.slice(start, end)
  let method = original.replace(head, '\t__dshPluginRecord(type, data) {')
  const metadataStart = method.indexOf('\n\t\tconst surfaceOpts = opts[0];')
  const metadataEnd = metadataStart >= 0 ? method.indexOf('\n\t\tconst dataSnapshot', metadataStart) : -1
  if (metadataStart < 0 || metadataEnd < metadataStart) {
    throw failCode('NATIVE_SESSION_ADAPTER_LAYOUT_CHANGED')
  }
  method = method.slice(0, metadataStart)
    + '\n\t\tif (typeof type !== "string" || !/^plugin:[a-z][a-z0-9-]*\\/[a-z][a-z0-9-]*$/.test(type)) throw new Error("invalid plugin record type");'
    + method.slice(metadataEnd)
  const snapshotStart = method.indexOf('\n\t\tconst surfaceMetadataSnapshot')
  const snapshotEnd = snapshotStart >= 0 ? method.indexOf('\n\t\tconst entry =', snapshotStart) : -1
  if (snapshotStart < 0 || snapshotEnd < snapshotStart) {
    throw failCode('NATIVE_SESSION_ADAPTER_LAYOUT_CHANGED')
  }
  method = method.slice(0, snapshotStart) + method.slice(snapshotEnd)
  method = method
    .replace('...surfaceMetadataSnapshot', 'ignorable: true')
    .replace('\n\t\tvalidateSessionEventData(event, `session event "${type}" at seq ${event.seq}`);', '')
    .replace('return event;', 'return event.seq;')
  if (method.includes('surfaceMetadata') || method.includes('validateSessionEventData(') || !method.includes('return event.seq;')) {
    throw failCode('NATIVE_SESSION_ADAPTER_LAYOUT_CHANGED')
  }
  const wrapper = 'export function appendPluginRecord(session, type, data) {\n'
    + '\tif (!(session instanceof Session)) throw new TypeError("native Session required");\n'
    + '\treturn session.__dshPluginRecord(type, data);\n}\n'
  return restored.slice(0, start) + SESSION_METHOD_START + method + SESSION_METHOD_END
    + restored.slice(start) + SESSION_EXPORT_START + wrapper + SESSION_EXPORT_END
}

function evaluatePatchSpec(spec, source) {
  if (spec.family === PATCH_FAMILIES.RENDERER) {
    const { component, componentBridge, locale, getter } = RENDERER_VARIANTS[spec.variant]
    const restored = source.replaceAll(componentBridge, component).replace(getter, '')
    if (restored.split(component).length !== 4 || restored.split(locale).length !== 2) {
      throw failCode('NATIVE_PRESENTATION_ADAPTER_LAYOUT_CHANGED')
    }
    if (sha256(restored) !== spec.upstreamSHA256) {
      throw failCode('NATIVE_PRESENTATION_ADAPTER_SOURCE_CHANGED')
    }
    const patched = restored.replaceAll(component, componentBridge).replace(locale, getter + locale)
    if (source !== restored && source !== patched) {
      throw failCode('NATIVE_PRESENTATION_ADAPTER_PARTIAL_PATCH')
    }
    return { restored, patched }
  }
  if (spec.family === PATCH_FAMILIES.PRESET_REGISTRY) {
    const restored = source.replaceAll(PRESET_REPLACEMENT, PRESET_ORIGINAL)
    if (sha256(restored) !== spec.upstreamSHA256) {
      throw failCode('NATIVE_HOST_ADAPTER_SOURCE_CHANGED')
    }
    if (restored.split(PRESET_ORIGINAL).length !== 3) {
      throw failCode('NATIVE_HOST_ADAPTER_LAYOUT_CHANGED')
    }
    const patched = restored.replaceAll(PRESET_ORIGINAL, PRESET_REPLACEMENT)
    if (source !== restored && source !== patched) {
      throw failCode('NATIVE_HOST_ADAPTER_PARTIAL_PATCH')
    }
    return { restored, patched }
  }
  if (spec.family === PATCH_FAMILIES.APP_BOOT) {
    const restored = BOOT_CHANGES.reduce((text, [from, to]) => text.replace(to, from), source)
    if (sha256(restored) !== spec.upstreamSHA256) {
      throw failCode('NATIVE_HOST_ADAPTER_SOURCE_CHANGED:app-boot')
    }
    const patched = BOOT_CHANGES.reduce((text, [from, to]) => text.replace(from, to), restored)
    if (source !== restored && source !== patched) {
      throw failCode('NATIVE_HOST_ADAPTER_PARTIAL_PATCH:app-boot')
    }
    return { restored, patched }
  }
  if (spec.family === PATCH_FAMILIES.SESSION) {
    const restored = restoreSessionSource(source)
    if (sha256(restored) !== spec.upstreamSHA256) {
      throw failCode('NATIVE_SESSION_ADAPTER_SOURCE_CHANGED')
    }
    const patched = buildPatchedSession(restored)
    if (source !== restored && source !== patched) {
      throw failCode('NATIVE_SESSION_ADAPTER_PARTIAL_PATCH')
    }
    return { restored, patched }
  }
  throw failCode('NATIVE_HOST_PATCH_FAMILY_UNKNOWN', spec.family)
}

export function resolveModulesDir(dshRoot) {
  if (!dshRoot || typeof dshRoot !== 'string') {
    throw failCode('DSH_ROOT_REQUIRED', 'Provide --dsh-root pointing to DSH install root or node_modules directory')
  }
  const resolved = path.resolve(dshRoot)
  if (fs.existsSync(path.join(resolved, '@deepseek-ai'))) return resolved
  const nested = path.join(resolved, 'node_modules')
  if (fs.existsSync(path.join(nested, '@deepseek-ai'))) return nested
  return nested
}

function readInstalledVersion(modulesDir, pkgName) {
  const pkgPath = path.join(modulesDir, pkgName, 'package.json')
  if (!fs.existsSync(pkgPath)) return null
  return JSON.parse(fs.readFileSync(pkgPath, 'utf8')).version ?? null
}

function detectHostVersion(modulesDir, requestedVersion) {
  if (requestedVersion) {
    if (!Object.hasOwn(PATCH_REGISTRY, requestedVersion)) {
      throw failCode('DSH_HOST_VERSION_UNSUPPORTED', requestedVersion)
    }
    return requestedVersion
  }
  const detected = readInstalledVersion(modulesDir, '@deepseek-ai/dsh-client-ui-renderer')
    ?? readInstalledVersion(modulesDir, '@deepseek-ai/dsh')
    ?? readInstalledVersion(modulesDir, '@deepseek-ai/dsh-session')
  if (!detected) {
    throw failCode('DSH_HOST_VERSION_NOT_DETECTED', `No @deepseek-ai/dsh* package.json found under ${modulesDir}`)
  }
  if (!Object.hasOwn(PATCH_REGISTRY, detected)) {
    throw failCode('DSH_HOST_VERSION_UNSUPPORTED', detected)
  }
  return detected
}

function atomicWrite(file, content) {
  const tmp = `${file}.${randomUUID()}.tmp`
  fs.writeFileSync(tmp, content, 'utf8')
  fs.renameSync(tmp, file)
}

function inspectSinglePatch(modulesDir, version, spec) {
  const pkgDir = path.join(modulesDir, spec.package)
  const pkgFile = path.join(pkgDir, 'package.json')
  const file = path.join(pkgDir, spec.relativeFile)
  if (!fs.existsSync(pkgFile) || !fs.existsSync(file)) {
    return {
      family: spec.family,
      package: spec.package,
      file,
      expectedVersion: version,
      installedVersion: null,
      variant: spec.variant ?? null,
      status: 'missing',
      upstreamSHA256: spec.upstreamSHA256,
      currentSHA256: null,
      patchedSHA256: null,
      error: 'TARGET_FILE_MISSING',
    }
  }
  const installedVersion = JSON.parse(fs.readFileSync(pkgFile, 'utf8')).version ?? null
  const source = fs.readFileSync(file, 'utf8')
  const currentSHA256 = sha256(source)
  if (installedVersion !== version) {
    return {
      family: spec.family,
      package: spec.package,
      file,
      expectedVersion: version,
      installedVersion,
      variant: spec.variant ?? null,
      status: 'version-mismatch',
      upstreamSHA256: spec.upstreamSHA256,
      currentSHA256,
      patchedSHA256: null,
      error: `PACKAGE_VERSION_MISMATCH:${installedVersion}!=${version}`,
    }
  }
  try {
    const { restored, patched } = evaluatePatchSpec(spec, source)
    const patchedSHA256 = sha256(patched)
    const status = source === patched ? 'patched' : 'unpatched'
    return {
      family: spec.family,
      package: spec.package,
      file,
      expectedVersion: version,
      installedVersion,
      variant: spec.variant ?? null,
      status,
      upstreamSHA256: spec.upstreamSHA256,
      currentSHA256,
      patchedSHA256,
      _restored: restored,
      _patched: patched,
    }
  } catch (error) {
    return {
      family: spec.family,
      package: spec.package,
      file,
      expectedVersion: version,
      installedVersion,
      variant: spec.variant ?? null,
      status: 'modified',
      upstreamSHA256: spec.upstreamSHA256,
      currentSHA256,
      patchedSHA256: null,
      error: error.code ?? error.message,
    }
  }
}

function stripInternals(entry) {
  const { _restored, _patched, ...pub } = entry
  return pub
}

export function inspectHostPatches(dshRoot, { version, families } = {}) {
  const modulesDir = resolveModulesDir(dshRoot)
  const resolvedVersion = detectHostVersion(modulesDir, version)
  const entry = PATCH_REGISTRY[resolvedVersion]
  const selectedSpecs = families?.length
    ? entry.patches.filter(spec => families.includes(spec.family))
    : entry.patches
  const inspected = selectedSpecs.map(spec => inspectSinglePatch(modulesDir, resolvedVersion, spec))
  const errors = inspected.filter(item => !['patched', 'unpatched'].includes(item.status))
  const allPatched = inspected.length > 0 && inspected.every(item => item.status === 'patched')
  const allUnpatched = inspected.length > 0 && inspected.every(item => item.status === 'unpatched')
  return {
    version: resolvedVersion,
    modulesDir,
    ok: errors.length === 0,
    allPatched,
    allUnpatched,
    needsApply: errors.length === 0 && !allPatched,
    patches: inspected.map(stripInternals),
  }
}

export function applyHostPatches(dshRoot, { version, families } = {}) {
  const modulesDir = resolveModulesDir(dshRoot)
  const resolvedVersion = detectHostVersion(modulesDir, version)
  const entry = PATCH_REGISTRY[resolvedVersion]
  const selectedSpecs = families?.length
    ? entry.patches.filter(spec => families.includes(spec.family))
    : entry.patches
  // Validate every target byte-for-byte BEFORE mutating any file (all-or-nothing check).
  const inspected = selectedSpecs.map(spec => inspectSinglePatch(modulesDir, resolvedVersion, spec))
  const invalid = inspected.find(item => !['patched', 'unpatched'].includes(item.status))
  if (invalid) {
    throw failCode(invalid.error ?? 'NATIVE_HOST_PATCH_INVALID', `${invalid.package}: ${invalid.status}`)
  }
  const results = []
  let changed = false
  for (const item of inspected) {
    const fileChanged = item.status !== 'patched'
    if (fileChanged) {
      atomicWrite(item.file, item._patched)
      changed = true
    }
    results.push({
      ...stripInternals(item),
      status: 'patched',
      currentSHA256: item.patchedSHA256,
      changed: fileChanged,
    })
  }
  return {
    action: 'apply',
    version: resolvedVersion,
    modulesDir,
    ok: true,
    changed,
    patches: results,
  }
}

export function revertHostPatches(dshRoot, { version, families } = {}) {
  const modulesDir = resolveModulesDir(dshRoot)
  const resolvedVersion = detectHostVersion(modulesDir, version)
  const entry = PATCH_REGISTRY[resolvedVersion]
  const selectedSpecs = families?.length
    ? entry.patches.filter(spec => families.includes(spec.family))
    : entry.patches
  const inspected = selectedSpecs.map(spec => inspectSinglePatch(modulesDir, resolvedVersion, spec))
  const invalid = inspected.find(item => !['patched', 'unpatched'].includes(item.status))
  if (invalid) {
    throw failCode(invalid.error ?? 'NATIVE_HOST_PATCH_INVALID', `${invalid.package}: ${invalid.status}`)
  }
  const results = []
  let changed = false
  for (const item of inspected) {
    const fileChanged = item.status !== 'unpatched'
    if (fileChanged) {
      atomicWrite(item.file, item._restored)
      changed = true
    }
    results.push({
      ...stripInternals(item),
      status: 'unpatched',
      currentSHA256: item.upstreamSHA256,
      changed: fileChanged,
    })
  }
  return {
    action: 'revert',
    version: resolvedVersion,
    modulesDir,
    ok: true,
    changed,
    patches: results,
  }
}

function usage() {
  return [
    'Usage: node scripts/patch-native-host.mjs [options]',
    '',
    'Unified byte-verified SHA-256 host patcher for all 22 supported DSH versions.',
    '',
    'Options:',
    '  --dsh-root <path>   DSH runtime directory or node_modules directory',
    '  --version <ver>     Explicit DSH version (otherwise auto-detected)',
    '  --check             Verify target files and exit 0 only if all patches are applied',
    '  --apply             Byte-verify and atomically apply all patches for the host version',
    '  --revert            Byte-verify and atomically restore upstream files',
    '  --list              List all 22 supported DSH versions and their patch families',
    '  --json              Emit machine-readable JSON output',
    '  --help              Show this help message',
  ].join('\n')
}

function parseArgs(argv) {
  const opts = { dshRoot: null, version: null, mode: null, json: false, help: false }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--help' || arg === '-h') opts.help = true
    else if (arg === '--json') opts.json = true
    else if (arg === '--list') opts.mode = 'list'
    else if (arg === '--check') opts.mode = 'check'
    else if (arg === '--apply') opts.mode = 'apply'
    else if (arg === '--revert') opts.mode = 'revert'
    else if (arg === '--dsh-root') opts.dshRoot = argv[++i] ?? null
    else if (arg.startsWith('--dsh-root=')) opts.dshRoot = arg.slice('--dsh-root='.length)
    else if (arg === '--version') opts.version = argv[++i] ?? null
    else if (arg.startsWith('--version=')) opts.version = arg.slice('--version='.length)
    else if (!arg.startsWith('-') && !opts.dshRoot) opts.dshRoot = arg
    else throw failCode('INVALID_ARGUMENT', arg)
  }
  return opts
}

function main(argv) {
  const opts = parseArgs(argv)
  if (opts.help || (!opts.mode && !opts.dshRoot)) {
    process.stdout.write(usage() + '\n')
    return 0
  }
  if (opts.mode === 'list') {
    const entries = opts.version
      ? (Object.hasOwn(PATCH_REGISTRY, opts.version) ? [PATCH_REGISTRY[opts.version]] : (() => { throw failCode('DSH_HOST_VERSION_UNSUPPORTED', opts.version) })())
      : SUPPORTED_HOST_VERSIONS.map(v => PATCH_REGISTRY[v])
    if (opts.json) {
      process.stdout.write(JSON.stringify({ totalVersions: entries.length, versions: entries }, null, 2) + '\n')
    } else {
      for (const entry of entries) {
        const details = entry.patches.map(p => p.variant ? `${p.family}(${p.variant})` : p.family).join(', ')
        process.stdout.write(`${entry.version.padEnd(15)} ${details}\n`)
      }
    }
    return 0
  }
  const mode = opts.mode ?? 'check'
  let result
  if (mode === 'check') result = inspectHostPatches(opts.dshRoot, { version: opts.version ?? undefined })
  else if (mode === 'apply') result = applyHostPatches(opts.dshRoot, { version: opts.version ?? undefined })
  else if (mode === 'revert') result = revertHostPatches(opts.dshRoot, { version: opts.version ?? undefined })
  else throw failCode('INVALID_MODE', mode)

  if (opts.json) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n')
  } else {
    process.stdout.write(`DSH ${result.version} (${result.modulesDir})\n`)
    for (const patch of result.patches) {
      const extra = patch.error ? ` [${patch.error}]` : patch.changed ? ' [changed]' : ''
      process.stdout.write(`  - ${patch.family}: ${patch.status}${extra}\n`)
    }
  }
  if (mode === 'check') return result.ok && result.allPatched ? 0 : 1
  return result.ok ? 0 : 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (error) {
    process.stderr.write((error?.message ?? String(error)) + '\n')
    process.exitCode = 1
  }
}
