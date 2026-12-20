// SPDX-License-Identifier: GPL-3.0-only
// SWE UnitFlow (Software Engineering specialized UnitFlow extension layer).
// Strictly opt-in (`sweUnitFlow: true`): equips `result_check` with real workspace diff / code
// inspection + bounded, repo-immutable black-box verification probes, and equips `executor` /
// `result_work` with zero-latency host SHA-256 changed-file digesting to cut paperwork overhead.

import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { spawn, spawnSync } from 'node:child_process'
import { pathContains, relativeWithin } from '../platform/fs.mjs'
import { credentialNames } from '../platform/credentials.mjs'
import { terminalEnvironment } from '../platform/terminal.mjs'
import { createPrivatePathGuard, workflowCredentialFiles } from '../execution-privacy.mjs'
import { runConfinedGrep, runHostWorkspaceDiff } from './patch-and-search.mjs'

const strictPrivateName = name => /^(?:\.git|\.dsh|\.agents|credentials|secrets|\.env.*|credentials\.json|auth\.json|tokens?\.json)$/i.test(name)
  || /\.(?:key|pem|p12)$/i.test(name)
const repositoryPrivateName = name => /^(?:\.git|\.dsh|\.agents|\.env.*|credentials\.json|auth\.json|tokens?\.json)$/i.test(name)

function workspacePrivacy(config, { runtime, workspaceRoot } = {}) {
  const privacyMode = runtime?.privacyMode ?? config?.direct?.runtime?.privacyMode ?? 'strict'
  const privateName = privacyMode === 'repository' ? repositoryPrivateName : strictPrivateName
  const root = fs.realpathSync(workspaceRoot ?? config.projectRoot)
  const storageRoot = config.storageRoot ?? root
  const privateRoots = [
    config.directory,
    path.join(storageRoot, '.dsh', 'workflow-witnesses-v1'),
    ...(config.direct?.runtime?.privateReadRoots ?? []),
    ...(runtime?.privateReadRoots ?? []),
  ].filter(Boolean).map(p => path.resolve(root, p))
  const protectedRoots = privateRoots.filter(p => fs.existsSync(p) && fs.realpathSync(p) !== root)
  const guard = createPrivatePathGuard({
    workspaceRoot: root,
    protectedRoots,
    credentialFiles: workflowCredentialFiles(config),
  })
  return {
    isPrivate(file) {
      const abs = path.resolve(root, file)
      if (!pathContains(root, abs)) return true
      const rel = relativeWithin(root, abs) ?? ''
      if (rel.split(/[\\/]/).filter(Boolean).some(privateName)) return true
      if (privateRoots.some(p => pathContains(p, abs))) return true
      try {
        guard.assertPath(abs)
        return false
      } catch {
        return true
      }
    },
  }
}

export const SWE_UNITFLOW_PROFILE = 'swe-unitflow-v1'

const CACHE_SEGMENTS = new Set([
  '.pytest_cache',
  '__pycache__',
  '.gocache',
  '.testhome',
  '.mypy_cache',
  '.ruff_cache',
  '.cache',
])

const MAX_SNAPSHOT_FILES = 80
const MAX_PROBE_CALLS_PER_AUDIT = 6
const MAX_PROBE_TIMEOUT_MS = 120000
const DEFAULT_PROBE_TIMEOUT_MS = 60000
const MAX_STREAM_BYTES = 16384

function isIgnoredCachePath(relPath) {
  const norm = String(relPath ?? '').replaceAll('\\', '/').replace(/^\.\//, '')
  if (!norm) return true
  const parts = norm.split('/')
  if (parts.some(seg => CACHE_SEGMENTS.has(seg))) return true
  if (norm.startsWith('node_modules/.cache/')) return true
  return false
}

function sha256Buffer(buf) {
  return createHash('sha256').update(buf).digest('hex')
}

function capMiddle(text, maxBytes) {
  const str = String(text ?? '')
  const total = Buffer.byteLength(str, 'utf8')
  if (total <= maxBytes) return str
  const half = Math.max(1024, Math.floor((maxBytes - 160) / 2))
  const buf = Buffer.from(str, 'utf8')
  const head = buf.subarray(0, half).toString('utf8')
  const tail = buf.subarray(buf.length - half).toString('utf8')
  return `${head}\n\n[... truncated ${total - half * 2} bytes (${total} total) ...]\n\n${tail}`
}

function parsePorcelain(scopeRoot, privacy) {
  const proc = spawnSync('git', ['-C', scopeRoot, '-c', 'safe.directory=*', 'status', '--porcelain=v1', '-uall'], {
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
    timeout: 15000,
  })
  if (proc.status !== 0) return { ok: false, error: (proc.stderr || proc.error?.message || 'git status failed').trim(), entries: [] }
  const entries = []
  for (const line of proc.stdout.split('\n')) {
    if (!line.trim()) continue
    const code = line.slice(0, 2)
    const rawPath = line.slice(3).trim()
    const pathPart = rawPath.includes(' -> ') ? rawPath.split(' -> ').pop().trim() : rawPath
    const cleanPath = pathPart.replace(/^"|"$/g, '').replaceAll('\\', '/')
    if (isIgnoredCachePath(cleanPath)) continue
    const abs = path.resolve(scopeRoot, cleanPath)
    if (!pathContains(scopeRoot, abs) || privacy.isPrivate(abs)) continue
    entries.push({ code, path: cleanPath, abs, untracked: code === '??', deleted: code.includes('D') })
  }
  return { ok: true, entries }
}

function computeFileDigest(abs) {
  try {
    const st = fs.lstatSync(abs)
    if (!st.isFile() || st.isSymbolicLink()) return null
    if (st.size > 16 * 1024 * 1024) return { sha256: null, bytes: st.size, oversized: true }
    const buf = fs.readFileSync(abs)
    return { sha256: sha256Buffer(buf), bytes: buf.byteLength }
  } catch {
    return null
  }
}

export function collectSweWorkspaceSnapshot(scopeRoot, privacy, { includeDiffPreview = true, maxDiffBytes = 14000 } = {}) {
  const status = parsePorcelain(scopeRoot, privacy)
  if (!status.ok) {
    return { profile: SWE_UNITFLOW_PROFILE, available: false, error: status.error, changedFileCount: 0, changedFiles: [] }
  }
  const changedFiles = []
  const untrackedNew = []
  for (const entry of status.entries.slice(0, MAX_SNAPSHOT_FILES)) {
    const dig = entry.deleted ? null : computeFileDigest(entry.abs)
    changedFiles.push({
      path: entry.path,
      status: entry.code.trim() || 'M',
      untracked: entry.untracked,
      ...(dig ? { sha256: dig.sha256, bytes: dig.bytes } : {}),
    })
    if (entry.untracked && dig) untrackedNew.push(entry.path)
  }
  const statProc = spawnSync('git', ['-C', scopeRoot, '-c', 'safe.directory=*', 'diff', '--stat', 'HEAD'], {
    encoding: 'utf8',
    maxBuffer: 4 * 1024 * 1024,
    timeout: 15000,
  })
  const diffStat = statProc.status === 0 ? statProc.stdout.trim() : ''
  const result = {
    profile: SWE_UNITFLOW_PROFILE,
    available: true,
    changedFileCount: status.entries.length,
    ...(status.entries.length > MAX_SNAPSHOT_FILES ? { truncatedFiles: status.entries.length - MAX_SNAPSHOT_FILES } : {}),
    changedFiles,
    untrackedNewFiles: untrackedNew,
    diffStat: capMiddle(diffStat, 4000),
  }
  if (includeDiffPreview) {
    const diffRes = runHostWorkspaceDiff(scopeRoot, privacy, {}, maxDiffBytes)
    result.diffPreview = diffRes.content
    if (untrackedNew.length) {
      result.note = `Untracked new files (${untrackedNew.length}) are not shown in git diff HEAD; call swe_workspace_diff({ filePath }) or swe_workspace_read({ filePath }) to inspect them.`
    }
  }
  return result
}

function captureTreeIntegrity(scopeRoot, privacy) {
  const diffProc = spawnSync('git', ['-C', scopeRoot, '-c', 'safe.directory=*', 'diff', '--binary', 'HEAD'], {
    maxBuffer: 32 * 1024 * 1024,
    timeout: 20000,
  })
  const trackedDiffHash = diffProc.status === 0 ? sha256Buffer(diffProc.stdout ?? Buffer.alloc(0)) : 'git-diff-err'
  const status = parsePorcelain(scopeRoot, privacy)
  const fileHashes = new Map()
  for (const e of status.entries) {
    const dig = e.deleted ? { sha256: 'DELETED', bytes: 0 } : computeFileDigest(e.abs)
    fileHashes.set(e.path, `${e.code}:${dig?.sha256 ?? 'ERR'}:${dig?.bytes ?? 0}`)
  }
  const canonical = JSON.stringify({
    trackedDiffHash,
    files: [...fileHashes.entries()].sort(([a], [b]) => a.localeCompare(b)),
  })
  return {
    digest: sha256Buffer(Buffer.from(canonical, 'utf8')),
    fileHashes,
    cacheDirs: findExistingCacheDirs(scopeRoot),
  }
}

function findExistingCacheDirs(scopeRoot) {
  const found = new Set()
  for (const name of ['.pytest_cache', '.mypy_cache', '.ruff_cache']) {
    if (fs.existsSync(path.join(scopeRoot, name))) found.add(name)
  }
  return found
}

function cleanupNewTopLevelCaches(scopeRoot, beforeCacheDirs) {
  for (const name of ['.pytest_cache', '.mypy_cache', '.ruff_cache']) {
    if (beforeCacheDirs.has(name)) continue
    const target = path.join(scopeRoot, name)
    if (fs.existsSync(target)) {
      try { fs.rmSync(target, { recursive: true, force: true }) } catch {}
    }
  }
}

function buildProbePath(basePath = process.env.PATH || process.env.Path || '') {
  const delim = path.delimiter
  const parts = String(basePath).split(delim).filter(Boolean)
  const seen = new Set(parts)
  if (process.platform !== 'win32') {
    for (const dir of ['/usr/local/go/bin', '/go/bin', '/usr/local/bin']) {
      if (!seen.has(dir) && fs.existsSync(dir)) {
        parts.push(dir)
        seen.add(dir)
      }
    }
  }
  return parts.join(delim)
}

function resolveProbeShell(command) {
  if (process.platform === 'win32') {
    const gitBash = [
      'C:\\Program Files\\Git\\bin\\bash.exe',
      'C:\\Program Files\\Git\\usr\\bin\\bash.exe',
      'C:\\Program Files (x86)\\Git\\bin\\bash.exe',
    ].find(candidate => fs.existsSync(candidate))
    if (gitBash) return { shellBin: gitBash, shellArgs: ['--noprofile', '--norc', '-c', command] }
    const comspec = process.env.ComSpec || path.win32.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'cmd.exe')
    return { shellBin: comspec, shellArgs: ['/d', '/s', '/c', command] }
  }
  // Match tools-adapter.mjs (non-login shell): NEVER pass `-l` to /bin/sh or /bin/bash,
  // which sources /etc/profile and wipes container toolchain PATH entries such as /usr/local/go/bin.
  const useBash = fs.existsSync('/bin/bash')
  return {
    shellBin: useBash ? '/bin/bash' : '/bin/sh',
    shellArgs: useBash ? ['--noprofile', '--norc', '-c', command] : ['-c', command],
  }
}

function runShellBounded(command, { cwd, env, timeoutMs, signal }) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason ?? new Error('Aborted'))
    const started = Date.now()
    const { shellBin, shellArgs } = resolveProbeShell(command)
    const childEnv = { ...env }
    const rawPath = childEnv.PATH ?? childEnv.Path ?? ''
    if (process.platform === 'win32') {
      for (const k of Object.keys(childEnv)) {
        if (k.toLowerCase() === 'path' && k !== 'PATH') delete childEnv[k]
      }
    }
    childEnv.PATH = buildProbePath(rawPath)
    const child = spawn(shellBin, shellArgs, {
      cwd,
      env: childEnv,
      detached: process.platform !== 'win32',
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdoutBuf = Buffer.alloc(0)
    let stderrBuf = Buffer.alloc(0)
    const hardCap = 2 * 1024 * 1024
    let timedOut = false
    let settled = false

    const killGroup = () => {
      if (!child.pid) return
      if (process.platform === 'win32') {
        const taskkill = path.win32.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'taskkill.exe')
        try { spawnSync(taskkill, ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true, timeout: 3000 }) } catch {}
      } else {
        try { process.kill(-child.pid, 'SIGKILL') } catch {}
      }
      try { child.kill('SIGKILL') } catch {}
    }
    const onAbort = () => {
      killGroup()
      if (!settled) {
        settled = true
        clearTimeout(timer)
        reject(signal.reason ?? new Error('Aborted'))
      }
    }
    signal?.addEventListener('abort', onAbort, { once: true })
    const timer = setTimeout(() => {
      timedOut = true
      killGroup()
    }, timeoutMs)

    child.stdout?.on('data', chunk => {
      if (stdoutBuf.length < hardCap) stdoutBuf = Buffer.concat([stdoutBuf, chunk])
    })
    child.stderr?.on('data', chunk => {
      if (stderrBuf.length < hardCap) stderrBuf = Buffer.concat([stderrBuf, chunk])
    })
    child.on('error', err => {
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
      if (!settled) { settled = true; reject(err) }
    })
    child.on('close', (code, sig) => {
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
      if (settled) return
      settled = true
      resolve({
        exitCode: typeof code === 'number' ? code : (timedOut ? 124 : 1),
        signal: sig ?? null,
        timedOut,
        durationMs: Date.now() - started,
        stdout: capMiddle(stdoutBuf.toString('utf8'), MAX_STREAM_BYTES),
        stderr: capMiddle(stderrBuf.toString('utf8'), MAX_STREAM_BYTES),
      })
    })
  })
}

export function attachSweWorkspaceAuditSnapshot(workspace, config) {
  const root = fs.realpathSync(config.projectRoot)
  const runtime = config.direct?.runtime ?? {}
  const privacy = workspacePrivacy(config, { runtime, workspaceRoot: root, credentialFiles: [] })
  workspace.auditDiffSnapshot = () => collectSweWorkspaceSnapshot(root, privacy, {
    includeDiffPreview: true,
    maxDiffBytes: 14000,
  })
  return workspace
}

export function registerSweUnitFlowTools(engine, { workspace, config }) {
  const root = fs.realpathSync(config.projectRoot)
  const runtime = config.direct?.runtime ?? {}
  const privacy = workspacePrivacy(config, { runtime, workspaceRoot: root, credentialFiles: [] })
  const probeCounts = new Map()
  const unregister = []

  // 1. Paperwork tax killer for executor / result_work: 0ms host SHA-256 digest of all changed/new files
  unregister.push(engine.roleTools.registerTool({
    pluginId: 'swe-unitflow',
    registrationId: 'swe-changed-files-digest',
    toolId: 'swe_changed_files_digest',
    roles: ['executor', 'result_work'],
    effect: 'read',
    workspaceRoot: root,
    schema: {
      type: 'function',
      function: {
        name: 'swe_changed_files_digest',
        description: 'Return host-verified SHA-256 hashes, byte sizes, diffStat, and ready-to-paste artifactsTemplate for all modified and untracked public workspace files in one zero-latency call (replaces manual sha256sum commands).',
        parameters: {
          type: 'object',
          properties: {},
          additionalProperties: false,
        },
      },
    },
    authorize: async () => true,
    execute: async () => {
      const snap = collectSweWorkspaceSnapshot(root, privacy, { includeDiffPreview: false })
      return {
        ...snap,
        artifactsTemplate: (snap.changedFiles ?? [])
          .filter(f => typeof f.sha256 === 'string' && f.sha256.length === 64)
          .map(f => ({ kind: 'artifact', ref: f.path, sha256: f.sha256 })),
      }
    },
  }))

  // 2. SWE result_check weapon #1: real unified diff + untracked new file content viewer
  unregister.push(engine.roleTools.registerTool({
    pluginId: 'swe-unitflow',
    registrationId: 'swe-workspace-diff',
    toolId: 'swe_workspace_diff',
    roles: ['result_check'],
    effect: 'read',
    workspaceRoot: root,
    schema: {
      type: 'function',
      function: {
        name: 'swe_workspace_diff',
        description: 'Inspect actual git diff against HEAD (or full content of an untracked new file when filePath points to an untracked file). Read-only SWE code audit tool.',
        parameters: {
          type: 'object',
          properties: {
            filePath: { type: 'string' },
            statOnly: { type: 'boolean' },
          },
          additionalProperties: false,
        },
      },
    },
    authorize: async () => true,
    execute: async args => {
      if (args.filePath && !args.statOnly) {
        const abs = path.resolve(root, args.filePath)
        if (!pathContains(root, abs) || privacy.isPrivate(abs)) {
          return { error: 'WORKSPACE_PRIVATE_PATH_DENIED', filePath: args.filePath }
        }
        const status = parsePorcelain(root, privacy)
        const rel = path.relative(root, abs).replaceAll('\\', '/')
        const match = status.entries.find(e => e.path === rel)
        if (match?.untracked) {
          const buf = fs.readFileSync(abs)
          const text = buf.toString('utf8')
          return {
            filePath: rel,
            untrackedNewFile: true,
            sha256: sha256Buffer(buf),
            bytes: buf.byteLength,
            diff: capMiddle(`--- /dev/null\n+++ b/${rel}\n${text}`, 32000),
          }
        }
      }
      const res = runHostWorkspaceDiff(root, privacy, args, 32000)
      return { isError: res.isError, content: res.content }
    },
  }))

  // 3. SWE result_check weapon #2: confined UTF-8 file reader (modified files, siblings, schemas, tests)
  unregister.push(engine.roleTools.registerTool({
    pluginId: 'swe-unitflow',
    registrationId: 'swe-workspace-read',
    toolId: 'swe_workspace_read',
    roles: ['result_check'],
    effect: 'read',
    workspaceRoot: root,
    schema: {
      type: 'function',
      function: {
        name: 'swe_workspace_read',
        description: 'Read UTF-8 lines from any public repository file (modified code, neighboring modules, schemas, go.mod/package.json, existing tests) during SWE code review. Read-only.',
        parameters: {
          type: 'object',
          properties: {
            filePath: { type: 'string', minLength: 1 },
            offset: { type: 'integer', minimum: 1 },
            limit: { type: 'integer', minimum: 1, maximum: 600 },
          },
          required: ['filePath'],
          additionalProperties: false,
        },
      },
    },
    authorize: async () => true,
    execute: async (args, ctx) => {
      const abs = path.resolve(root, args.filePath)
      if (!pathContains(root, abs) || privacy.isPrivate(abs)) {
        return { error: 'WORKSPACE_PRIVATE_PATH_DENIED', filePath: args.filePath }
      }
      try {
        const page = workspace.readTextPage(abs, { limit: 8 * 1024 * 1024, signal: ctx.signal })
        if (page.text === undefined) return { error: 'WORKSPACE_TEXT_REQUIRED', filePath: args.filePath }
        const allLines = page.text.split('\n')
        const start = Math.max(0, (args.offset ?? 1) - 1)
        const count = Math.min(args.limit ?? 300, 600)
        const slice = allLines.slice(start, start + count)
        const numbered = slice.map((line, i) => `${start + i + 1}: ${line}`).join('\n')
        return {
          filePath: path.relative(root, abs).replaceAll('\\', '/'),
          totalLines: allLines.length,
          startLine: start + 1,
          endLine: start + slice.length,
          content: capMiddle(numbered, 32000),
        }
      } catch (err) {
        if (['ENOENT', 'EISDIR', 'ENOTDIR', 'EACCES', 'WORKSPACE_PATH_OUTSIDE_PROJECT', 'PROJECT_SYMLINK_REJECTED', 'WORKSPACE_TEXT_REQUIRED'].includes(err?.code)) {
          return { error: err.code, message: `cannot read "${args.filePath}"`, filePath: args.filePath }
        }
        throw err
      }
    },
  }))

  // 4. SWE result_check weapon #3: confined codebase regex grep
  unregister.push(engine.roleTools.registerTool({
    pluginId: 'swe-unitflow',
    registrationId: 'swe-workspace-search',
    toolId: 'swe_workspace_search',
    roles: ['result_check'],
    effect: 'read',
    workspaceRoot: root,
    schema: {
      type: 'function',
      function: {
        name: 'swe_workspace_search',
        description: 'Search public repository files with a regex pattern to verify real schema fields, callers, existing tests, and dependency declarations (go.mod/package.json). Read-only.',
        parameters: {
          type: 'object',
          properties: {
            pattern: { type: 'string', minLength: 1 },
            path: { type: 'string' },
            include: { type: 'string' },
            ignoreCase: { type: 'boolean' },
            maxResults: { type: 'integer', minimum: 1, maximum: 200 },
          },
          required: ['pattern'],
          additionalProperties: false,
        },
      },
    },
    authorize: async () => true,
    execute: async args => {
      const target = args.path ? path.resolve(root, args.path) : root
      if (!pathContains(root, target) || privacy.isPrivate(target)) {
        return { error: 'WORKSPACE_PRIVATE_PATH_DENIED', path: args.path }
      }
      const res = runConfinedGrep(root, target, privacy, args, 28000)
      return { isError: res.isError, content: res.content }
    },
  }))

  // 5. SWE result_check weapon #4: bounded, repo-immutable black-box verification probe
  unregister.push(engine.roleTools.registerTool({
    pluginId: 'swe-unitflow',
    registrationId: 'swe-blackbox-probe',
    toolId: 'swe_blackbox_probe',
    roles: ['result_check'],
    effect: 'read',
    workspaceRoot: root,
    schema: {
      type: 'function',
      function: {
        name: 'swe_blackbox_probe',
        description: 'Run a bounded black-box test or adversarial edge-case probe (e.g. existing repo regression suite or a temporary script in $SWE_PROBE_DIR) with strict workspace immutability checks. Never modifies repository files. Max 6 calls per review.',
        parameters: {
          type: 'object',
          properties: {
            command: { type: 'string', minLength: 1 },
            probeScript: { type: 'string' },
            probeFilename: { type: 'string' },
            timeoutMs: { type: 'integer', minimum: 1000, maximum: MAX_PROBE_TIMEOUT_MS },
            description: { type: 'string' },
          },
          required: ['command'],
          additionalProperties: false,
        },
      },
    },
    authorize: async () => true,
    execute: async (args, ctx) => {
      const scopeKey = ctx.directory || 'default'
      const used = probeCounts.get(scopeKey) ?? 0
      if (used >= MAX_PROBE_CALLS_PER_AUDIT) {
        return {
          error: 'SWE_PROBE_BUDGET_EXCEEDED',
          probesUsed: used,
          maxProbes: MAX_PROBE_CALLS_PER_AUDIT,
          reason: 'Black-box verification probe budget reached for this audit; render your ACCEPT or RETURN verdict now from observed diff and probe evidence.',
        }
      }
      probeCounts.set(scopeKey, used + 1)

      const probeDir = `/tmp/swe-uf-probe-${randomUUID()}`
      fs.mkdirSync(probeDir, { recursive: true, mode: 0o700 })
      const before = captureTreeIntegrity(root, privacy)
      try {
        let probePath = null
        if (typeof args.probeScript === 'string' && args.probeScript.length > 0) {
          const base = path.basename(args.probeFilename || 'probe.py')
          if (!base || base === '.' || base === '..') {
            return { error: 'INVALID_PROBE_FILENAME', probeFilename: args.probeFilename }
          }
          probePath = path.join(probeDir, base)
          fs.writeFileSync(probePath, args.probeScript, { mode: 0o600 })
        }
        const excluded = [...credentialNames(process.env, [config.direct?.apiKeyEnv].filter(Boolean))]
        const safeBaseEnv = terminalEnvironment(process.env, excluded)
        const env = {
          ...safeBaseEnv,
          SWE_PROBE_DIR: probeDir,
          ...(probePath ? { SWE_PROBE_FILE: probePath } : {}),
          PYTHONDONTWRITEBYTECODE: '1',
          GOCACHE: safeBaseEnv.GOCACHE || '/tmp/swe-uf-gocache',
          GOTMPDIR: probeDir,
          JEST_CACHE_DIR: '/tmp/swe-uf-jest',
          TMPDIR: probeDir,
        }
        const timeoutMs = Math.min(Math.max(1000, Number(args.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS)), MAX_PROBE_TIMEOUT_MS)
        const outcome = await runShellBounded(args.command, { cwd: root, env, timeoutMs, signal: ctx.signal })
        cleanupNewTopLevelCaches(root, before.cacheDirs)
        const after = captureTreeIntegrity(root, privacy)
        const treeUnchanged = before.digest === after.digest
        const mutatedFiles = []
        if (!treeUnchanged) {
          const allKeys = new Set([...before.fileHashes.keys(), ...after.fileHashes.keys()])
          for (const k of allKeys) {
            if (before.fileHashes.get(k) !== after.fileHashes.get(k)) mutatedFiles.push(k)
          }
        }
        return {
          ...outcome,
          probesUsed: used + 1,
          probesRemaining: MAX_PROBE_CALLS_PER_AUDIT - (used + 1),
          treeUnchanged,
          ...(treeUnchanged ? {} : { warning: 'WORKSPACE_MUTATED_DURING_PROBE', mutatedFiles: mutatedFiles.slice(0, 20) }),
        }
      } finally {
        try { fs.rmSync(probeDir, { recursive: true, force: true }) } catch {}
      }
    },
  }))

  return () => {
    for (const off of unregister) {
      try { off() } catch {}
    }
  }
}
