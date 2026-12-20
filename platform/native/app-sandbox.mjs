// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawn } from 'node:child_process'
import { openNoFollow, pathContains, withinWorkspace } from '../fs.mjs'
import { terminalEnvironment } from '../terminal.mjs'

export function bookmarkFilename(mode) {
  if (mode === 'read-only') return 'read-only.bookmark'
  if (mode === 'workspace-write') return 'workspace-write.bookmark'
  throw Error('App Sandbox bookmarks support read-only and workspace-write only (cannot enforce ' + mode + ')')
}

function canonicalPath(target) {
  let current = path.resolve(target)
  const missing = []
  while (!fs.lstatSync(current, { throwIfNoEntry: false })) {
    const parent = path.dirname(current)
    if (parent === current) return path.resolve(target)
    missing.unshift(path.basename(current))
    current = parent
  }
  return path.join(fs.realpathSync(current), ...missing)
}

function isPathWithin(root, target) {
  if (process.platform === 'darwin') return withinWorkspace(root, target)
  if (pathContains(root, target, 'linux')) return true
  if (!pathContains(root, target, 'darwin')) return false
  // Folded containment matched while exact case-sensitive containment did not
  // (e.g. Work vs work). Accept only if the corresponding on-disk prefix refers
  // to the exact same dev/ino (case-insensitive APFS alias), never a distinct
  // sibling on case-sensitive APFS.
  const base = path.posix.resolve(root)
  const resolved = path.posix.resolve(target)
  const depth = base.split('/').length
  const prefix = resolved.split('/').slice(0, depth).join('/') || '/'
  const a = fs.statSync(base, { throwIfNoEntry: false, bigint: true })
  const b = fs.statSync(prefix, { throwIfNoEntry: false, bigint: true })
  return Boolean(a && b && a.dev === b.dev && a.ino === b.ino)
}

export function validateAppSandboxPolicy(policy) {
  bookmarkFilename(policy.mode)
  if (!policy.workspace) throw Error('Workspace required for App Sandbox')
  const workspaceRaw = path.resolve(policy.workspace)
  const workspaceReal = fs.realpathSync(policy.workspace)
  const overlapsWorkspace = target => [path.resolve(target), canonicalPath(target)].some(p =>
    isPathWithin(workspaceReal, p) || isPathWithin(p, workspaceReal))
  for (const root of policy.privateRoots ?? []) {
    if (overlapsWorkspace(root)) {
      throw Error('App Sandbox workspace bookmark cannot exclude nested or overlapping private path: ' + root)
    }
  }
  for (const file of [...(policy.locations ?? []), ...(policy.privateFiles ?? [])]) {
    if (overlapsWorkspace(file)) {
      throw Error('App Sandbox workspace bookmark cannot exclude private file inside workspace: ' + file)
    }
  }
  for (const readPath of policy.readPaths ?? []) {
    const resolved = path.resolve(readPath)
    const canonical = canonicalPath(readPath)
    if (!isPathWithin(workspaceReal, canonical) ||
        (!isPathWithin(workspaceReal, resolved) && !isPathWithin(workspaceRaw, resolved))) {
      throw Error('App Sandbox workspace bookmark cannot grant external readPath outside workspace: ' + readPath)
    }
  }
}

export function resolveBookmarkPath(policy) {
  if (!policy.stateDirectory) throw Error('Private bookmark directory required')
  if (isPathWithin(fs.realpathSync(policy.workspace), fs.realpathSync(policy.stateDirectory)))
    throw Error('App Sandbox workspace bookmark cannot exclude a nested private bookmark directory')
  return path.join(policy.stateDirectory, '.unitflow-bookmarks', bookmarkFilename(policy.mode))
}

async function main() {
  const [encoded, ...argv] = process.argv.slice(2)
  const policy = JSON.parse(encoded)
  validateAppSandboxPolicy(policy)
  const fd = openNoFollow(resolveBookmarkPath(policy), fs.constants.O_RDONLY)
  let child
  try {
    const st = fs.fstatSync(fd)
    if (!st.isFile() || st.nlink !== 1 || st.size < 1 || st.size > 1048576) throw Error('Invalid workspace bookmark')
    const helper = fileURLToPath(new URL('./app-sandbox-helper', import.meta.url))
    child = spawn(helper, ['--policy-json', encoded, '--', ...argv], {
      env: terminalEnvironment(process.env, policy.excluded), stdio: ['inherit', 'inherit', 'inherit', fd],
    })
  } finally { fs.closeSync(fd) }
  process.exitCode = await new Promise((resolve, reject) => {
    child.once('error', reject); child.once('close', code => resolve(code ?? 125))
  })
}

if (process.argv[1] && path.relative(process.argv[1], fileURLToPath(import.meta.url)) === '') {
  main().catch(error => { console.error('unitflow sandbox:', error.message); process.exitCode = 125 })
}
