// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { pathContains } from '../platform/fs.mjs'

const MAX_SEARCH_FILE_BYTES = 2 * 1024 * 1024
const DEFAULT_SKIP_DIRS = new Set(['node_modules', '.git', '.hg', '.svn', '__pycache__', '.pytest_cache', '.next', '.nuxt', '.gocache'])

function patchError(code, message) {
  return Object.assign(new Error(`${code}: ${message}`), { code })
}

/**
 * Parse OpenCode / Codex `*** Begin Patch` ... `*** End Patch` grammar into
 * structured file operations so every target path can be validated by host
 * privacy/confinement policy before running the confined patcher.
 */
export function parseApplyPatch(patchText) {
  if (typeof patchText !== 'string' || !patchText.trim()) {
    throw patchError('PATCH_PARSE_ERROR', 'patchText must be a non-empty string')
  }
  const normalized = patchText.replace(/\r\n/g, '\n')
  const rawLines = normalized.split('\n')
  let start = rawLines.findIndex(line => line.trim() === '*** Begin Patch')
  if (start < 0) {
    throw patchError('PATCH_PARSE_ERROR', 'Patch must start with "*** Begin Patch"')
  }
  let end = -1
  for (let i = rawLines.length - 1; i > start; i--) {
    if (rawLines[i].trim() === '*** End Patch') {
      end = i
      break
    }
  }
  if (end < 0) {
    throw patchError('PATCH_PARSE_ERROR', 'Patch must end with "*** End Patch"')
  }

  const lines = rawLines.slice(start + 1, end)
  const ops = []
  let i = 0
  while (i < lines.length) {
    const line = lines[i]
    if (!line.trim()) { i++; continue }
    if (line.startsWith('*** Add File: ')) {
      const filePath = line.slice('*** Add File: '.length).trim()
      if (!filePath) throw patchError('PATCH_PARSE_ERROR', 'Empty path in "*** Add File:"')
      i++
      const added = []
      while (i < lines.length && !lines[i].startsWith('*** ')) {
        if (!lines[i].startsWith('+')) {
          throw patchError('PATCH_PARSE_ERROR', `Add File "${filePath}" expects "+"-prefixed lines, got: ${lines[i].slice(0, 60)}`)
        }
        added.push(lines[i].slice(1))
        i++
      }
      ops.push({ kind: 'add', filePath, content: added.join('\n') + (added.length ? '\n' : '') })
      continue
    }
    if (line.startsWith('*** Delete File: ')) {
      const filePath = line.slice('*** Delete File: '.length).trim()
      if (!filePath) throw patchError('PATCH_PARSE_ERROR', 'Empty path in "*** Delete File:"')
      ops.push({ kind: 'delete', filePath })
      i++
      continue
    }
    if (line.startsWith('*** Update File: ')) {
      const filePath = line.slice('*** Update File: '.length).trim()
      if (!filePath) throw patchError('PATCH_PARSE_ERROR', 'Empty path in "*** Update File:"')
      i++
      let moveTo = null
      if (i < lines.length && lines[i].startsWith('*** Move to: ')) {
        moveTo = lines[i].slice('*** Move to: '.length).trim()
        if (!moveTo) throw patchError('PATCH_PARSE_ERROR', 'Empty path in "*** Move to:"')
        i++
      }
      const hunks = []
      while (i < lines.length && !lines[i].startsWith('*** Update File: ') && !lines[i].startsWith('*** Add File: ') && !lines[i].startsWith('*** Delete File: ')) {
        if (lines[i] === '*** End of File') {
          if (hunks.length) hunks[hunks.length - 1].eof = true
          i++
          continue
        }
        if (lines[i].startsWith('@@')) {
          const header = lines[i].slice(2).trim()
          i++
          const oldLines = []
          const newLines = []
          let eof = false
          while (i < lines.length && !lines[i].startsWith('@@') && !lines[i].startsWith('*** ')) {
            const hl = lines[i]
            if (hl.startsWith(' ')) {
              oldLines.push(hl.slice(1))
              newLines.push(hl.slice(1))
            } else if (hl.startsWith('-')) {
              oldLines.push(hl.slice(1))
            } else if (hl.startsWith('+')) {
              newLines.push(hl.slice(1))
            } else if (hl === '') {
              oldLines.push('')
              newLines.push('')
            } else {
              throw patchError('PATCH_PARSE_ERROR', `Invalid hunk line in "${filePath}": ${hl.slice(0, 60)}`)
            }
            i++
          }
          if (i < lines.length && lines[i] === '*** End of File') {
            eof = true
            i++
          }
          if (!oldLines.length && !newLines.length) {
            throw patchError('PATCH_PARSE_ERROR', `Empty hunk in "${filePath}"`)
          }
          hunks.push({ header, oldLines, newLines, eof })
          continue
        }
        if (!lines[i].trim()) { i++; continue }
        throw patchError('PATCH_PARSE_ERROR', `Expected "@@" hunk header in "${filePath}", got: ${lines[i].slice(0, 60)}`)
      }
      if (!hunks.length && !moveTo) {
        throw patchError('PATCH_PARSE_ERROR', `Update File "${filePath}" has no hunks and no Move to`)
      }
      ops.push({ kind: 'update', filePath, ...(moveTo ? { moveTo } : {}), hunks })
      continue
    }
    throw patchError('PATCH_PARSE_ERROR', `Unexpected directive: ${line.slice(0, 80)}`)
  }
  if (!ops.length) {
    throw patchError('PATCH_PARSE_ERROR', 'Patch contains no file operations')
  }
  return ops
}

/**
 * Confined two-phase multi-file atomic patcher executed inside bwrap-seccomp.
 * Validates ALL operations & hunks in memory before modifying any file on disk,
 * preserves executable mode bits, refuses symlinks via O_NOFOLLOW, and writes
 * atomically via exclusive sibling + fsync + rename.
 */
export const applyPatchProgram = `
const fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto')
const raw = fs.readFileSync(0)
if (raw.length !== Number(process.argv[1]) || crypto.createHash('sha256').update(raw).digest('hex') !== process.argv[2])
  throw Error('PATCH_STDIN_MISMATCH')
const ops = JSON.parse(raw.toString('utf8'))
const noFollow = fs.constants.O_NOFOLLOW ?? 0

function eqRange(lines, start, pattern, norm) {
  if (start < 0 || start + pattern.length > lines.length) return false
  for (let k = 0; k < pattern.length; k++) {
    if (norm(lines[start + k]) !== norm(pattern[k])) return false
  }
  return true
}

function findHunk(lines, pattern, cursor, eof) {
  if (pattern.length === 0) return Math.min(cursor, lines.length)
  const norms = [s => s, s => s.trimEnd(), s => s.trim()]
  for (let tier = 0; tier < norms.length; tier++) {
    const norm = norms[tier]
    if (eof && lines.length >= pattern.length && eqRange(lines, lines.length - pattern.length, pattern, norm)) {
      return lines.length - pattern.length
    }
    for (let idx = cursor; idx <= lines.length - pattern.length; idx++) {
      if (eqRange(lines, idx, pattern, norm)) return idx
    }
    const matches = []
    for (let idx = 0; idx < cursor && idx <= lines.length - pattern.length; idx++) {
      if (eqRange(lines, idx, pattern, norm)) matches.push(idx)
    }
    if (matches.length === 1) return matches[0]
    if (matches.length > 1 && tier === 0) return matches[matches.length - 1]
  }
  return -1
}

function findAnchor(lines, header, cursor) {
  if (!header) return cursor
  for (let idx = cursor; idx < lines.length; idx++) {
    if (lines[idx].includes(header)) return idx
  }
  for (let idx = 0; idx < cursor; idx++) {
    if (lines[idx].includes(header)) return idx
  }
  return cursor
}

// Phase 1: validate & stage all updated file contents in memory before touching disk
const staged = []
const virtualFiles = new Map()

for (const op of ops) {
  if (op.kind === 'add') {
    const existing = fs.lstatSync(op.absPath, { throwIfNoEntry: false })
    if (existing && (existing.isSymbolicLink() || existing.isDirectory())) {
      process.stderr.write('PATCH_INVALID_TARGET: cannot add over symlink or directory ' + op.filePath + '\\n')
      process.exit(2)
    }
    virtualFiles.set(op.absPath, { text: op.content, mode: 0o644, existed: Boolean(existing) })
    staged.push({ kind: 'add', filePath: op.filePath, absPath: op.absPath, text: op.content, mode: 0o644, lines: op.content ? op.content.split('\\n').length - 1 : 0 })
    continue
  }
  if (op.kind === 'delete') {
    let rfd
    try { rfd = fs.openSync(op.absPath, fs.constants.O_RDONLY | noFollow) }
    catch (err) {
      process.stderr.write('PATCH_FILE_NOT_FOUND: cannot delete ' + op.filePath + ' (' + err.code + ')\\n')
      process.exit(2)
    }
    try {
      const st = fs.fstatSync(rfd)
      if (!st.isFile()) {
        process.stderr.write('PATCH_NOT_A_FILE: cannot delete non-regular file ' + op.filePath + '\\n')
        process.exit(2)
      }
    } finally { fs.closeSync(rfd) }
    virtualFiles.delete(op.absPath)
    staged.push({ kind: 'delete', filePath: op.filePath, absPath: op.absPath })
    continue
  }
  if (op.kind === 'update') {
    let original, mode = 0o644
    if (virtualFiles.has(op.absPath)) {
      const v = virtualFiles.get(op.absPath)
      original = v.text
      mode = v.mode
    } else {
      let rfd
      try { rfd = fs.openSync(op.absPath, fs.constants.O_RDONLY | noFollow) }
      catch (err) {
        process.stderr.write('PATCH_FILE_NOT_FOUND: cannot open ' + op.filePath + ' (' + err.code + ')\\n')
        process.exit(2)
      }
      try {
        const st = fs.fstatSync(rfd)
        if (!st.isFile()) {
          process.stderr.write('PATCH_NOT_A_FILE: ' + op.filePath + ' is not a regular file\\n')
          process.exit(2)
        }
        mode = (st.mode & 0o777) || 0o644
        original = fs.readFileSync(rfd, 'utf8')
      } finally { fs.closeSync(rfd) }
    }
    const hasCrlf = original.includes('\\r\\n') && !original.replace(/\\r\\n/g, '').includes('\\n')
    const normOrig = original.replace(/\\r\\n/g, '\\n')
    const hadTrailingNewline = normOrig.endsWith('\\n')
    const lines = normOrig === '' ? [] : (hadTrailingNewline ? normOrig.slice(0, -1).split('\\n') : normOrig.split('\\n'))
    const oldCount = lines.length
    let cursor = 0
    for (let hIdx = 0; hIdx < op.hunks.length; hIdx++) {
      const h = op.hunks[hIdx]
      const searchStart = h.header ? findAnchor(lines, h.header, cursor) : cursor
      let pos = findHunk(lines, h.oldLines, searchStart, Boolean(h.eof))
      if (pos < 0 && searchStart !== cursor) {
        pos = findHunk(lines, h.oldLines, cursor, Boolean(h.eof))
      }
      if (pos < 0) {
        const preview = h.oldLines.slice(0, 4).join(' | ').slice(0, 160)
        process.stderr.write('PATCH_HUNK_NOT_FOUND: file ' + op.filePath + ' hunk #' + (hIdx + 1) + ' did not match (expected: ' + preview + '); re-read surrounding lines\\n')
        process.exit(2)
      }
      lines.splice(pos, h.oldLines.length, ...h.newLines)
      cursor = pos + h.newLines.length
    }
    let updated = lines.length ? lines.join('\\n') + (hadTrailingNewline || op.hunks.length > 0 ? '\\n' : '') : ''
    if (hasCrlf) updated = updated.replace(/\\n/g, '\\r\\n')
    const destAbs = op.absMoveTo || op.absPath
    if (op.absMoveTo && op.absMoveTo !== op.absPath) {
      virtualFiles.delete(op.absPath)
    }
    virtualFiles.set(destAbs, { text: updated, mode, existed: true })
    staged.push({
      kind: op.absMoveTo ? 'move' : 'update',
      filePath: op.filePath,
      moveTo: op.moveTo || null,
      absPath: op.absPath,
      destAbs,
      text: updated,
      mode,
      oldLines: oldCount,
      newLines: lines.length,
    })
  }
}

// Phase 2: commit atomically via exclusive sibling + fsync + rename
const summary = []
for (const s of staged) {
  if (s.kind === 'delete') {
    fs.unlinkSync(s.absPath)
    summary.push('D ' + s.filePath)
    continue
  }
  const target = s.destAbs || s.absPath
  const dir = path.dirname(target)
  fs.mkdirSync(dir, { recursive: true })
  const bytes = Buffer.from(s.text, 'utf8')
  const tmp = path.join(dir, '.unitflow-' + crypto.randomUUID())
  const wfd = fs.openSync(tmp, 'wx', s.mode)
  try {
    try { fs.writeFileSync(wfd, bytes); fs.fsyncSync(wfd) } finally { fs.closeSync(wfd) }
    fs.chmodSync(tmp, s.mode)
    fs.renameSync(tmp, target)
  } finally { fs.rmSync(tmp, { force: true }) }
  if (s.kind === 'move' && s.absPath !== target) {
    fs.rmSync(s.absPath, { force: true })
    summary.push('R ' + s.filePath + ' -> ' + s.moveTo + ' (' + s.oldLines + ' -> ' + s.newLines + ' lines)')
  } else if (s.kind === 'add') {
    summary.push('A ' + s.filePath + ' (' + s.lines + ' lines)')
  } else {
    summary.push('M ' + s.filePath + ' (' + s.oldLines + ' -> ' + s.newLines + ' lines)')
  }
}
process.stdout.write(summary.join('\\n') + '\\n')
`

export function applyPatchCommand(payloadText) {
  return [
    process.execPath,
    '-e',
    applyPatchProgram,
    String(Buffer.byteLength(payloadText)),
    createHash('sha256').update(payloadText).digest('hex'),
  ]
}

function globToRegex(glob) {
  let out = '^'
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i]
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') {
          out += '(?:.*/)?'
          i += 2
        } else {
          out += '.*'
          i += 1
        }
      } else {
        out += '[^/]*'
      }
    } else if (ch === '?') {
      out += '[^/]'
    } else if (ch === '{') {
      const close = glob.indexOf('}', i + 1)
      if (close > i) {
        const alts = glob.slice(i + 1, close).split(',').map(s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
        out += `(?:${alts.join('|')})`
        i = close
      } else {
        out += '\\{'
      }
    } else if (/[.+^$()|[\]\\]/.test(ch)) {
      out += '\\' + ch
    } else {
      out += ch
    }
  }
  out += '$'
  return new RegExp(out)
}

function matchesInclude(relPosix, includeGlob) {
  if (!includeGlob) return true
  const re = globToRegex(includeGlob)
  return re.test(relPosix) || re.test(path.posix.basename(relPosix))
}

function walkPublicFiles(startDir, scopeRoot, privacy, { includeSkippedDirs = false, maxFiles = 25000 } = {}) {
  const results = []
  const stack = [startDir]
  while (stack.length && results.length < maxFiles) {
    const dir = stack.pop()
    let entries
    try { entries = fs.readdirSync(dir, { withFileTypes: true }) }
    catch { continue }
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (let i = entries.length - 1; i >= 0; i--) {
      const ent = entries[i]
      if (ent.isSymbolicLink()) continue
      const full = path.join(dir, ent.name)
      if (!pathContains(scopeRoot, full) || privacy.isPrivate(full)) continue
      if (ent.isDirectory()) {
        if (!includeSkippedDirs && DEFAULT_SKIP_DIRS.has(ent.name)) continue
        stack.push(full)
      } else if (ent.isFile()) {
        results.push(full)
      }
    }
  }
  results.sort()
  return results
}

function capText(text, maxBytes, note) {
  if (!Number.isInteger(maxBytes) || maxBytes < 1024 || Buffer.byteLength(text, 'utf8') <= maxBytes) return text
  const slice = Buffer.from(text, 'utf8').subarray(0, maxBytes).toString('utf8')
  const cut = slice.lastIndexOf('\n')
  const clean = cut > 0 ? slice.slice(0, cut) : slice
  return `${clean}\n[... truncated at ~${maxBytes} bytes; ${note} ...]`
}

export function runConfinedGrep(scopeRoot, targetDir, privacy, args, maxBytes) {
  const flags = args.ignoreCase ? 'i' : ''
  let regex
  try {
    regex = new RegExp(args.pattern, flags)
  } catch (err) {
    return { content: `GREP_INVALID_REGEX: ${err.message}`, isError: true }
  }
  const st = fs.lstatSync(targetDir, { throwIfNoEntry: false })
  if (!st || st.isSymbolicLink() || !pathContains(scopeRoot, targetDir) || privacy.isPrivate(targetDir)) {
    return { content: `GREP_TARGET_UNAVAILABLE: ${args.path ?? '.'}`, isError: true }
  }
  const includeSkipped = Boolean(args.path && args.path.includes('node_modules'))
  const files = st.isFile()
    ? [targetDir]
    : walkPublicFiles(targetDir, scopeRoot, privacy, { includeSkippedDirs: includeSkipped })
  const maxResults = Math.min(args.maxResults ?? 100, 500)
  const offset = Math.max(0, args.offset ?? 0)
  const hits = []
  let totalHits = 0
  let filesWithHits = 0
  const noFollow = fs.constants.O_NOFOLLOW ?? 0

  for (const file of files) {
    const rel = path.relative(scopeRoot, file).split(path.sep).join('/')
    if (args.include && !matchesInclude(rel, args.include)) continue
    let fd
    try {
      fd = fs.openSync(file, fs.constants.O_RDONLY | noFollow)
      const fst = fs.fstatSync(fd)
      if (!fst.isFile() || fst.size === 0 || fst.size > MAX_SEARCH_FILE_BYTES) continue
      const buf = fs.readFileSync(fd)
      if (buf.subarray(0, 4096).includes(0)) continue
      const lines = buf.toString('utf8').split('\n')
      let matchedFile = false
      for (let ln = 0; ln < lines.length; ln++) {
        if (regex.test(lines[ln])) {
          if (!matchedFile) { matchedFile = true; filesWithHits++ }
          if (totalHits >= offset && hits.length < maxResults) {
            const snippet = lines[ln].length > 300 ? lines[ln].slice(0, 300) + '...' : lines[ln]
            hits.push(`${rel}:${ln + 1}:${snippet}`)
          }
          totalHits++
        }
      }
    } catch {
      continue
    } finally {
      if (fd !== undefined) { try { fs.closeSync(fd) } catch {} }
    }
  }
  if (!hits.length) {
    return { content: totalHits ? `No matches at offset=${offset} (total=${totalHits}).` : 'No matches found.', isError: false }
  }
  const footer = totalHits > offset + hits.length
    ? `\n[Showing ${offset + 1}-${offset + hits.length} of ${totalHits} matches across ${filesWithHits} files; pass offset=${offset + hits.length} or narrow path/include for more]`
    : `\n[${totalHits} matches across ${filesWithHits} files]`
  return {
    content: capText(hits.join('\n') + footer, maxBytes, 'narrow path/include or pass offset'),
    isError: false,
  }
}

export function runConfinedGlob(scopeRoot, targetDir, privacy, args, maxBytes) {
  const st = fs.lstatSync(targetDir, { throwIfNoEntry: false })
  if (!st || st.isSymbolicLink() || !st.isDirectory() || !pathContains(scopeRoot, targetDir) || privacy.isPrivate(targetDir)) {
    return { content: `GLOB_TARGET_UNAVAILABLE: ${args.path ?? '.'}`, isError: true }
  }
  const includeSkipped = args.pattern.includes('node_modules') || Boolean(args.path && args.path.includes('node_modules'))
  const files = walkPublicFiles(targetDir, scopeRoot, privacy, { includeSkippedDirs: includeSkipped })
  const re = globToRegex(args.pattern.replace(/^\.\//, ''))
  const maxResults = Math.min(args.maxResults ?? 200, 1000)
  const matched = []
  let total = 0
  for (const file of files) {
    const relFromTarget = path.relative(targetDir, file).split(path.sep).join('/')
    const relFromScope = path.relative(scopeRoot, file).split(path.sep).join('/')
    if (re.test(relFromTarget) || (!args.pattern.includes('/') && re.test(path.posix.basename(relFromTarget)))) {
      if (matched.length < maxResults) matched.push(relFromScope)
      total++
    }
  }
  if (!matched.length) return { content: 'No files matched.', isError: false }
  const footer = total > matched.length ? `\n[Showing ${matched.length} of ${total} matching files]` : `\n[${total} matching files]`
  return {
    content: capText(matched.join('\n') + footer, maxBytes, 'narrow glob pattern or path'),
    isError: false,
  }
}

export function runHostWorkspaceStatus(scopeRoot, privacy, maxBytes) {
  const proc = spawnSync('git', ['-C', scopeRoot, '-c', 'safe.directory=*', 'status', '--porcelain=v1', '-uall'], {
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
    timeout: 15000,
  })
  if (proc.status !== 0) {
    return { content: `WORKSPACE_STATUS_UNAVAILABLE: ${(proc.stderr || proc.error?.message || 'git failed').trim()}`, isError: true }
  }
  const kept = []
  for (const line of proc.stdout.split('\n')) {
    if (!line.trim()) continue
    const code = line.slice(0, 2)
    const rawPath = line.slice(3).trim()
    const pathPart = rawPath.includes(' -> ') ? rawPath.split(' -> ').pop().trim() : rawPath
    const cleanPath = pathPart.replace(/^"|"$/g, '')
    const abs = path.resolve(scopeRoot, cleanPath)
    if (!pathContains(scopeRoot, abs) || privacy.isPrivate(abs)) continue
    kept.push(`${code} ${cleanPath}`)
  }
  if (!kept.length) return { content: 'Clean working tree (no public modifications).', isError: false }
  return {
    content: capText(kept.join('\n'), maxBytes, 'use workspace_diff on specific files'),
    isError: false,
  }
}

export function runHostWorkspaceDiff(scopeRoot, privacy, args, maxBytes) {
  const gitArgs = ['-C', scopeRoot, '-c', 'safe.directory=*', 'diff', 'HEAD']
  if (args.statOnly) gitArgs.push('--stat')
  if (args.filePath) {
    const abs = path.resolve(scopeRoot, args.filePath)
    if (!pathContains(scopeRoot, abs) || privacy.isPrivate(abs)) {
      return { content: `WORKSPACE_PRIVATE_PATH_DENIED: ${args.filePath}`, isError: true }
    }
    gitArgs.push('--', path.relative(scopeRoot, abs))
  }
  const proc = spawnSync('git', gitArgs, {
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
    timeout: 20000,
  })
  if (proc.status !== 0) {
    return { content: `WORKSPACE_DIFF_UNAVAILABLE: ${(proc.stderr || proc.error?.message || 'git diff failed').trim()}`, isError: true }
  }
  if (!proc.stdout.trim()) {
    return { content: 'No tracked diff against HEAD (use workspace_status to check untracked new files).', isError: false }
  }
  if (args.statOnly) {
    const kept = proc.stdout.split('\n').filter(line => {
      const m = line.match(/^\s*([^|\s]+)\s+\|/)
      if (!m) return true
      const abs = path.resolve(scopeRoot, m[1].trim())
      return pathContains(scopeRoot, abs) && !privacy.isPrivate(abs)
    })
    return { content: capText(kept.join('\n').trim(), maxBytes, 'specify filePath'), isError: false }
  }
  // Filter diff by file section so no private file can ever leak
  const sections = proc.stdout.split(/(?=^diff --git )/m)
  const kept = []
  for (const sec of sections) {
    if (!sec.trim()) continue
    const m = sec.match(/^diff --git a\/(.+?) b\/(.+?)$/m)
    if (m) {
      const absA = path.resolve(scopeRoot, m[1].trim())
      const absB = path.resolve(scopeRoot, m[2].trim())
      if (!pathContains(scopeRoot, absA) || !pathContains(scopeRoot, absB) || privacy.isPrivate(absA) || privacy.isPrivate(absB)) {
        continue
      }
    }
    kept.push(sec)
  }
  if (!kept.length) return { content: 'No public diff against HEAD.', isError: false }
  return {
    content: capText(kept.join(''), maxBytes, 'pass filePath or statOnly: true to inspect specific files'),
    isError: false,
  }
}
