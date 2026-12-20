// SPDX-License-Identifier: GPL-3.0-only
import { isRealPath, openNoFollow, syncDirectory, atomicRename, atomicPublishExclusive, ordinaryPath, pathContains, relativeWithin, resolveDiskCanonicalCase } from './fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { acquireFileLease as rawAcquireFileLease, isOwnerRecordLive } from './lease.mjs'
import { GraphError, canonical, copy, digest, validateDocument } from 'unitflow-core/graph'

const pendingFileLeaseReleases = new Map()

function pendingLeaseKey(lockPath) {
  const resolved = path.resolve(lockPath)
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved
}

function isLockPathUnderScope(lockPath, scopeDir) {
  const normScope = pendingLeaseKey(scopeDir)
  const normLock = pendingLeaseKey(lockPath)
  if (normLock === normScope) return true
  const prefix = normScope.endsWith(path.sep) ? normScope : normScope + path.sep
  return normLock.startsWith(prefix)
}

export function drainPendingFileLease(lockPath) {
  const key = pendingLeaseKey(lockPath)
  const pending = pendingFileLeaseReleases.get(key)
  if (!pending || pending.size === 0) return
  let firstError = null
  for (const entry of [...pending]) {
    try {
      entry.flush()
      pending.delete(entry)
    } catch (error) {
      if (error?.code === 'LOCK_OWNERSHIP_CHANGED') {
        pending.delete(entry)
      }
      firstError ??= error
    }
  }
  if (pending.size === 0) pendingFileLeaseReleases.delete(key)
  if (firstError) throw firstError
}

export function hasPendingFileLeases(scopeDir = null) {
  if (pendingFileLeaseReleases.size === 0) return false
  if (!scopeDir) return true
  for (const set of pendingFileLeaseReleases.values()) {
    for (const entry of set) {
      if (isLockPathUnderScope(entry.lockPath, scopeDir)) return true
    }
  }
  return false
}

export function flushPendingFileLeases(scopeDir = null) {
  const errors = []
  for (const [key, set] of [...pendingFileLeaseReleases.entries()]) {
    for (const entry of [...set]) {
      if (scopeDir && !isLockPathUnderScope(entry.lockPath, scopeDir)) continue
      try {
        entry.flush()
        set.delete(entry)
      } catch (error) {
        if (error?.code === 'LOCK_OWNERSHIP_CHANGED') {
          set.delete(entry)
        }
        errors.push(error)
      }
    }
    if (set.size === 0) pendingFileLeaseReleases.delete(key)
  }
  if (errors.length === 1) throw errors[0]
  if (errors.length > 1) {
    throw new AggregateError(errors, errors.map(e => e?.message ?? String(e)).join('; '))
  }
}

export function acquireFileLease(lockPath, options) {
  drainPendingFileLease(lockPath)
  const rawLease = rawAcquireFileLease(lockPath, options)
  const key = pendingLeaseKey(lockPath)
  const resolvedLockPath = path.resolve(lockPath)
  let deferredBeforeRelease = null
  let released = false

  const addPending = () => {
    let set = pendingFileLeaseReleases.get(key)
    if (!set) {
      set = new Set()
      pendingFileLeaseReleases.set(key, set)
    }
    set.add(entry)
    return set
  }
  const removePending = () => {
    const set = pendingFileLeaseReleases.get(key)
    if (!set) return
    set.delete(entry)
    if (set.size === 0) pendingFileLeaseReleases.delete(key)
  }

  const entry = {
    lockPath: resolvedLockPath,
    flush() {
      if (released) return
      if (deferredBeforeRelease) {
        try {
          rawLease.check()
        } catch (checkError) {
          if (checkError?.code === 'LOCK_OWNERSHIP_CHANGED') {
            deferredBeforeRelease = null
            released = true
            try { rawLease.release() } catch {}
          }
          throw checkError
        }
        deferredBeforeRelease()
        deferredBeforeRelease = null
      }
      rawLease.release()
      released = true
    },
  }

  return {
    backend: rawLease.backend,
    check() {
      return rawLease.check()
    },
    deferRelease(beforeReleaseFn) {
      if (typeof beforeReleaseFn === 'function') {
        deferredBeforeRelease = beforeReleaseFn
      }
      addPending()
    },
    release() {
      if (released) return
      if (deferredBeforeRelease) {
        // Keep rawLease HELD while an unfinished even-epoch completion is attached
        // so concurrent readers observe a live writer (BUSY) rather than a stranded
        // odd epoch, and next op / close() finishes the even epoch before releasing.
        addPending()
        return
      }
      addPending()
      try {
        rawLease.release()
        released = true
        removePending()
      } catch (error) {
        if (error?.code === 'LOCK_OWNERSHIP_CHANGED') {
          released = true
          removePending()
        }
        throw error
      }
    },
  }
}

export const BLOBS_TX_EPOCH_FILE = '.blobs-tx.epoch'
export const BLOBS_TX_PIN_DIR_RE = /^\.blobs-tx-pins-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
export const WORKFLOW_FORMAT_FILE = '.workflow-format-v1'

const DEFAULT_RESERVED_LEDGER_FILES = new Set([
  'dynamic-context.json',
  'task-graph.json',
  'transaction-graph.json',
])
const LEDGER_MANIFEST_FILE = '.workflow-ledgers.json'
const RESERVED_STORAGE_ROOTS = new Set([
  'media-pins',
  'recovery',
  'backups',
  '.workflow-init-v1',
  '.workflow-ledgers.json',
  '.unitflow-ledger',
  '.unitflow-bookmarks',
  '.unitflow-windows-grants',
  '.unitflow-launcher-cache',
  '.blobs-tx.lock',
  BLOBS_TX_EPOCH_FILE,
])
const RESERVED_STORAGE_FILES = new Set([
  '.workflow-storage-v1',
  WORKFLOW_FORMAT_FILE,
  '.workflow-file-release-pending',
  '.private-empty',
])
const RESERVED_LEDGER_FILE_EXACT = new Set([
  'workflow.sqlite',
  'flow-journal.sqlite',
  'recovery',
  'media-pins',
  'backups',
  '.blobs-tx.lock',
  BLOBS_TX_EPOCH_FILE,
  '.workflow-ledgers.json',
  '.empty-mask',
  '.workflow-storage-v1',
  WORKFLOW_FORMAT_FILE,
  '.workflow-init-v1',
  '.workflow-file-release-pending',
  '.private-empty',
  '.unitflow-ledger',
  '.unitflow-bookmarks',
  '.unitflow-windows-grants',
  '.unitflow-launcher-cache',
])
const reservedLedgerFilesByDir = new Map()
const reservedLedgerFilesByDirId = new Map()

export function isReservedPhysicalStorageKey(rawKey, platform = process.platform) {
  if (typeof rawKey !== 'string') return false
  const normalized = platform === 'win32' ? rawKey.replaceAll('\\', '/') : rawKey
  const norm = normalized.replace(/^\/+|\/+$/g, '')
  if (!norm) return false
  const parts = norm.split('/')
  const first = parts[0].toLowerCase()
  if (
    RESERVED_STORAGE_ROOTS.has(first)
    || first.startsWith('.blobs-tx.lock')
    || BLOBS_TX_PIN_DIR_RE.test(first)
    || first.startsWith(BLOBS_TX_EPOCH_FILE)
    || first.startsWith('.workflow-ledgers.json')
    || first.startsWith(WORKFLOW_FORMAT_FILE)
    || first.startsWith('.unitflow-probe-')
    || first.startsWith('.unitflow-launcher-cache-')
    || first.startsWith('.unitflow-windows-launcher')
    || first.startsWith('.unitflow-windows-grants')
  ) {
    return true
  }
  if (
    RESERVED_STORAGE_FILES.has(first)
    || first.startsWith('.private-empty')
    || first.startsWith('.workflow-open.lock')
    || first.startsWith('.workflow-backup')
    || first.startsWith('.direct-execution.lock')
    || first.startsWith('.transaction-graph.lock')
    || /^\.transaction-graph-.*\.tmp$/.test(first)
    || /^\.workflow(?:-.*)?\.lease(?:\.|$)/.test(first)
    || first.startsWith('.restore-')
    || first.startsWith('.backup.lock')
    || first.startsWith('damaged-graph-')
    || first.startsWith('.damaged-graph-')
  ) {
    return true
  }
  for (const rawPart of parts) {
    const part = rawPart.toLowerCase()
    if (part.includes('.sqlite')) return true
    if (/^\.(?:tmp-|convert-.*\.tmp$|manifest-|snapshot-|pending-|backup\.lock|exclusive-publish)/.test(part)) return true
  }
  return false
}

export function isReservedLedgerFileName(fileName, platform = process.platform) {
  if (typeof fileName !== 'string') return false
  if (fileName.includes('/') || fileName.includes('\\') || fileName.includes('..') || fileName.includes('\0')) {
    return true
  }
  const trimmed = fileName.trim()
  const lower = trimmed.toLowerCase()
  if (!lower) return false
  if (RESERVED_LEDGER_FILE_EXACT.has(lower)) return true
  if (isReservedPhysicalStorageKey(trimmed, platform)) return true
  if (lower.includes('.sqlite') || /\.sqlite3?(?:-(?:wal|shm|journal))?$/i.test(lower)) return true
  if (lower.endsWith('.lock') || lower.includes('.lock.')) return true
  if (lower.startsWith('.empty-mask')) return true
  return false
}

function flipPathSegmentCase(name) {
  let out = ''
  let changed = false
  for (let i = 0; i < name.length; i++) {
    const ch = name[i]
    const code = ch.charCodeAt(0)
    if (code >= 65 && code <= 90) {
      out += String.fromCharCode(code + 32)
      changed = true
    } else if (code >= 97 && code <= 122) {
      out += String.fromCharCode(code - 32)
      changed = true
    } else {
      out += ch
    }
  }
  return changed ? out : null
}

function asciiLower(name) {
  let out = ''
  let changed = false
  for (let i = 0; i < name.length; i++) {
    const code = name.charCodeAt(i)
    if (code >= 65 && code <= 90) {
      out += String.fromCharCode(code + 32)
      changed = true
    } else {
      out += name[i]
    }
  }
  return changed ? out : name
}

function asciiUpper(name) {
  let out = ''
  let changed = false
  for (let i = 0; i < name.length; i++) {
    const code = name.charCodeAt(i)
    if (code >= 97 && code <= 122) {
      out += String.fromCharCode(code - 32)
      changed = true
    } else {
      out += name[i]
    }
  }
  return changed ? out : name
}

function simpleUnicodeLower(name) {
  let out = ''
  let changed = false
  for (const ch of name) {
    const mapped = ch.toLowerCase()
    if (mapped.length === ch.length && mapped !== ch) {
      out += mapped
      changed = true
    } else {
      out += ch
    }
  }
  return changed ? out : name
}

function simpleUnicodeUpper(name) {
  let out = ''
  let changed = false
  for (const ch of name) {
    const mapped = ch.toUpperCase()
    if (mapped.length === ch.length && mapped !== ch) {
      out += mapped
      changed = true
    } else {
      out += ch
    }
  }
  return changed ? out : name
}

function isWin32UnreachableUnc(target, error) {
  return process.platform === 'win32'
    && (error?.code === 'UNKNOWN' || error?.code === 'ETIMEDOUT' || error?.code === 'EHOSTUNREACH' || error?.code === 'ENETUNREACH' || error?.code === 'ECONNREFUSED')
    && typeof target === 'string' && /^\\\\/.test(target)
}

function lstatProbe(target, bigint = true) {
  try {
    return fs.lstatSync(target, bigint ? { throwIfNoEntry: false, bigint: true } : { throwIfNoEntry: false })
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR' || isWin32UnreachableUnc(target, error)) return undefined
    throw error
  }
}

function readdirProbe(dirPath, probeCache = null) {
  if (probeCache) {
    const key = 'rd:' + dirPath
    if (probeCache.has(key)) return probeCache.get(key)
    let res
    try {
      res = fs.readdirSync(dirPath)
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR' || isWin32UnreachableUnc(dirPath, error)) {
        res = null
      } else {
        throw error
      }
    }
    probeCache.set(key, res)
    return res
  }
  try {
    return fs.readdirSync(dirPath)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR' || isWin32UnreachableUnc(dirPath, error)) return null
    throw error
  }
}

function probeWin32ParentCaseSensitivity(parentDir, seg, pathApi, probeRealMissingFlip, defaultCaseSensitive = false, probeCache = null) {
  const exactCacheKey = probeCache ? `cs:${probeRealMissingFlip ? 1 : 0}:${defaultCaseSensitive ? 1 : 0}:${parentDir}\0${seg}` : null
  const ciCacheKey = probeCache ? `csci:${probeRealMissingFlip ? 1 : 0}:${defaultCaseSensitive ? 1 : 0}:${parentDir}\0${seg.toLowerCase()}` : null
  if (probeCache) {
    if (probeCache.has(exactCacheKey)) return probeCache.get(exactCacheKey)
    if (probeCache.has(ciCacheKey)) return probeCache.get(ciCacheKey)
  }
  const cacheAndReturn = result => {
    if (probeCache) {
      probeCache.set(exactCacheKey, result)
      if (!result.caseSensitive) probeCache.set(ciCacheKey, result)
    }
    return result
  }
  let entries = readdirProbe(parentDir, probeCache)
  if (!entries && pathApi === path.win32 && /^[a-z]:\\/.test(parentDir)) {
    entries = readdirProbe(parentDir[0].toUpperCase() + parentDir.slice(1), probeCache)
  }
  let diskSeg = seg
  if (entries) {
    const seen = new Map()
    const segLower = seg.toLowerCase()
    const matches = []
    for (const name of entries) {
      if (typeof name !== 'string') continue
      const folded = name.toLowerCase()
      const prev = seen.get(folded)
      if (prev !== undefined && prev !== name) {
        return cacheAndReturn({ caseSensitive: true, diskSeg: seg })
      }
      seen.set(folded, name)
      if (folded === segLower) matches.push(name)
    }
    if (matches.length === 1) {
      diskSeg = matches[0]
    }
  }
  const full = pathApi.join(parentDir, seg)
  const st = lstatProbe(full, true)
  const altNames = []
  const addAlt = name => {
    if (typeof name === 'string' && name && name !== seg && !altNames.includes(name)) altNames.push(name)
  }
  addAlt(flipPathSegmentCase(seg))
  addAlt(asciiLower(seg))
  addAlt(asciiUpper(seg))
  if (altNames.length === 0) {
    // Only fall back to 1:1 non-expanding Unicode case flips (never ß -> SS!)
    // when a segment has no ASCII cased letters (e.g. 'É' <-> 'é').
    addAlt(simpleUnicodeLower(seg))
    addAlt(simpleUnicodeUpper(seg))
  }
  if (seg.length > 0) {
    const cap = asciiUpper(seg[0]) + asciiLower(seg.slice(1))
    addAlt(cap)
  }
  if (diskSeg !== seg) addAlt(diskSeg)

  if (!st) {
    if (!probeRealMissingFlip) return cacheAndReturn({ caseSensitive: false, diskSeg })
    for (const alt of altNames) {
      const stAlt = lstatProbe(pathApi.join(parentDir, alt), true)
      if (stAlt) return cacheAndReturn({ caseSensitive: true, diskSeg: seg })
    }
    if (entries) {
      for (const sample of entries) {
        if (typeof sample !== 'string' || !sample) continue
        const flippedSample = flipPathSegmentCase(sample)
        if (!flippedSample || flippedSample === sample) continue
        const stSample = lstatProbe(pathApi.join(parentDir, sample), true)
        if (!stSample) continue
        const stSampleAlt = lstatProbe(pathApi.join(parentDir, flippedSample), true)
        if (!stSampleAlt || stSample.dev !== stSampleAlt.dev || stSample.ino !== stSampleAlt.ino) {
          return cacheAndReturn({ caseSensitive: true, diskSeg: seg })
        }
        return cacheAndReturn({ caseSensitive: false, diskSeg })
      }
    }
    return cacheAndReturn({ caseSensitive: defaultCaseSensitive, diskSeg })
  }

  let sawSameInodeAlt = false
  for (const alt of altNames) {
    const stAlt = lstatProbe(pathApi.join(parentDir, alt), true)
    if (stAlt) {
      if (st.dev !== stAlt.dev || st.ino !== stAlt.ino) {
        return cacheAndReturn({ caseSensitive: true, diskSeg: seg })
      }
      sawSameInodeAlt = true
    }
  }
  if (probeRealMissingFlip && altNames.length > 0 && !sawSameInodeAlt) {
    return cacheAndReturn({ caseSensitive: true, diskSeg: seg })
  }
  return cacheAndReturn({ caseSensitive: false, diskSeg })
}

function probeWin32LockedSegments(inputPath, useWin32, resolvedSegments, probeCache = null) {
  const locked = new Array(resolvedSegments.length).fill(false)
  const fsApi = useWin32 ? path.win32 : path.posix
  const fsResolved = useWin32
    ? ordinaryPath(path.win32.resolve(ordinaryPath(inputPath, 'win32')), 'win32')
    : path.posix.resolve(inputPath)
  let fsRoot = fsApi.parse(fsResolved).root
  const probeRealMissingFlip = process.platform === 'win32' || useWin32
  const isDirCached = dirTarget => {
    if (!dirTarget) return false
    if (probeCache) {
      const k = 'isdir:' + dirTarget
      if (probeCache.has(k)) return probeCache.get(k)
      const val = Boolean(lstatProbe(dirTarget, false)?.isDirectory())
      probeCache.set(k, val)
      return val
    }
    return Boolean(lstatProbe(dirTarget, false)?.isDirectory())
  }
  if (useWin32 && /^[a-z]:\\$/.test(fsRoot)) {
    const upperRoot = fsRoot[0].toUpperCase() + fsRoot.slice(1)
    if (isDirCached(upperRoot)) {
      fsRoot = upperRoot
    }
  }
  let fsCursor = fsRoot
  let parentExists = isDirCached(fsCursor)
  for (let i = 0; i < resolvedSegments.length; i++) {
    const seg = resolvedSegments[i]
    if (!parentExists) break
    const { caseSensitive, diskSeg } = probeWin32ParentCaseSensitivity(fsCursor, seg, fsApi, probeRealMissingFlip, false, probeCache)
    locked[i] = caseSensitive
    const nextSeg = caseSensitive ? seg : diskSeg
    fsCursor = fsApi.join(fsCursor, nextSeg)
    parentExists = isDirCached(fsCursor)
  }
  return locked
}

function probeDarwinSegmentUnicodeNormalizing(parentDir, seg) {
  const nfc = seg.normalize('NFC')
  const nfd = seg.normalize('NFD')
  if (nfc === nfd) return false
  const entries = readdirProbe(parentDir)
  if (entries) {
    const seenNfc = new Map()
    for (const name of entries) {
      if (typeof name !== 'string') continue
      const foldedNfc = name.normalize('NFC')
      const prev = seenNfc.get(foldedNfc)
      if (prev !== undefined && prev !== name) {
        return false
      }
      seenNfc.set(foldedNfc, name)
    }
  }
  const stNfc = lstatProbe(path.posix.join(parentDir, nfc), true)
  const stNfd = lstatProbe(path.posix.join(parentDir, nfd), true)
  if (stNfc && stNfd) {
    return stNfc.dev === stNfd.dev && stNfc.ino === stNfd.ino
  }
  if (stNfc || stNfd) {
    return false
  }
  if (entries) {
    for (const sample of entries) {
      if (typeof sample !== 'string') continue
      const sNfc = sample.normalize('NFC')
      const sNfd = sample.normalize('NFD')
      if (sNfc === sNfd) continue
      const a = lstatProbe(path.posix.join(parentDir, sNfc), true)
      const b = lstatProbe(path.posix.join(parentDir, sNfd), true)
      if (a && b) return a.dev === b.dev && a.ino === b.ino
      if (a || b) return false
    }
  }
  return process.platform === 'darwin'
}

function darwinPathKey(dir) {
  const resolved = path.posix.resolve(dir)
  const parsed = path.posix.parse(resolved)
  if (!parsed.root) return resolved
  const rest = resolved.slice(parsed.root.length)
  const segments = rest.split('/').filter(Boolean)
  if (segments.length === 0) return resolved
  let fsCursor = parsed.root
  let parentExists = Boolean(lstatProbe(fsCursor, false)?.isDirectory())
  let prevKeepCase = process.platform !== 'darwin'
  const outSegments = []
  for (const seg of segments) {
    let keepCase = prevKeepCase
    let normalizedSeg = seg
    let unicodeNormalizing = false
    if (parentExists) {
      if (seg.normalize('NFC') !== seg.normalize('NFD') && probeDarwinSegmentUnicodeNormalizing(fsCursor, seg)) {
        normalizedSeg = seg.normalize('NFC')
        unicodeNormalizing = true
      }
      const { caseSensitive, diskSeg } = probeWin32ParentCaseSensitivity(
        fsCursor,
        normalizedSeg,
        path.posix,
        true,
        prevKeepCase,
      )
      keepCase = caseSensitive
      prevKeepCase = keepCase
      const exactNext = path.posix.join(fsCursor, seg)
      const diskNext = path.posix.join(fsCursor, diskSeg)
      const normNext = path.posix.join(fsCursor, normalizedSeg)
      const nextCursor = lstatProbe(exactNext, false)
        ? exactNext
        : (lstatProbe(diskNext, false) ? diskNext : (lstatProbe(normNext, false) ? normNext : exactNext))
      fsCursor = nextCursor
      parentExists = Boolean(lstatProbe(fsCursor, false)?.isDirectory())
    } else if (process.platform === 'darwin') {
      normalizedSeg = seg.normalize('NFC')
      unicodeNormalizing = true
    }
    let outSeg = normalizedSeg
    if (!keepCase) outSeg = outSeg.toLowerCase()
    if (unicodeNormalizing) outSeg = outSeg.normalize('NFC')
    outSegments.push(outSeg)
  }
  return parsed.root + outSegments.join('/')
}

export function expandDarwinVerifiedPathSpellings(inputPath) {
  if (typeof inputPath !== 'string' || !inputPath) return []
  const resolved = path.posix.resolve(inputPath)
  const out = []
  const seen = new Set()
  const add = value => {
    if (typeof value === 'string' && value && !seen.has(value)) {
      seen.add(value)
      out.push(value)
    }
  }
  add(inputPath)
  add(resolved)
  const baseSt = lstatProbe(resolved, true)
  if (!baseSt || baseSt.isSymbolicLink()) return out
  const parsed = path.posix.parse(resolved)
  const rest = parsed.root ? resolved.slice(parsed.root.length) : resolved
  const segments = rest.split('/').filter(Boolean)
  if (segments.length === 0) return out
  const segVariants = []
  let fsCursor = parsed.root
  for (const seg of segments) {
    const exactFull = path.posix.join(fsCursor, seg)
    const stSeg = lstatProbe(exactFull, true)
    const variants = [seg]
    if (stSeg && !stSeg.isSymbolicLink()) {
      const candidates = new Set([
        seg,
        seg.normalize('NFC'),
        seg.normalize('NFD'),
        seg.toLowerCase(),
        seg.toUpperCase(),
        seg.normalize('NFC').toLowerCase(),
        seg.normalize('NFD').toLowerCase(),
        seg.normalize('NFC').toUpperCase(),
        seg.normalize('NFD').toUpperCase(),
      ])
      if (seg.length > 0) {
        candidates.add(asciiUpper(seg[0]) + asciiLower(seg.slice(1)))
        const nfc = seg.normalize('NFC')
        const nfd = seg.normalize('NFD')
        candidates.add(asciiUpper(nfc[0]) + asciiLower(nfc.slice(1)))
        candidates.add(asciiUpper(nfd[0]) + asciiLower(nfd.slice(1)))
      }
      const entries = readdirProbe(fsCursor)
      if (entries) {
        const folded = seg.normalize('NFC').toLowerCase()
        for (const name of entries) {
          if (typeof name === 'string' && name.normalize('NFC').toLowerCase() === folded) {
            candidates.add(name)
            candidates.add(name.normalize('NFC'))
            candidates.add(name.normalize('NFD'))
          }
        }
      }
      for (const cand of candidates) {
        if (!cand || cand === seg) continue
        const stCand = lstatProbe(path.posix.join(fsCursor, cand), true)
        if (stCand && !stCand.isSymbolicLink() && stCand.dev === stSeg.dev && stCand.ino === stSeg.ino) {
          variants.push(cand)
        }
      }
    }
    segVariants.push(variants)
    fsCursor = exactFull
  }
  const MAX_DARWIN_SPELLINGS = 64
  const addVerified = candidate => {
    if (out.length >= MAX_DARWIN_SPELLINGS || seen.has(candidate)) return
    const stCand = lstatProbe(candidate, true)
    if (stCand && !stCand.isSymbolicLink() && stCand.dev === baseSt.dev && stCand.ino === baseSt.ino) {
      add(candidate)
    }
  }
  // Combine deep tail variants and single-segment variants, verifying (dev, ino) equality on each.
  let tailStart = segments.length
  let prod = 1
  for (let i = segments.length - 1; i >= 0; i--) {
    if (prod * segVariants[i].length > MAX_DARWIN_SPELLINGS) break
    prod *= segVariants[i].length
    tailStart = i
  }
  let tails = ['']
  for (let i = tailStart; i < segments.length; i++) {
    const next = []
    for (const prefix of tails) {
      for (const v of segVariants[i]) {
        next.push(prefix ? `${prefix}/${v}` : v)
      }
    }
    tails = next
  }
  const fixedPrefix = tailStart > 0 ? parsed.root + segments.slice(0, tailStart).join('/') : parsed.root
  for (const tail of tails) {
    const cand = tailStart > 0 ? `${fixedPrefix}/${tail}` : `${parsed.root}${tail}`
    addVerified(cand)
  }
  for (let i = 0; i < tailStart && out.length < MAX_DARWIN_SPELLINGS; i++) {
    for (const v of segVariants[i]) {
      const copySegs = segments.slice()
      copySegs[i] = v
      addVerified(parsed.root + copySegs.join('/'))
    }
  }
  return out
}

export function storePathKey(dir, platform = process.platform, probeCache = null) {
  if (platform === 'darwin') return darwinPathKey(dir)
  if (platform !== 'win32') return path.posix.resolve(dir)
  if (probeCache) {
    const cacheKey = 'spk:' + dir
    if (probeCache.has(cacheKey)) return probeCache.get(cacheKey)
  }
  const usePosixInput = typeof dir === 'string' && dir.startsWith('/')
  const ord = ordinaryPath(dir, 'win32')
  const resolved = ordinaryPath(path.win32.resolve(ord), 'win32')
  const parsed = path.win32.parse(resolved)
  let result
  if (!parsed.root) {
    result = resolved.toLowerCase()
  } else {
    const rest = resolved.slice(parsed.root.length)
    const segments = rest.split('\\').filter(Boolean)
    if (segments.length === 0) {
      result = resolved.toLowerCase()
    } else {
      const locked = probeWin32LockedSegments(dir, !usePosixInput, segments, probeCache)
      const outSegments = segments.map((seg, i) => (locked[i] ? seg : seg.toLowerCase()))
      result = parsed.root.toLowerCase() + outSegments.join('\\')
    }
  }
  if (probeCache) probeCache.set('spk:' + dir, result)
  return result
}

export function expandWindowsPathSpellings(inputPath, platform = process.platform, probeCache = null) {
  if (typeof inputPath !== 'string' || !inputPath) return []
  if (platform === 'win32' && probeCache) {
    const cacheKey = 'ewps:' + inputPath
    if (probeCache.has(cacheKey)) return probeCache.get(cacheKey).slice()
  }
  const base = resolveDiskCanonicalCase(inputPath, platform, probeCache)
  if (platform !== 'win32') return base

  const useWin32 = !inputPath.startsWith('/')
  const pathApi = useWin32 ? path.win32 : path.posix
  const sep = pathApi.sep
  const normalize = value => (useWin32 ? ordinaryPath(value, 'win32') : value)
  const ordinary = normalize(inputPath)
  const resolved = normalize(pathApi.resolve(ordinary))
  const parsedRoot = pathApi.parse(resolved).root

  const splitSegments = p => {
    const parsed = pathApi.parse(p)
    if (!parsed.root) return null
    const rest = p.slice(parsed.root.length)
    return {
      root: parsed.root,
      segments: rest.split(useWin32 ? /[\\/]+/ : '/').filter(Boolean),
    }
  }

  const baseParsed = parsedRoot ? splitSegments(resolved) : null
  const segCount = baseParsed?.segments.length ?? 0
  const locked = segCount > 0
    ? probeWin32LockedSegments(inputPath, useWin32, baseParsed.segments, probeCache)
    : []
  const hasLocked = locked.some(Boolean)
  const matchesLockedSegments = value => {
    if (!hasLocked) return true
    const sp = splitSegments(normalize(value))
    if (!sp || sp.segments.length !== segCount) return false
    for (let i = 0; i < segCount; i++) {
      if (locked[i] && sp.segments[i] !== baseParsed.segments[i]) return false
    }
    return true
  }

  const MAX_SPELLINGS = 128
  const candidates = []
  const seen = new Set()
  const add = value => {
    if (typeof value !== 'string' || !value || seen.has(value) || candidates.length >= MAX_SPELLINGS) return
    if (!matchesLockedSegments(value)) return
    seen.add(value)
    candidates.push(value)
  }
  const addWithDriveVariants = value => {
    add(value)
    if (useWin32 && /^[a-zA-Z]:\\/.test(value)) {
      add(value[0].toUpperCase() + value.slice(1))
      add(value[0].toLowerCase() + value.slice(1))
    }
  }

  for (const item of base) addWithDriveVariants(item)
  addWithDriveVariants(resolved)

  if (!parsedRoot || !baseParsed || segCount === 0) {
    addWithDriveVariants(resolved.toLowerCase())
    addWithDriveVariants(resolved.toUpperCase())
    return candidates
  }

  const lowerSegs = baseParsed.segments.map((seg, i) => (locked[i] ? seg : seg.toLowerCase()))
  const upperSegs = baseParsed.segments.map((seg, i) => (locked[i] ? seg : seg.toUpperCase()))
  addWithDriveVariants(parsedRoot.toLowerCase() + lowerSegs.join(sep))
  addWithDriveVariants(parsedRoot.toUpperCase() + upperSegs.join(sep))
  addWithDriveVariants(parsedRoot + lowerSegs.join(sep))
  addWithDriveVariants(parsedRoot + upperSegs.join(sep))

  const segOptionSets = Array.from({ length: segCount }, () => [])
  const addSegOpt = (idx, value) => {
    if (typeof value === 'string' && value && !segOptionSets[idx].includes(value)) {
      segOptionSets[idx].push(value)
    }
  }

  const matchingSplittings = [baseParsed]
  for (const item of base) {
    if (!matchesLockedSegments(item)) continue
    const sp = splitSegments(normalize(item))
    if (sp && sp.segments.length === segCount) matchingSplittings.push(sp)
  }
  for (let i = 0; i < segCount; i++) {
    if (locked[i]) {
      addSegOpt(i, baseParsed.segments[i])
      continue
    }
    for (const sp of matchingSplittings) {
      const seg = sp.segments[i]
      addSegOpt(i, seg)
      addSegOpt(i, seg.toLowerCase())
      addSegOpt(i, seg.toUpperCase())
    }
  }

  const rootVariants = useWin32 && /^[a-zA-Z]:\\$/.test(parsedRoot)
    ? [parsedRoot[0].toUpperCase() + parsedRoot.slice(1), parsedRoot[0].toLowerCase() + parsedRoot.slice(1)]
    : [parsedRoot]

  // Determine deepest suffix whose full Cartesian product fits within a tight budget.
  let tailStart = segCount
  let product = 1
  for (let i = segCount - 1; i >= 0; i--) {
    const nextProd = product * segOptionSets[i].length
    if (nextProd > 64) break
    product = nextProd
    tailStart = i
  }

  const buildTailCombos = startIdx => {
    let combos = ['']
    for (let i = startIdx; i < segCount; i++) {
      const next = []
      for (const prefix of combos) {
        for (const opt of segOptionSets[i]) {
          next.push(prefix ? prefix + sep + opt : opt)
        }
      }
      combos = next
    }
    return combos
  }

  const tailCombos = buildTailCombos(tailStart)
  if (tailStart === 0) {
    for (const root of rootVariants) {
      for (const tail of tailCombos) {
        add(root + tail)
      }
    }
  } else {
    const prefixVariants = []
    const addPrefix = value => {
      if (value && !prefixVariants.includes(value)) prefixVariants.push(value)
    }
    for (const sp of matchingSplittings) {
      const rawPrefixSegs = sp.segments.slice(0, tailStart).map((seg, i) => (locked[i] ? baseParsed.segments[i] : seg))
      const lowerPrefixSegs = rawPrefixSegs.map((seg, i) => (locked[i] ? seg : seg.toLowerCase()))
      const upperPrefixSegs = rawPrefixSegs.map((seg, i) => (locked[i] ? seg : seg.toUpperCase()))
      for (const root of rootVariants) {
        addPrefix(root + rawPrefixSegs.join(sep))
        addPrefix(root + lowerPrefixSegs.join(sep))
        addPrefix(root + upperPrefixSegs.join(sep))
      }
    }
    for (const pref of prefixVariants) {
      for (const tail of tailCombos) {
        add(tail ? pref + sep + tail : pref)
        if (candidates.length >= MAX_SPELLINGS) break
      }
      if (candidates.length >= MAX_SPELLINGS) break
    }
    // Single-segment flips across prefix segments on base splittings.
    for (const sp of matchingSplittings) {
      for (let i = 0; i < tailStart && candidates.length < MAX_SPELLINGS; i++) {
        for (const opt of segOptionSets[i]) {
          const copySegs = sp.segments.slice()
          copySegs[i] = opt
          addWithDriveVariants(sp.root + copySegs.join(sep))
        }
      }
    }
  }
  if (probeCache) probeCache.set('ewps:' + inputPath, candidates.slice())
  return candidates
}

export function windowsRootDirSpellingPairs(root, directory, platform = process.platform, probeCache = null) {
  if (platform !== 'win32') return [[root, directory]]
  const cache = probeCache ?? new Map()
  const rootSpellings = expandWindowsPathSpellings(root, 'win32', cache)
  const dirSpellings = expandWindowsPathSpellings(directory, 'win32', cache)
  const useWin32 = !root.startsWith('/')
  const ordRoot = useWin32 ? ordinaryPath(root, 'win32') : root
  const ordRootLower = ordRoot.toLowerCase()
  const ordRootKey = storePathKey(root, 'win32', cache)
  const rootSpellingSet = new Set(rootSpellings)
  const matchedDerivedRoots = new Map()
  for (const d of dirSpellings) {
    if (d.length > ordRoot.length && d.slice(0, ordRoot.length).toLowerCase() === ordRootLower) {
      const derivedRoot = d.slice(0, ordRoot.length)
      let matches = matchedDerivedRoots.get(derivedRoot)
      if (matches === undefined) {
        matches = storePathKey(derivedRoot, 'win32', cache) === ordRootKey
        matchedDerivedRoots.set(derivedRoot, matches)
      }
      if (matches && !rootSpellingSet.has(derivedRoot)) {
        rootSpellingSet.add(derivedRoot)
        rootSpellings.push(derivedRoot)
      }
    }
  }
  const pairs = []
  const seen = new Set()
  const addPair = (r, d) => {
    const k = `${r}\0${d}`
    if (seen.has(k)) return
    seen.add(k)
    pairs.push([r, d])
  }
  // Always include aligned prefix pairs + full cross product up to bounded size.
  const MAX_CROSS = 36
  const rootsForCross = rootSpellings.slice(0, MAX_CROSS)
  const dirsForCross = dirSpellings.slice(0, MAX_CROSS)
  for (const r of rootsForCross) {
    for (const d of dirsForCross) addPair(r, d)
  }
  for (const d of dirSpellings) {
    if (d.length > ordRoot.length && d.slice(0, ordRoot.length).toLowerCase() === ordRootLower) {
      const derivedRoot = d.slice(0, ordRoot.length)
      if (matchedDerivedRoots.get(derivedRoot)) addPair(derivedRoot, d)
    }
    addPair(rootSpellings[0] ?? root, d)
  }
  for (const r of rootSpellings) {
    addPair(r, dirSpellings[0] ?? directory)
  }
  return pairs
}

export function readBlobsTxEpoch(directory, options) {
  const useWin32 = options?.platform === 'win32' && typeof directory === 'string' && !directory.startsWith('/')
  const epochPath = (useWin32 ? path.win32 : path).join(directory, BLOBS_TX_EPOCH_FILE)
  let fd
  try {
    fd = openNoFollow(epochPath, fs.constants.O_RDONLY, 0o600, options)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') {
      return { exists: false, seq: 0, txId: null, state: null, raw: null, dev: null, ino: null }
    }
    throw error
  }
  let stat
  let raw
  try {
    stat = fs.fstatSync(fd, { bigint: true })
    if (!stat.isFile()) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    }
    raw = fs.readFileSync(fd, 'utf8')
  } finally {
    fs.closeSync(fd)
  }
  const parsed = JSON.parse(raw)
  if (
    !parsed
    || typeof parsed !== 'object'
    || Array.isArray(parsed)
    || !Number.isSafeInteger(parsed.seq)
    || parsed.seq < 0
    || typeof parsed.txId !== 'string'
    || !parsed.txId
    || (parsed.state !== undefined && typeof parsed.state !== 'string')
  ) {
    throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  }
  return {
    exists: true,
    seq: parsed.seq,
    txId: parsed.txId,
    state: parsed.state ?? null,
    raw,
    dev: stat.dev,
    ino: stat.ino,
  }
}

export function sameBlobsTxEpoch(a, b) {
  if (!a || !b) return false
  if (a.exists !== b.exists) return false
  if (!a.exists) return true
  return a.seq === b.seq && a.txId === b.txId && a.raw === b.raw && a.dev === b.dev && a.ino === b.ino
}

export function assertBlobsTxEpochClean(directory) {
  const current = readBlobsTxEpoch(directory)
  if (current.seq % 2 !== 0) {
    throw Object.assign(
      new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd blobs-tx epoch ${current.seq}`),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    )
  }
  return current
}

export function hasLiveBlobsTxWriter(directory) {
  const ownerPath = path.join(directory, '.blobs-tx.lock.owner')
  let fd
  try {
    fd = openNoFollow(ownerPath, fs.constants.O_RDONLY)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
    throw error
  }
  let stat
  let raw
  try {
    stat = fs.fstatSync(fd)
    if (!stat.isFile() || stat.size > 4096) return false
    raw = fs.readFileSync(fd, 'utf8')
  } finally {
    fs.closeSync(fd)
  }
  let data
  try {
    data = JSON.parse(raw)
  } catch {
    return Date.now() - stat.mtimeMs < 2000
  }
  if (!data || typeof data !== 'object') {
    return Date.now() - stat.mtimeMs < 2000
  }
  if (data.aborted === true) return false
  if (!Number.isSafeInteger(data.pid) || data.pid < 1 || typeof data.host !== 'string') {
    return Date.now() - stat.mtimeMs < 2000
  }
  return isOwnerRecordLive(data)
}

function writeBlobsTxEpoch(directory, seq, txId, state = undefined, { onRenamed = null } = {}) {
  const epochPath = path.join(directory, BLOBS_TX_EPOCH_FILE)
  const existing = fs.lstatSync(epochPath, { throwIfNoEntry: false })
  if (existing && (existing.isSymbolicLink() || !existing.isFile())) {
    throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  }
  const tmp = path.join(directory, `${BLOBS_TX_EPOCH_FILE}.tmp-${process.pid}-${randomUUID()}`)
  let fd = openNoFollow(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
  let renamed = false
  try {
    try {
      const record = state !== undefined ? { seq, state, txId } : { seq, txId }
      fs.writeFileSync(fd, JSON.stringify(record) + '\n')
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = undefined
      fs.closeSync(cur)
    }
    atomicRename(tmp, epochPath)
    renamed = true
    onRenamed?.()
    syncDirectory(directory)
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
    if (!renamed) {
      try { fs.unlinkSync(tmp) } catch {}
    }
  }
}

export function rollbackStrandedBeginEpoch(directory, token) {
  if (!token || token.restored) return
  const epochPath = path.join(directory, BLOBS_TX_EPOCH_FILE)
  const prev = token.previous
  const existing = readBlobsTxEpoch(directory)
  if (!prev?.exists) {
    if (existing.exists) {
      if (existing.seq === token.oddSeq && existing.txId === token.txId) {
        try {
          fs.unlinkSync(epochPath)
        } catch (unlinkErr) {
          if (unlinkErr?.code !== 'ENOENT') throw unlinkErr
        }
        syncDirectory(directory)
      } else if (existing.seq % 2 !== 0) {
        throw Object.assign(
          new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: unexpected odd blobs-tx epoch ${existing.seq}`),
          { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
        )
      }
    } else {
      syncDirectory(directory)
    }
    token.restored = true
    return
  }
  if (
    existing.exists
    && existing.seq === prev.seq
    && existing.txId === prev.txId
    && (existing.state ?? null) === (prev.state ?? null)
  ) {
    syncDirectory(directory)
    token.restored = true
    return
  }
  if (existing.exists && existing.seq === token.oddSeq && existing.txId === token.txId) {
    writeBlobsTxEpoch(directory, prev.seq, prev.txId, prev.state ?? undefined)
    token.restored = true
    return
  }
  if (existing.seq % 2 === 0) {
    token.restored = true
    return
  }
  throw Object.assign(
    new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: unexpected odd blobs-tx epoch ${existing.seq}`),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
}

export function beginBlobsTxEpoch(directory, txId = randomUUID()) {
  const current = assertBlobsTxEpochClean(directory)
  const oddSeq = current.seq + 1
  let renamed = false
  try {
    writeBlobsTxEpoch(directory, oddSeq, txId, undefined, {
      onRenamed: () => { renamed = true },
    })
  } catch (error) {
    if (renamed) {
      const strandedToken = {
        directory,
        oddSeq,
        txId,
        previous: {
          exists: current.exists,
          seq: current.seq,
          txId: current.txId,
          state: current.state ?? null,
        },
        restored: false,
        restore() {
          rollbackStrandedBeginEpoch(directory, strandedToken)
        },
      }
      // No mutations have started yet: restore `.blobs-tx.epoch` back to its prior clean state
      // so a transient post-rename syncDirectory ENOSPC/EIO does not strand the store at an odd epoch.
      try {
        rollbackStrandedBeginEpoch(directory, strandedToken)
      } catch (rollbackError) {
        // Rollback also failed: attach recovery token so callers holding `.blobs-tx.lock`
        // defer lock release until the prior clean epoch is restored before releasing.
        if (error && typeof error === 'object') {
          error.strandedEpochToken = strandedToken
          error.restorePreviousEpoch = strandedToken.restore
          error.rollbackError = rollbackError
        }
      }
    }
    throw error
  }
  const token = {
    oddSeq,
    txId,
    finished: false,
    finish() {
      finishBlobsTxEpoch(directory, token)
    },
  }
  return token
}

export function finishBlobsTxEpoch(directory, token) {
  if (!token || token.finished) return
  writeBlobsTxEpoch(directory, token.oddSeq + 1, token.txId)
  token.finished = true
}

export function markBlobsTxEpochRollbackFailed(directory, token) {
  if (!token) return
  writeBlobsTxEpoch(directory, token.oddSeq, token.txId, 'rollback_failed')
}

const activeSameThreadBlobsTxOwners = new Map()

export function blobsTxOwnerKeys(directory, platform = process.platform) {
  const isWin = platform === 'win32'
  const usePosixInput = isWin && typeof directory === 'string' && directory.startsWith('/')
  const resolved = isWin
    ? (usePosixInput ? path.posix.resolve(directory) : ordinaryPath(path.win32.resolve(ordinaryPath(directory, 'win32')), 'win32'))
    : path.posix.resolve(directory)
  const fold = value => (isWin
    ? storePathKey(value, 'win32')
    : (platform === 'darwin' ? darwinPathKey(value) : path.posix.resolve(value)))
  const keys = []
  let st = null
  try {
    st = fs.statSync(resolved, { throwIfNoEntry: false, bigint: true })
  } catch {}
  if (!st) {
    try {
      const lst = fs.lstatSync(resolved, { throwIfNoEntry: false, bigint: true })
      if (lst && !lst.isSymbolicLink()) st = lst
    } catch {}
  }
  if (st?.isDirectory() && st.dev != null && st.ino != null && st.ino !== 0n && st.ino !== 0) {
    const birth = st.birthtimeNs != null && st.birthtimeNs > 0n ? `:${st.birthtimeNs}` : ''
    keys.push(`id:${st.dev}:${st.ino}${birth}`)
  }
  const folded = fold(resolved)
  if (!keys.includes(folded)) keys.push(folded)
  if (platform === process.platform) {
    try {
      const real = fs.realpathSync(resolved)
      const realKey = fold(real)
      if (!keys.includes(realKey)) keys.push(realKey)
    } catch {}
  }
  return keys
}

function ownerIdKeyOf(ownerKeys) {
  for (const key of ownerKeys) {
    if (typeof key === 'string' && key.startsWith('id:')) return key
  }
  return null
}

export function findSameThreadBlobsTxOwner(ownerKeys) {
  const lookupId = ownerIdKeyOf(ownerKeys)
  for (const key of ownerKeys) {
    const entries = activeSameThreadBlobsTxOwners.get(key)
    if (!entries) continue
    for (const entry of entries) {
      if (lookupId && entry.idKey && lookupId !== entry.idKey) continue
      return entry
    }
  }
  return null
}

export function assertNoOtherSameThreadBlobsTx(selfOwner, ownerKeys, directory, { allowSameOwnerKind = null } = {}) {
  const lookupId = ownerIdKeyOf(ownerKeys)
  for (const key of ownerKeys) {
    const entries = activeSameThreadBlobsTxOwners.get(key)
    if (!entries) continue
    for (const entry of entries) {
      if (lookupId && entry.idKey && lookupId !== entry.idKey) continue
      if (entry.owner === selfOwner && (allowSameOwnerKind === null || entry.kind === allowSameOwnerKind)) {
        continue
      }
      throw Object.assign(
        new Error(`EBUSY: files-mode blob transaction active on ${directory}`),
        { code: 'EBUSY' },
      )
    }
  }
}

export function registerSameThreadBlobsTxOwner(ownerKeys, owner, kind = 'blob') {
  const entry = { owner, kind, idKey: ownerIdKeyOf(ownerKeys) }
  for (const key of ownerKeys) {
    let entries = activeSameThreadBlobsTxOwners.get(key)
    if (!entries) {
      entries = new Set()
      activeSameThreadBlobsTxOwners.set(key, entries)
    }
    entries.add(entry)
  }
  return entry
}

export function unregisterSameThreadBlobsTxOwner(ownerKeys, entry) {
  for (const key of ownerKeys) {
    const entries = activeSameThreadBlobsTxOwners.get(key)
    if (!entries) continue
    entries.delete(entry)
    if (entries.size === 0) activeSameThreadBlobsTxOwners.delete(key)
  }
}

export function witnessDirectoryBinding(directory, platform = process.platform) {
  const key = platform === 'win32' || platform === 'darwin'
    ? storePathKey(directory, platform)
    : path.posix.resolve(directory)
  return createHash('sha256').update(key).digest('hex')
}

export function legacyWitnessDirectoryBindings(directory, platform = process.platform) {
  const canonical = witnessDirectoryBinding(directory, platform)
  const bindings = new Set()
  if (platform === 'win32') {
    for (const spelling of expandWindowsPathSpellings(directory, 'win32')) {
      const h = createHash('sha256').update(spelling).digest('hex')
      if (h !== canonical) bindings.add(h)
    }
  } else if (typeof directory === 'string' && directory) {
    const rawHash = createHash('sha256').update(directory).digest('hex')
    if (rawHash !== canonical) bindings.add(rawHash)
    if (platform === 'darwin') {
      for (const cand of expandDarwinVerifiedPathSpellings(directory)) {
        const h = createHash('sha256').update(cand).digest('hex')
        if (h !== canonical) bindings.add(h)
      }
    }
    try {
      const real = fs.realpathSync(directory)
      const realHash = createHash('sha256').update(real).digest('hex')
      if (realHash !== canonical) bindings.add(realHash)
    } catch {}
  }
  return [...bindings]
}

function ledgerDirKeys(directory, platform = process.platform) {
  if (typeof directory !== 'string' || !directory) return { idKey: null, pathKeys: [] }
  const isWin = platform === 'win32'
  const usePosixInput = isWin && directory.startsWith('/')
  const resolved = isWin
    ? (usePosixInput ? path.posix.resolve(directory) : ordinaryPath(path.win32.resolve(ordinaryPath(directory, 'win32')), 'win32'))
    : path.posix.resolve(directory)
  const pathKeyOf = value => (isWin
    ? storePathKey(value, 'win32')
    : (platform === 'darwin' ? darwinPathKey(value) : path.posix.resolve(value)))

  let idKey = null
  let st = null
  try {
    st = fs.statSync(resolved, { throwIfNoEntry: false, bigint: true })
  } catch {}
  if (!st) {
    try {
      const lst = fs.lstatSync(resolved, { throwIfNoEntry: false, bigint: true })
      if (lst && !lst.isSymbolicLink()) st = lst
    } catch {}
  }
  if (st?.isDirectory() && st.dev != null && st.ino != null && st.ino !== 0n && st.ino !== 0) {
    const birth = st.birthtimeNs != null && st.birthtimeNs > 0n ? `:${st.birthtimeNs}` : ''
    idKey = `id:${st.dev}:${st.ino}${birth}`
  }

  const pathKeys = [pathKeyOf(resolved)]
  if (platform === process.platform) {
    try {
      const real = fs.realpathSync(resolved)
      const realKey = pathKeyOf(real)
      if (!pathKeys.includes(realKey)) pathKeys.push(realKey)
    } catch {}
  }
  return { idKey, pathKeys }
}

export function acquireBlobsTxLease(directory, timeoutMs = 5000) {
  const lockPath = path.join(directory, '.blobs-tx.lock')
  let deadline = null
  const waitBuf = new Int32Array(new SharedArrayBuffer(4))
  for (let attempt = 0; ; attempt++) {
    try {
      return acquireFileLease(lockPath, {
        busy: 'EBUSY',
        invalid: 'LOCK_OWNERSHIP_CHANGED',
        unavailable: 'DIRECT_EXECUTION_LEASE_UNAVAILABLE',
      })
    } catch (err) {
      if (err?.code !== 'EBUSY') throw err
      const now = Date.now()
      if (deadline === null) deadline = now + timeoutMs
      if (now >= deadline) {
        throw Object.assign(new Error(`EBUSY: files-mode blob transaction lock busy: ${lockPath}`), { code: 'EBUSY' })
      }
      Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
    }
  }
}

function readPersistedLedgerManifest(directory) {
  if (typeof directory !== 'string' || !directory) return null
  const manifestPath = path.join(directory, LEDGER_MANIFEST_FILE)
  let fd
  try {
    fd = openNoFollow(manifestPath, fs.constants.O_RDONLY)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return null
    throw error
  }
  let raw
  try {
    const stat = fs.fstatSync(fd)
    if (!stat.isFile()) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    }
    raw = fs.readFileSync(fd, 'utf8')
  } finally {
    fs.closeSync(fd)
  }
  const parsed = JSON.parse(raw)
  if (!parsed || typeof parsed !== 'object' || parsed.version !== 1 || !Array.isArray(parsed.ledgers)) {
    throw Object.assign(new Error('WORKFLOW_LEDGER_MANIFEST_INVALID'), { code: 'WORKFLOW_LEDGER_MANIFEST_INVALID' })
  }
  const set = new Set()
  for (const entry of parsed.ledgers) {
    if (typeof entry !== 'string' || !entry.trim()) {
      throw Object.assign(new Error('WORKFLOW_LEDGER_MANIFEST_INVALID'), { code: 'WORKFLOW_LEDGER_MANIFEST_INVALID' })
    }
    set.add(entry.trim().toLowerCase())
  }
  return set
}

function recordInMemoryReservedLedger(directory, normalizedName, platform = process.platform) {
  const { idKey, pathKeys } = ledgerDirKeys(directory, platform)
  if (idKey) {
    let idSet = reservedLedgerFilesByDirId.get(idKey)
    if (!idSet) {
      idSet = new Set()
      reservedLedgerFilesByDirId.set(idKey, idSet)
    }
    idSet.add(normalizedName)
  }
  const tag = idKey ?? ''
  for (const dirKey of pathKeys) {
    let bucket = reservedLedgerFilesByDir.get(dirKey)
    if (!bucket) {
      bucket = new Map()
      reservedLedgerFilesByDir.set(dirKey, bucket)
    }
    let set = bucket.get(tag)
    if (!set) {
      set = new Set()
      bucket.set(tag, set)
    }
    set.add(normalizedName)
  }
}

function matchingInMemoryReservedSets(directory, platform = process.platform) {
  const { idKey, pathKeys } = ledgerDirKeys(directory, platform)
  const sets = []
  if (idKey) {
    const idSet = reservedLedgerFilesByDirId.get(idKey)
    if (idSet) sets.push(idSet)
  }
  for (const dirKey of pathKeys) {
    const bucket = reservedLedgerFilesByDir.get(dirKey)
    if (!bucket) continue
    if (idKey) {
      const sameId = bucket.get(idKey)
      if (sameId) sets.push(sameId)
      const untagged = bucket.get('')
      if (untagged) sets.push(untagged)
    } else {
      for (const set of bucket.values()) sets.push(set)
    }
  }
  return sets
}

function stageLedgerManifestFileLocked(directory, ledgers, lease) {
  lease.check()
  const manifestPath = path.join(directory, LEDGER_MANIFEST_FILE)
  const tmp = path.join(directory, `${LEDGER_MANIFEST_FILE}.tmp-${process.pid}-${randomUUID()}`)
  let fd = openNoFollow(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
  let tmpIdentity = null
  let staged = false
  try {
    try {
      tmpIdentity = fs.fstatSync(fd, { bigint: true })
      fs.writeFileSync(fd, JSON.stringify({ version: 1, ledgers: [...ledgers].sort() }) + '\n')
      fs.fsyncSync(fd)
      staged = true
    } finally {
      const cur = fd
      fd = undefined
      fs.closeSync(cur)
    }
    return { tmp, tmpIdentity, manifestPath, renamed: false }
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
    if (!staged) {
      try { fs.unlinkSync(tmp) } catch {}
    }
  }
}

function publishStagedLedgerManifestLocked(directory, staged, lease, onRenamed = null) {
  if (!staged) return
  lease.check()
  atomicRename(staged.tmp, staged.manifestPath)
  staged.renamed = true
  onRenamed?.()
  syncDirectory(directory)
}

function cleanupStagedLedgerManifest(staged) {
  if (!staged || staged.renamed) return
  try {
    if (!staged.tmpIdentity || sameFile(staged.tmpIdentity, fs.lstatSync(staged.tmp, { bigint: true }))) {
      fs.unlinkSync(staged.tmp)
    }
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error
  }
}

function writePersistedLedgerManifestLocked(directory, ledgers, lease, onRenamed = null) {
  const staged = stageLedgerManifestFileLocked(directory, ledgers, lease)
  try {
    publishStagedLedgerManifestLocked(directory, staged, lease, onRenamed)
  } finally {
    try { cleanupStagedLedgerManifest(staged) } catch {}
  }
}

function stageReservedLedgerFileLocked(directory, normalizedName, lease) {
  if (typeof directory !== 'string' || !directory || !normalizedName) return null
  if (DEFAULT_RESERVED_LEDGER_FILES.has(normalizedName)) return null
  lease.check()
  const existing = readPersistedLedgerManifest(directory)
  if (existing?.has(normalizedName)) return null
  const next = new Set(existing ?? [])
  next.add(normalizedName)
  const staged = stageLedgerManifestFileLocked(directory, next, lease)
  return { ...staged, hadManifest: existing !== null }
}

function persistReservedLedgerFileLocked(directory, normalizedName, lease, onRenamed = null) {
  const staged = stageReservedLedgerFileLocked(directory, normalizedName, lease)
  if (!staged) return { added: false, hadManifest: false }
  try {
    publishStagedLedgerManifestLocked(directory, staged, lease, onRenamed)
  } finally {
    try { cleanupStagedLedgerManifest(staged) } catch {}
  }
  return { added: true, hadManifest: staged.hadManifest }
}

function rollbackReservedLedgerFileLocked(directory, normalizedName, hadManifest, lease) {
  if (typeof directory !== 'string' || !directory || !normalizedName) return
  if (DEFAULT_RESERVED_LEDGER_FILES.has(normalizedName)) return
  lease.check()
  const existing = readPersistedLedgerManifest(directory)
  if (!existing || !existing.has(normalizedName)) return
  existing.delete(normalizedName)
  if (existing.size === 0 && !hadManifest) {
    const manifestPath = path.join(directory, LEDGER_MANIFEST_FILE)
    try {
      fs.unlinkSync(manifestPath)
      syncDirectory(directory)
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error
    }
    return
  }
  writePersistedLedgerManifestLocked(directory, existing, lease)
}

function persistReservedLedgerFile(directory, normalizedName) {
  if (typeof directory !== 'string' || !directory || !normalizedName) return
  if (DEFAULT_RESERVED_LEDGER_FILES.has(normalizedName)) return
  const lease = acquireBlobsTxLease(directory)
  try {
    persistReservedLedgerFileLocked(directory, normalizedName, lease)
  } finally {
    lease.release()
  }
}

function witnessPathKey(dir, platform, probeCache = null) {
  if (platform === 'win32' || platform === 'darwin') {
    return storePathKey(dir, platform, probeCache)
  }
  return path.posix.resolve(dir)
}

function hasPreUpgradeLedgerWitness(directory, candidateFileName, platform = process.platform, { projectRoot, storageRoot } = {}) {
  if (typeof directory !== 'string' || !directory) return false
  if (!/^[a-z][a-z0-9.-]{0,63}$/.test(candidateFileName)) return false
  // Ephemeral single-lookup cache — NEVER persisted across calls so case-sensitive
  // siblings or freshly mutated paths are always re-verified on the next lookup.
  const probeCache = new Map()
  const resolvedDir = path.resolve(directory)
  const dirVariants = [resolvedDir]
  try {
    const realDir = fs.realpathSync(resolvedDir)
    if (realDir && !dirVariants.includes(realDir)) dirVariants.push(realDir)
  } catch {}
  if (platform === 'win32') {
    for (const c of expandWindowsPathSpellings(directory, 'win32', probeCache)) {
      if (!dirVariants.includes(c)) dirVariants.push(c)
    }
  } else if (platform === 'darwin') {
    const canonicalDir = storePathKey(directory, 'darwin')
    if (canonicalDir && !dirVariants.includes(canonicalDir)) dirVariants.push(canonicalDir)
    for (const c of expandDarwinVerifiedPathSpellings(directory)) {
      if (!dirVariants.includes(c)) dirVariants.push(c)
    }
  }

  const candidateRoots = []
  const candidateRootSet = new Set()
  const pushRoot = value => {
    if (typeof value !== 'string' || !value || candidateRootSet.has(value)) return
    candidateRootSet.add(value)
    candidateRoots.push(value)
  }
  const addRoot = value => {
    if (typeof value !== 'string' || !value) return
    const res = path.resolve(value)
    pushRoot(res)
    try {
      const real = fs.realpathSync(res)
      if (real) pushRoot(real)
    } catch {}
  }
  if (storageRoot) addRoot(storageRoot)
  if (projectRoot) addRoot(projectRoot)
  // On Windows, walk ancestors only from the primary resolved/real directories first
  // (plus any spelling whose parent chain differs in case-sensitive segments); physical
  // deduplication below also collapses identical (dev, ino, storePathKey) witness roots.
  const rootSeeds = platform === 'win32' ? dirVariants.slice(0, 2) : dirVariants
  for (const dir of rootSeeds) {
    let cursor = path.dirname(dir)
    while (cursor && cursor !== path.dirname(cursor)) {
      pushRoot(cursor)
      cursor = path.dirname(cursor)
    }
  }
  if (platform === 'win32') {
    // Also add ancestor roots from any spelling whose storePathKey differs (e.g. short/8.3 vs long name)
    const seenSeedKeys = new Set(rootSeeds.map(d => storePathKey(d, 'win32', probeCache)))
    for (let i = 2; i < dirVariants.length; i++) {
      const d = dirVariants[i]
      const k = storePathKey(d, 'win32', probeCache)
      if (seenSeedKeys.has(k)) continue
      seenSeedKeys.add(k)
      let cursor = path.dirname(d)
      while (cursor && cursor !== path.dirname(cursor)) {
        pushRoot(cursor)
        cursor = path.dirname(cursor)
      }
    }
  }

  const seenWitnessRoots = new Set()
  const entriesByRootId = new Map()
  // Collect all Win32 ancestor spellings grouped by canonical storePathKey (pure in-memory
  // once probeCache is warm) so physical root deduplication preserves 100% of mixed-case
  // root×directory legacy bindings that walking every dirVariant ancestor produced.
  const winRootVariantsByKey = platform === 'win32' ? new Map() : null
  if (winRootVariantsByKey) {
    const recordWinRoot = value => {
      const k = storePathKey(value, 'win32', probeCache)
      let set = winRootVariantsByKey.get(k)
      if (!set) {
        set = new Set()
        winRootVariantsByKey.set(k, set)
      }
      set.add(value)
    }
    for (const root of candidateRoots) recordWinRoot(root)
    for (const d of dirVariants) {
      let cursor = path.dirname(d)
      while (cursor && cursor !== path.dirname(cursor)) {
        recordWinRoot(cursor)
        cursor = path.dirname(cursor)
      }
    }
  }
  for (const root of candidateRoots) {
    const witnessRoot = path.join(root, '.dsh', 'workflow-witnesses-v1')
    const rootStat = lstatProbe(witnessRoot, true)
    if (!rootStat || rootStat.isSymbolicLink() || !rootStat.isDirectory()) continue
    const rootId = (rootStat.dev != null && rootStat.ino != null && rootStat.ino !== 0n)
      ? `${rootStat.dev}:${rootStat.ino}`
      : witnessRoot
    const normRootKey = platform === 'win32' ? storePathKey(root, 'win32', probeCache) : root
    const dedupeKey = `${rootId}\0${normRootKey}`
    if (seenWitnessRoots.has(dedupeKey)) continue
    seenWitnessRoots.add(dedupeKey)

    // Enumerate actual witness directory entries ONCE per physical witnessRoot so
    // absent hashes never trigger thousands of redundant lstatSync probes.
    let presentEntries = entriesByRootId.get(rootId)
    if (presentEntries === undefined) {
      try {
        const rawEntries = fs.readdirSync(witnessRoot)
        presentEntries = platform === 'win32'
          ? new Set(rawEntries.map(name => name.toLowerCase()))
          : new Set(rawEntries)
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') {
          presentEntries = new Set()
        } else {
          // Unexpected error (e.g. EACCES): fall back to direct lstat probes so errors propagate identically.
          presentEntries = null
        }
      }
      entriesByRootId.set(rootId, presentEntries)
    }
    if (presentEntries !== null && presentEntries.size === 0) continue

    if (platform === 'win32') {
      const groupedRoots = winRootVariantsByKey.get(normRootKey)
      const rootsToExpand = groupedRoots ? [...groupedRoots] : [root]
      if (!rootsToExpand.includes(root)) rootsToExpand.unshift(root)

      const fileJson = JSON.stringify(candidateFileName)
      const dirPrefixCache = new Map()
      const rootSuffixCache = new Map()
      const getDirPrefix = d => {
        let p = dirPrefixCache.get(d)
        if (p === undefined) {
          p = `{"directory":${JSON.stringify(d)},"file":${fileJson},"projectRoot":`
          dirPrefixCache.set(d, p)
        }
        return p
      }
      const getRootSuffix = r => {
        let s = rootSuffixCache.get(r)
        if (s === undefined) {
          s = `${JSON.stringify(r)}}`
          rootSuffixCache.set(r, s)
        }
        return s
      }
      const seenPairs = new Set()
      const checkPair = (r, d) => {
        const pk = `${r}\0${d}`
        if (seenPairs.has(pk)) return false
        seenPairs.add(pk)
        const binding = createHash('sha256').update(getDirPrefix(d) + getRootSuffix(r)).digest('hex')
        if (presentEntries !== null && !presentEntries.has(binding)) return false
        const witnessFile = path.join(witnessRoot, binding, 'witness.json')
        return Boolean(fs.lstatSync(witnessFile, { throwIfNoEntry: false }))
      }
      for (const gr of rootsToExpand) {
        for (const [r, d] of windowsRootDirSpellingPairs(gr, directory, 'win32', probeCache)) {
          const normR = witnessPathKey(r, 'win32', probeCache)
          const normD = witnessPathKey(d, 'win32', probeCache)
          if (checkPair(normR, normD) || checkPair(r, d)) return true
        }
      }
      continue
    }
    const bindings = new Set()
    if (platform === 'darwin') {
      const rootSpellings = new Set([root, witnessPathKey(root, 'darwin'), ...expandDarwinVerifiedPathSpellings(root)])
      for (const r of rootSpellings) {
        for (const d of dirVariants) {
          bindings.add(digest({ projectRoot: r, directory: d, file: candidateFileName }))
        }
      }
    } else {
      for (const d of dirVariants) {
        bindings.add(digest({ projectRoot: root, directory: d, file: candidateFileName }))
      }
    }
    for (const binding of bindings) {
      if (presentEntries !== null && !presentEntries.has(binding)) continue
      const witnessFile = path.join(witnessRoot, binding, 'witness.json')
      if (fs.lstatSync(witnessFile, { throwIfNoEntry: false })) return true
    }
  }
  return false
}

export function registerReservedLedgerFile(directory, fileName, platform = process.platform, { persist = false } = {}) {
  if (typeof fileName !== 'string' || !fileName) return
  const normalizedName = fileName.trim().toLowerCase()
  if (!normalizedName) return
  // Persist to disk FIRST so an ENOSPC/EIO failure never leaves a stale
  // process-local in-memory reservation behind.
  if (persist) {
    persistReservedLedgerFile(directory, normalizedName)
  }
  recordInMemoryReservedLedger(directory, normalizedName, platform)
}

export function isInMemoryReservedLedgerKey(directory, rawKey, platform = process.platform) {
  if (typeof rawKey !== 'string') return false
  const norm = (platform === 'win32' ? rawKey.replaceAll('\\', '/') : rawKey).replace(/^\/+|\/+$/g, '')
  if (!norm) return false
  const firstRaw = norm.split('/', 1)[0]
  const first = firstRaw.toLowerCase()
  const firstFolded = firstRaw.normalize('NFC').toLowerCase()
  if (DEFAULT_RESERVED_LEDGER_FILES.has(first) || DEFAULT_RESERVED_LEDGER_FILES.has(firstFolded)) return true
  for (const set of matchingInMemoryReservedSets(directory, platform)) {
    if (set.has(first) || set.has(firstFolded)) return true
  }
  return false
}

export function isReservedLedgerKey(directory, rawKey, platform = process.platform, options = {}) {
  if (typeof rawKey !== 'string') return false
  const norm = (platform === 'win32' ? rawKey.replaceAll('\\', '/') : rawKey).replace(/^\/+|\/+$/g, '')
  if (!norm) return false
  const firstRaw = norm.split('/', 1)[0]
  const first = firstRaw.toLowerCase()
  const firstFolded = firstRaw.normalize('NFC').toLowerCase()
  if (DEFAULT_RESERVED_LEDGER_FILES.has(first) || DEFAULT_RESERVED_LEDGER_FILES.has(firstFolded)) return true
  const registeredNames = new Set()
  for (const set of matchingInMemoryReservedSets(directory, platform)) {
    if (set.has(first) || set.has(firstFolded)) return true
    for (const entry of set) registeredNames.add(entry)
  }
  if (typeof directory === 'string' && directory) {
    const persisted = readPersistedLedgerManifest(directory)
    if (persisted) {
      if (persisted.has(first) || persisted.has(firstFolded)) return true
      for (const entry of persisted) registeredNames.add(entry)
    }
    // Check physical (dev, ino) aliasing against known registered ledgers on
    // case-folding or Unicode-normalizing filesystems (including CI Linux mounts).
    if (registeredNames.size > 0) {
      const targetStat = fs.lstatSync(path.join(directory, firstRaw), { throwIfNoEntry: false, bigint: true })
      if (targetStat && !targetStat.isSymbolicLink()) {
        for (const regName of registeredNames) {
          const regStat = fs.lstatSync(path.join(directory, regName), { throwIfNoEntry: false, bigint: true })
          if (regStat && !regStat.isSymbolicLink() && sameFile(targetStat, regStat)) return true
        }
      }
    }
    if (hasPreUpgradeLedgerWitness(directory, first, platform, options)) return true
    if (firstFolded !== first && hasPreUpgradeLedgerWitness(directory, firstFolded, platform, options)) return true
  }
  return false
}

const reject = (code, message = code) => { throw new GraphError(code, message) }
const sameFile = (a, b) => a.dev === b.dev && a.ino === b.ino
function checkRevision(expectedRevision, previous) {
  if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0) reject('INVALID_REVISION')
  if ((previous?.revision ?? 0) !== expectedRevision) reject('CAS_CONFLICT')
}
function checkNext(previous, next) {
  validateDocument(next)
  if (next.revision !== (previous?.revision ?? 0) + 1 || next.events.length !== (previous?.events.length ?? 0) + 1)
    reject('ONE_EVENT_PER_CAS_REQUIRED')
  if (previous && canonical(next.events.slice(0, -1)) !== canonical(previous.events)) reject('HISTORY_IMMUTABLE')
}
function regularBytesWithStat(file) {
  let fd
  try { fd = openNoFollow(file, fs.constants.O_RDONLY) }
  catch (error) { if (error.code === 'ENOENT') return null; throw error }
  try {
    const before = fs.fstatSync(fd, { bigint: true })
    if (!before.isFile()) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    }
    if (before.size < 1) reject('INVALID_STORE_FILE')
    const buffer = Buffer.alloc(Number(before.size) + 1)
    let count = 0
    while (count < buffer.length) {
      const read = fs.readSync(fd, buffer, count, buffer.length - count, null)
      if (!read) break
      count += read
    }
    const after = fs.fstatSync(fd, { bigint: true })
    if (!sameFile(before, after) || BigInt(count) !== before.size || after.size !== BigInt(count) || before.mtimeNs !== after.mtimeNs)
      reject('STORE_CHANGED_DURING_READ')
    return { bytes: buffer.subarray(0, count), stat: before }
  } finally { fs.closeSync(fd) }
}
function regularBytes(file) {
  return regularBytesWithStat(file)?.bytes ?? null
}
function samePreImageStat(before, current) {
  if (!before && !current) return true
  if (!before || !current) return false
  return (
    sameFile(before, current)
    && before.size === current.size
    && before.mtimeNs === current.mtimeNs
    && before.ctimeNs === current.ctimeNs
  )
}
function verifyDeepestExistingRealDir(targetPath) {
  let cursor = targetPath
  while (true) {
    let info
    try {
      info = fs.lstatSync(cursor, { throwIfNoEntry: false, bigint: true })
    } catch (error) {
      if (error?.code === 'ENOTDIR') {
        const parent = path.dirname(cursor)
        if (parent === cursor) return null
        cursor = parent
        continue
      }
      throw error
    }
    if (info) {
      if (info.isSymbolicLink() || !info.isDirectory() || !isRealPath(cursor)) {
        return null
      }
      return { ancestor: cursor, stat: info }
    }
    const parent = path.dirname(cursor)
    if (parent === cursor) return null
    cursor = parent
  }
}

export class FileGraphStore {
  #validatedRead = null
  #allowAbsentDirectory = false
  constructor({ projectRoot, directory, fileName = 'transaction-graph.json',
    codec, validator = validateDocument, updateValidator = checkNext, readOnly = false, reuseValidatedReads = false,
    isWitness = false, sqliteBacked = false, leaseOwner = null, platform = process.platform }) {
    if (isReservedLedgerFileName(fileName, platform)) reject('WORKFLOW_STORAGE_RESERVED_PATH')
    if (!/^[a-z][a-z0-9.-]{0,63}$/.test(fileName) || typeof validator !== 'function' || typeof updateValidator !== 'function') reject('INVALID_STORE_POLICY')
    this.validator = validator; this.updateValidator = updateValidator
    this.codec = codec
    this.readOnly = readOnly
    this.reuseValidatedReads = reuseValidatedReads
    this.fileName = fileName
    this.isWitness = Boolean(isWitness)
    this.sqliteBacked = Boolean(sqliteBacked)
    this.#allowAbsentDirectory = Boolean(this.readOnly || (this.sqliteBacked && this.isWitness))
    this.leaseOwner = leaseOwner ?? this
    this.platform = platform
    if (typeof projectRoot !== 'string' || typeof directory !== 'string'
        || !path.isAbsolute(projectRoot) || !path.isAbsolute(directory)) reject('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
    this.projectRoot = path.resolve(projectRoot)
    this.directory = path.resolve(directory)
    const useWin32Api = this.platform === 'win32' && !this.projectRoot.startsWith('/')
    const relApi = useWin32Api ? path.win32 : path
    const relative = relativeWithin(this.projectRoot, this.directory, this.platform)
    let rootStat = null
    if (this.#allowAbsentDirectory) {
      let existingRoot
      try {
        existingRoot = fs.lstatSync(this.projectRoot, { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (error?.code === 'ENOTDIR') reject('INVALID_PROJECT_ROOT')
        throw error
      }
      if (existingRoot) {
        if (existingRoot.isSymbolicLink() || !existingRoot.isDirectory() || !isRealPath(this.projectRoot)) {
          reject('INVALID_PROJECT_ROOT')
        }
        rootStat = existingRoot
      } else {
        const deepest = verifyDeepestExistingRealDir(this.projectRoot)
        if (!deepest) reject('INVALID_PROJECT_ROOT')
      }
    } else {
      if (!isRealPath(this.projectRoot) || !fs.lstatSync(this.projectRoot, { bigint: true }).isDirectory()) reject('INVALID_PROJECT_ROOT')
      rootStat = fs.lstatSync(this.projectRoot, { bigint: true })
    }
    if (!relative || relative.startsWith('..' + relApi.sep) || relative === '..' || relApi.isAbsolute(relative)) reject('STORE_OUTSIDE_PROJECT')
    let directoryExists = Boolean(rootStat)
    if (rootStat) {
      let cursor = this.projectRoot
      for (const component of relative.split(relApi.sep)) {
        cursor = path.join(cursor, component)
        if (!this.#allowAbsentDirectory) {
          try { fs.mkdirSync(cursor, { mode: 0o700 }); syncDirectory(path.dirname(cursor)) }
          catch (error) { if (error.code !== 'EEXIST') throw error }
          const info = fs.lstatSync(cursor)
          if (info.isSymbolicLink() || !info.isDirectory()) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
        } else {
          const info = fs.lstatSync(cursor, { throwIfNoEntry: false })
          if (!info) {
            directoryExists = false
            break
          }
          if (info.isSymbolicLink() || !info.isDirectory()) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
        }
      }
    }
    this.rootIdentity = rootStat
    this.directoryIdentity = directoryExists ? fs.lstatSync(this.directory, { bigint: true }) : null
    this.file = path.join(this.directory, fileName)
    this.lock = path.join(this.directory, '.transaction-graph.lock')
    if (directoryExists) this.checkDirectory()
  }
  checkDirectory() {
    let root
    if (this.#allowAbsentDirectory && this.rootIdentity === null) {
      try {
        root = fs.lstatSync(this.projectRoot, { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (error?.code === 'ENOTDIR') reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
        throw error
      }
      if (!root) {
        if (!verifyDeepestExistingRealDir(this.projectRoot)) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
        return false
      }
      if (root.isSymbolicLink() || !root.isDirectory() || !isRealPath(this.projectRoot)) {
        reject('STORE_DIRECTORY_IDENTITY_CHANGED')
      }
      this.rootIdentity = root
    } else {
      root = fs.lstatSync(this.projectRoot, { bigint: true })
      if (!sameFile(root, this.rootIdentity) || !root.isDirectory() || !isRealPath(this.projectRoot))
        reject('STORE_DIRECTORY_IDENTITY_CHANGED')
    }
    const useWin32Api = this.platform === 'win32' && !this.projectRoot.startsWith('/')
    const relApi = useWin32Api ? path.win32 : path
    const relative = relativeWithin(this.projectRoot, this.directory, this.platform)
    if (!relative || relative.startsWith('..' + relApi.sep) || relative === '..' || relApi.isAbsolute(relative))
      reject('STORE_DIRECTORY_IDENTITY_CHANGED')
    let cursor = this.projectRoot
    for (const part of relative.split(relApi.sep)) {
      cursor = path.join(cursor, part)
      if (this.#allowAbsentDirectory && this.directoryIdentity === null) {
        const info = fs.lstatSync(cursor, { throwIfNoEntry: false })
        if (!info) return false
        if (info.isSymbolicLink() || !info.isDirectory()) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
      } else {
        const info = fs.lstatSync(cursor)
        if (info.isSymbolicLink() || !info.isDirectory()) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
      }
    }
    const directory = fs.lstatSync(this.directory, { bigint: true })
    if (!directory.isDirectory() || directory.isSymbolicLink() || !isRealPath(this.directory))
      reject('STORE_DIRECTORY_IDENTITY_CHANGED')
    if (this.#allowAbsentDirectory && this.directoryIdentity === null) {
      this.directoryIdentity = directory
      return true
    }
    if (!sameFile(directory, this.directoryIdentity))
      reject('STORE_DIRECTORY_IDENTITY_CHANGED')
    return true
  }
  #readWithStat() {
    if (!this.checkDirectory()) { this.#validatedRead = null; return { document: null, stat: null } }
    const raw = regularBytesWithStat(this.file)
    if (!this.checkDirectory()) { this.#validatedRead = null; return { document: null, stat: null } }
    if (!raw) { this.#validatedRead = null; return { document: null, stat: null } }
    const { bytes, stat } = raw
    const stored = JSON.parse(bytes.toString('utf8'))
    let document
    try {
      document = this.codec ? this.codec.decode(stored) : stored
      // Only content-dependent validators may opt in. Always read the current
      // bytes through the secure store, and never return a shared parsed object.
      // Even if a present file decodes to `null`/falsy, ALWAYS validate it so a
      // present `witness.json` containing `null` fails closed instead of NEVER_CREATED.
      const hash = this.reuseValidatedReads ? createHash('sha256').update(bytes).digest('hex') : null
      if (!hash || this.#validatedRead?.hash !== hash || this.#validatedRead.validator !== this.validator) {
        this.validator(document)
        this.#validatedRead = hash ? { hash, validator: this.validator } : null
      }
    } catch (error) {
      if (
        error
        && typeof error === 'object'
        && typeof error.errno !== 'number'
        && typeof error.syscall !== 'string'
        && !Number.isInteger(error.errcode)
        && !(typeof error.code === 'string' && !(error instanceof GraphError) && /^E[A-Z][A-Z0-9]*$/.test(error.code))
        && !(typeof error.code === 'string' && (error.code.startsWith('ERR_') || error.code.startsWith('WORKFLOW_STORAGE_')))
      ) {
        try { error.deterministicDocumentCorruption = true } catch {}
      }
      throw error
    }
    return { document, stat }
  }
  read() {
    return this.#readWithStat().document
  }
  compareAndSwap(expectedRevision, update, options = {}) {
    if (options?.onRenamed !== undefined && typeof options.onRenamed !== 'function') {
      reject('INVALID_STORE_COMMIT_PREPARATION')
    }
    return this.#commit(expectedRevision, update, undefined, undefined, options)
  }
  // An extension can durably prepare its own commit record after the generic
  // compare-and-swap has checked both the candidate and its transition, and
  // optionally finalize it while still holding the exclusive graph lease.
  compareAndSwapPrepared(expectedRevision, update, prepare, finalize, options = {}) {
    if (typeof prepare !== 'function') reject('INVALID_STORE_COMMIT_PREPARATION')
    if (finalize !== undefined && typeof finalize !== 'function') reject('INVALID_STORE_COMMIT_FINALIZATION')
    if (options?.onPrePublishAbort !== undefined && typeof options.onPrePublishAbort !== 'function') {
      reject('INVALID_STORE_COMMIT_PREPARATION')
    }
    if (options?.onRenamed !== undefined && typeof options.onRenamed !== 'function') {
      reject('INVALID_STORE_COMMIT_PREPARATION')
    }
    return this.#commit(expectedRevision, update, prepare, finalize, options)
  }
  #commit(expectedRevision, update, prepare, finalize, options = {}) {
    const onPrePublishAbort = options?.onPrePublishAbort
    const onRenamed = options?.onRenamed
    if (this.readOnly) reject('READ_ONLY_TRANSACTION_STORE')
    if (!this.checkDirectory()) reject('STORE_DIRECTORY_IDENTITY_CHANGED')
    const lease = acquireFileLease(this.lock, { busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
      invalid: 'LOCK_OWNERSHIP_CHANGED', unavailable: 'CAS_LOCK_UNAVAILABLE' })
    let temporary = null, temporaryIdentity = null
    try {
      const filesModeLedger = !this.isWitness && !this.sqliteBacked
      if (filesModeLedger && expectedRevision === 0) {
        const existingBefore = fs.lstatSync(this.file, { throwIfNoEntry: false })
        if (existingBefore) {
          if (existingBefore.isSymbolicLink() || !existingBefore.isFile()) reject('INVALID_STORE_FILE')
          reject('CAS_CONFLICT')
        }
      }
      const { document: previous, stat: previousStat } = this.#readWithStat()
      checkRevision(expectedRevision, previous)
      const next = update(previous ? copy(previous) : null)
      if (next && typeof next.then === 'function') {
        try { next.then(() => {}, () => {}) } catch {}
        reject('ASYNC_STORE_UPDATE_FORBIDDEN')
      }
      if (this.validator !== validateDocument || this.updateValidator !== checkNext) this.validator(next)
      this.updateValidator(previous, next)
      const content = JSON.stringify(this.codec ? this.codec.encode(next) : next) + '\n'
      const stageTemp = () => {
        temporary = path.join(this.directory, '.transaction-graph-' + randomUUID() + '.tmp')
        const fd = openNoFollow(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
        try { temporaryIdentity = fs.fstatSync(fd, { bigint: true }); fs.writeFileSync(fd, content); fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
      }
      if (filesModeLedger) {
        const blobsOwnerKeys = blobsTxOwnerKeys(this.directory, this.platform)
        assertNoOtherSameThreadBlobsTx(this.leaseOwner, blobsOwnerKeys, this.directory, { allowSameOwnerKind: '__none__' })
        const blobsLease = acquireBlobsTxLease(this.directory)
        const blobsOwnerEntry = registerSameThreadBlobsTxOwner(blobsOwnerKeys, this.leaseOwner, 'ledger-commit')
        let epoch = null
        let strandedBeginToken = null
        let commitError = null
        let targetPublished = false
        let stagedManifest = null
        let manifestRenamed = false
        let manifestRollbackFailed = false
        const normalizedName = this.fileName.trim().toLowerCase()
        const isNamedLedger = !DEFAULT_RESERVED_LEDGER_FILES.has(normalizedName)
        const assertNoSqliteFormatConflict = () => {
          const sqliteStat = fs.lstatSync(path.join(this.directory, 'workflow.sqlite'), { throwIfNoEntry: false })
          const initStat = fs.lstatSync(path.join(this.directory, '.workflow-init-v1'), { throwIfNoEntry: false })
          if (sqliteStat || initStat) reject('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        }
        try {
          blobsLease.check()
          assertBlobsTxEpochClean(this.directory)
          assertNoSqliteFormatConflict()
          const currentBefore = fs.lstatSync(this.file, { throwIfNoEntry: false, bigint: true })
          if (!samePreImageStat(previousStat, currentBefore)) {
            reject('CAS_CONFLICT')
          }
          // Stage BOTH .transaction-graph-*.tmp AND .workflow-ledgers.json.tmp-*
          // BEFORE invoking prepare() so ENOSPC/EIO during staging never writes a PREPARED witness.
          stageTemp()
          stagedManifest = stageReservedLedgerFileLocked(this.directory, normalizedName, blobsLease)
          if (prepare) {
            const prepared = prepare(copy(previous), copy(next))
            if (prepared && typeof prepared.then === 'function') {
              try { prepared.then(() => {}, () => {}) } catch {}
              reject('ASYNC_STORE_COMMIT_PREPARATION')
            }
          }
          this.checkDirectory()
          lease.check()
          blobsLease.check()
          assertNoSqliteFormatConflict()
          const currentAtPublish = fs.lstatSync(this.file, { throwIfNoEntry: false, bigint: true })
          if (!samePreImageStat(previousStat, currentAtPublish)) {
            reject('CAS_CONFLICT')
          }
          try {
            epoch = beginBlobsTxEpoch(this.directory)
          } catch (beginError) {
            if (beginError?.strandedEpochToken) {
              strandedBeginToken = beginError.strandedEpochToken
            }
            throw beginError
          }
          if (stagedManifest) {
            publishStagedLedgerManifestLocked(this.directory, stagedManifest, blobsLease, () => {
              manifestRenamed = true
            })
          }
          if (previous === null && isNamedLedger) {
            try {
              atomicPublishExclusive(temporary, this.file, {
                onPublished: () => {
                  targetPublished = true
                  temporary = null
                  onRenamed?.(copy(next))
                },
              })
            } catch (pubError) {
              if (pubError?.code === 'EEXIST') reject('CAS_CONFLICT')
              throw pubError
            }
          } else {
            atomicRename(temporary, this.file)
            targetPublished = true
            temporary = null
            onRenamed?.(copy(next))
            syncDirectory(this.directory)
          }
          recordInMemoryReservedLedger(this.directory, normalizedName, this.platform)
        } catch (error) {
          commitError = error
          if (!targetPublished) {
            if (manifestRenamed && stagedManifest) {
              try {
                rollbackReservedLedgerFileLocked(this.directory, normalizedName, stagedManifest.hadManifest, blobsLease)
              } catch {
                manifestRollbackFailed = true
              }
            }
            if (typeof onPrePublishAbort === 'function') {
              try { onPrePublishAbort(error) } catch {}
            }
          }
          throw error
        } finally {
          try {
            if (stagedManifest && !stagedManifest.renamed) {
              try {
                cleanupStagedLedgerManifest(stagedManifest)
              } catch (unlinkErr) {
                if (!commitError) throw unlinkErr
              }
            }
          } finally {
            try {
              if (strandedBeginToken) {
                const dir = this.directory
                const stranded = strandedBeginToken
                blobsLease.deferRelease(() => rollbackStrandedBeginEpoch(dir, stranded))
              } else if (epoch) {
                try {
                  if (manifestRollbackFailed) {
                    markBlobsTxEpochRollbackFailed(this.directory, epoch)
                  } else {
                    finishBlobsTxEpoch(this.directory, epoch)
                  }
                } catch (epochError) {
                  if (!manifestRollbackFailed && !epoch.finished) {
                    blobsLease.deferRelease(() => finishBlobsTxEpoch(this.directory, epoch))
                  }
                  if (!commitError) throw epochError
                }
              }
            } finally {
              unregisterSameThreadBlobsTxOwner(blobsOwnerKeys, blobsOwnerEntry)
              blobsLease.release()
            }
          }
        }
      } else {
        let targetPublished = false
        try {
          stageTemp()
          if (prepare) {
            const prepared = prepare(copy(previous), copy(next))
            if (prepared && typeof prepared.then === 'function') {
              try { prepared.then(() => {}, () => {}) } catch {}
              reject('ASYNC_STORE_COMMIT_PREPARATION')
            }
          }
          this.checkDirectory()
          lease.check()
          // One rename commits plan, state and events together; no separate stale snapshot.
          atomicRename(temporary, this.file)
          targetPublished = true
          temporary = null
          onRenamed?.(copy(next))
          syncDirectory(this.directory)
        } catch (error) {
          if (!targetPublished && typeof onPrePublishAbort === 'function') {
            try { onPrePublishAbort(error) } catch {}
          }
          throw error
        }
      }
      const committed = copy(next)
      if (finalize) {
        const finalized = finalize(copy(committed))
        if (finalized && typeof finalized.then === 'function') {
          try { finalized.then(() => {}, () => {}) } catch {}
          reject('ASYNC_STORE_COMMIT_FINALIZATION')
        }
      }
      return committed
    } finally {
      try {
        if (temporary && temporaryIdentity) {
          try { if (sameFile(temporaryIdentity, fs.lstatSync(temporary, { bigint: true }))) fs.unlinkSync(temporary) }
          catch (error) { if (error.code !== 'ENOENT') throw error }
        }
      } finally { lease.release() }
    }
  }
}
