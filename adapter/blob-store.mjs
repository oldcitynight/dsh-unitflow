// SPDX-License-Identifier: GPL-3.0-only
/**
 * DSH Host Protocol v1 BlobStore implementation.
 *
 * Anchored at config.directory and works seamlessly over BOTH:
 * - workflow.sqlite (via workflow-io.mjs / WorkflowDatabase)
 * - POSIX private files mode (O_NOFOLLOW, 0o600/0o700, atomic temp+fsync+rename,
 *   symlink-escape rejection via realpathSync)
 */
import { openNoFollow, syncDirectory as syncDir, atomicRename, atomicPublishExclusive, isWindowsDevice, pathContains, relativeWithin } from '../platform/fs.mjs'
import {
  acquireFileLease,
  assertBlobsTxEpochClean,
  assertNoOtherSameThreadBlobsTx,
  beginBlobsTxEpoch,
  BLOBS_TX_PIN_DIR_RE,
  blobsTxOwnerKeys,
  drainPendingFileLease,
  findSameThreadBlobsTxOwner,
  finishBlobsTxEpoch,
  flushPendingFileLeases,
  hasLiveBlobsTxWriter,
  hasPendingFileLeases,
  isInMemoryReservedLedgerKey,
  isReservedLedgerKey,
  markBlobsTxEpochRollbackFailed,
  readBlobsTxEpoch,
  registerSameThreadBlobsTxOwner,
  rollbackStrandedBeginEpoch,
  sameBlobsTxEpoch,
  unregisterSameThreadBlobsTxOwner,
} from '../platform/store.mjs'
import { AsyncLocalStorage } from 'node:async_hooks'
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import {
  hasStored,
  isReservedPhysicalStorageKey,
  namesStored,
  readStored,
  statStored,
  unlinkStored,
  workflowLocation,
  writeStored,
} from '../workflow-io.mjs'
import { storageError } from '../workflow-database.mjs'

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8')
const blobTxContext = new AsyncLocalStorage()
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER)

function assertNotRejectedBlobAsync() {
  for (let scope = blobTxContext.getStore(); scope; scope = scope.parent) {
    if (scope.rejectedAsync) {
      storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    }
  }
}

function activeFilesTxFrame(owner, rootDir, start = blobTxContext.getStore()) {
  for (let scope = start; scope; scope = scope.parent) {
    if (scope.active && scope.owner === owner && scope.rootDir === rootDir) return scope
  }
  return null
}

function isDbTombstoned(db, key) {
  return Boolean(db?.hasTombstone?.(key) || db?.isPendingPhysicalDelete?.(key))
}

function normalizeJsonSafeInt(value) {
  if (value === undefined || value === null) return undefined
  if (typeof value === 'bigint') {
    return value >= -MAX_SAFE_BIGINT && value <= MAX_SAFE_BIGINT ? Number(value) : value.toString()
  }
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) ? value : String(value)
  }
  return String(value)
}

function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

function isOutsideRoot(rel) {
  return rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)
}

function normalizeKey(raw, { allowEmpty = false, preserveBackslash = false } = {}) {
  if (typeof raw !== 'string') storageError('BLOB_KEY_INVALID')
  const normalized = preserveBackslash ? raw : raw.replaceAll('\\', '/')
  const trimmed = normalized.replace(/^\/+|\/+$/g, '')
  if (!trimmed) {
    if (allowEmpty) return ''
    storageError('BLOB_KEY_INVALID')
  }
  const parts = trimmed.split('/')
  for (const part of parts) {
    if (!part || isWindowsDevice(part) || part.includes(':') || part === '.' || part === '..' || part.includes('\0')) {
      storageError('BLOB_KEY_ESCAPE')
    }
  }
  return parts.join('/')
}


function ensurePrivateDirectoryChain(rootDir, targetDir, createdDirs = null) {
  fs.mkdirSync(rootDir, { recursive: true, mode: 0o700 })
  const rootReal = fs.realpathSync(rootDir)
  const rel = path.relative(rootDir, targetDir)
  if (isOutsideRoot(rel)) storageError('BLOB_KEY_ESCAPE')
  let cursor = rootDir
  let realCursor = rootReal
  for (const segment of rel ? rel.split(path.sep) : []) {
    cursor = path.join(cursor, segment)
    let st = fs.lstatSync(cursor, { throwIfNoEntry: false })
    if (!st) {
      let created = false
      try {
        fs.mkdirSync(cursor, { mode: 0o700 })
        created = true
      } catch (error) {
        if (error.code !== 'EEXIST') throw error
        st = fs.lstatSync(cursor, { throwIfNoEntry: false })
        if (!st || st.isSymbolicLink() || !st.isDirectory()) {
          storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        }
      }
      if (created) {
        createdDirs?.push(cursor)
        syncDir(path.dirname(cursor))
      }
    } else if (st.isSymbolicLink() || !st.isDirectory()) {
      storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    const nextReal = fs.realpathSync(cursor)
    if (nextReal !== path.join(realCursor, segment)) {
      storageError('BLOB_KEY_ESCAPE')
    }
    realCursor = nextReal
  }
  return rootReal
}

function verifyNoSymlinkEscape(rootDir, fullPath, { allowMissingLeaf = false, allowNonDirAncestor = false } = {}) {
  const rootReal = fs.existsSync(rootDir) ? fs.realpathSync(rootDir) : path.resolve(rootDir)
  const rel = path.relative(rootDir, fullPath)
  if (isOutsideRoot(rel)) storageError('BLOB_KEY_ESCAPE')
  if (!rel) return rootReal
  const segments = rel.split(path.sep)
  let cursor = rootDir
  for (let i = 0; i < segments.length; i++) {
    cursor = path.join(cursor, segments[i])
    const isLeaf = i === segments.length - 1
    let st
    try {
      st = fs.lstatSync(cursor, { throwIfNoEntry: false })
    } catch (err) {
      if (allowNonDirAncestor && err?.code === 'ENOTDIR') return rootReal
      throw err
    }
    if (!st) {
      if (allowMissingLeaf) return rootReal
      return rootReal
    }
    if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (!isLeaf && !st.isDirectory()) {
      if (allowNonDirAncestor && st.isFile()) return rootReal
      storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    const real = fs.realpathSync(cursor)
    const expectedPrefix = rootReal + path.sep
    if (real !== rootReal && !real.startsWith(expectedPrefix)) {
      storageError('BLOB_KEY_ESCAPE')
    }
  }
  return rootReal
}

function openPinnedReadFd(fullPath, { bigint = false } = {}) {
  let fd = openNoFollow(fullPath, fs.constants.O_RDONLY)
  try {
    const stat = bigint ? fs.fstatSync(fd, { bigint: true }) : fs.fstatSync(fd)
    if (!stat.isFile()) {
      storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    const owned = fd
    fd = null
    return { fd: owned, stat }
  } finally {
    if (fd !== null) {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
  }
}

function acquireExclusivePublishLease(lockPath, timeoutMs = 5000) {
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
        throw Object.assign(new Error(`EBUSY: exclusive blob publish lock busy: ${lockPath}`), { code: 'EBUSY' })
      }
      Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
    }
  }
}

export function exclusivePublishLockPath(fullPath) {
  const foldedBase = path.basename(fullPath).normalize('NFC').toLowerCase()
  return path.join(
    path.dirname(fullPath),
    `.exclusive-publish-${sha256Hex(Buffer.from(foldedBase)).slice(0, 16)}.lock`,
  )
}

function unlinkPhysicalRegularFileIfPresent(rootDir, fullPath, normKey, { ignoreBusy = false, allowReservedLedger = false } = {}) {
  if (!normKey || isReservedPhysicalStorageKey(normKey) || (!allowReservedLedger && isReservedLedgerKey(rootDir, normKey))) {
    storageError('WORKFLOW_STORAGE_RESERVED_PATH')
  }
  verifyNoSymlinkEscape(rootDir, fullPath, { allowMissingLeaf: true })
  const st = fs.lstatSync(fullPath, { throwIfNoEntry: false })
  if (!st) return false
  if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  if (!st.isFile()) return false
  try {
    fs.unlinkSync(fullPath)
    syncDir(path.dirname(fullPath))
    return true
  } catch (error) {
    if (error.code === 'ENOENT') return false
    if (ignoreBusy && ['EBUSY', 'EPERM', 'EACCES'].includes(error.code)) return false
    throw error
  }
}

const READ_ONLY_FALLBACK_CODES = new Set(['EACCES', 'EPERM', 'EROFS'])

function lstatSafe(target, { ignoreNotDir = false, bigint = false } = {}) {
  try {
    return fs.lstatSync(target, bigint ? { throwIfNoEntry: false, bigint: true } : { throwIfNoEntry: false })
  } catch (error) {
    if (ignoreNotDir && error?.code === 'ENOTDIR') return undefined
    throw error
  }
}

function foldedBucketKey(relKey) {
  return relKey.normalize('NFC').toLowerCase()
}

function warmDirectoryChainCaseSensitivity(rootDir, relKey, cache = null) {
  const parts = relKey.split('/')
  let parentDir = rootDir
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i]
    isDirectoryCaseInsensitive(parentDir, cache)
    isDirectoryUnicodeNormalizing(parentDir, seg, cache)
    if (i + 1 < parts.length) {
      parentDir = path.join(parentDir, seg)
    }
  }
}

function canonicalPreImageKey(rootDir, relKey, cache = null) {
  const parts = relKey.split('/')
  const canonicalParts = []
  let parentDir = rootDir
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i]
    // Probe case-insensitivity and Unicode NFC normalization INDEPENDENTLY
    // (e.g. NTFS is case-insensitive yet distinguishes NFC vs NFD filenames).
    const ci = isDirectoryCaseInsensitive(parentDir, cache)
    const unorm = isDirectoryUnicodeNormalizing(parentDir, seg, cache)
    let part = seg
    if (unorm) part = part.normalize('NFC')
    if (ci) part = part.toLowerCase()
    canonicalParts.push(part)
    if (i + 1 < parts.length) {
      parentDir = path.join(parentDir, seg)
    }
  }
  return canonicalParts.join('/')
}

function sameFileIdentity(a, b) {
  if (!a || !b) return false
  return a.dev === b.dev && a.ino === b.ino
}

function extractPosixMode(rawMode) {
  if (typeof rawMode === 'bigint') return Number(rawMode & 0o7777n)
  if (typeof rawMode === 'number' && Number.isFinite(rawMode)) return rawMode & 0o7777
  return 0o600
}

function flipCaseName(name) {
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

function isDirectoryCaseInsensitive(parentDir, cache = null) {
  const dirStat = lstatSafe(parentDir, { bigint: true })
  if (!dirStat || dirStat.isSymbolicLink() || !dirStat.isDirectory()) return false
  const cacheKey = `${parentDir}\0${dirStat.dev}:${dirStat.ino}`
  const idKey = `id:${dirStat.dev}:${dirStat.ino}`
  if (cache?.has(cacheKey)) return cache.get(cacheKey)
  if (cache?.has(idKey)) return cache.get(idKey)
  const record = value => {
    cache?.set(cacheKey, value)
    cache?.set(idKey, value)
    return value
  }
  let entries
  try {
    entries = fs.readdirSync(parentDir)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
    throw error
  }
  // 1. If ANY two distinct entries in parentDir fold to the same lowercase
  //    string (WITHOUT NFC normalization, so NFC & NFD coexisting on NTFS do
  //    NOT falsely look case-sensitive), parentDir is PROVEN case-sensitive!
  const seenFolded = new Map()
  const entrySet = new Set(entries)
  for (const name of entries) {
    const folded = name.toLowerCase()
    const prev = seenFolded.get(folded)
    if (prev !== undefined && prev !== name) {
      return record(false)
    }
    seenFolded.set(folded, name)
  }
  // 2. Otherwise probe any existing non-reserved entry containing a cased letter
  //    (preferring ASCII [a-zA-Z]). NEVER hardcode win32/darwin -> true!
  const candidates = []
  for (const name of entries) {
    if (isReservedPhysicalStorageKey(name)) continue
    if (/[a-zA-Z]/.test(name)) candidates.unshift(name)
    else if (flipCaseName(name) !== null) candidates.push(name)
  }
  for (const name of candidates) {
    const flipped = flipCaseName(name)
    if (!flipped || flipped === name) continue
    if (entrySet.has(flipped)) {
      return record(false)
    }
    const stEntry = lstatSafe(path.join(parentDir, name), { bigint: true })
    if (!stEntry) continue
    const stFlipped = lstatSafe(path.join(parentDir, flipped), { bigint: true })
    if (!stFlipped) {
      return record(false)
    }
    if (sameFileIdentity(stEntry, stFlipped)) {
      return record(true)
    }
    return record(false)
  }
  // 3. No cased entry in parentDir: fall back conservatively to false WITHOUT
  //    caching so the next call after a cased file is written probes accurately.
  return false
}

function isDirectoryUnicodeNormalizing(parentDir, seg = null, cache = null) {
  const dirStat = lstatSafe(parentDir, { bigint: true })
  if (!dirStat || dirStat.isSymbolicLink() || !dirStat.isDirectory()) return false
  const cacheKey = `unorm:${parentDir}\0${dirStat.dev}:${dirStat.ino}`
  const idKey = `unorm-id:${dirStat.dev}:${dirStat.ino}`
  if (cache?.has(cacheKey)) return cache.get(cacheKey)
  if (cache?.has(idKey)) return cache.get(idKey)
  const record = value => {
    cache?.set(cacheKey, value)
    cache?.set(idKey, value)
    return value
  }
  let entries
  try {
    entries = fs.readdirSync(parentDir)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
    throw error
  }
  // 1. If ANY two distinct entries in parentDir share the same NFC form
  //    (e.g. NFC 'Caf\u00e9' and NFD 'Cafe\u0301' coexist), parentDir is PROVEN
  //    NOT Unicode-normalizing.
  const seenNfc = new Map()
  const entrySet = new Set(entries)
  for (const name of entries) {
    const nfc = name.normalize('NFC')
    const prev = seenNfc.get(nfc)
    if (prev !== undefined && prev !== name) {
      return record(false)
    }
    seenNfc.set(nfc, name)
  }
  // 2. Probe candidate names whose NFC and NFD representations differ.
  const candidates = []
  const seenCand = new Set()
  const addCand = name => {
    if (typeof name !== 'string' || !name || seenCand.has(name)) return
    if (name.normalize('NFC') === name.normalize('NFD')) return
    seenCand.add(name)
    candidates.push(name)
  }
  addCand(seg)
  for (const name of entries) {
    if (isReservedPhysicalStorageKey(name)) continue
    addCand(name)
  }
  for (const name of candidates) {
    const nfc = name.normalize('NFC')
    const nfd = name.normalize('NFD')
    if (nfc === nfd) continue
    if (entrySet.has(nfc) && entrySet.has(nfd)) {
      return record(false)
    }
    const stNfc = lstatSafe(path.join(parentDir, nfc), { bigint: true })
    const stNfd = lstatSafe(path.join(parentDir, nfd), { bigint: true })
    if (!stNfc && !stNfd) continue
    if (!stNfc || !stNfd) {
      return record(false)
    }
    if (sameFileIdentity(stNfc, stNfd)) {
      return record(true)
    }
    return record(false)
  }
  // 3. No NFC/NFD-distinguishable entry exists in parentDir yet: fall back
  //    conservatively to false WITHOUT caching so a later probe succeeds.
  return false
}

function keysAliasInFilesTx(rootDir, relA, relB, cache = null) {
  if (relA === relB) return true
  return canonicalPreImageKey(rootDir, relA, cache) === canonicalPreImageKey(rootDir, relB, cache)
}

function writeAtomicPosixFile(rootDir, fullPath, buf, { exclusive = false, mode = 0o600, createdDirs = null, onPublished = null } = {}) {
  const parent = path.dirname(fullPath)
  ensurePrivateDirectoryChain(rootDir, parent, createdDirs)
  const existing = fs.lstatSync(fullPath, { throwIfNoEntry: false })
  if (existing) {
    if (existing.isSymbolicLink() || !existing.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (exclusive) {
      const error = Object.assign(new Error(`EEXIST: blob already exists: ${fullPath}`), { code: 'EEXIST' })
      throw error
    }
  }
  const tmp = path.join(parent, `.tmp-${process.pid}-${randomUUID()}`)
  const targetMode = mode !== undefined ? (mode & 0o7777) : 0o600
  const createMode = process.platform === 'win32' ? (targetMode & 0o777) : 0o600
  let fd = openNoFollow(
    tmp,
    fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
    createMode,
  )
  let tmpRemoved = false
  try {
    try {
      fs.writeFileSync(fd, buf)
      if (process.platform !== 'win32' && mode !== undefined) {
        fs.fchmodSync(fd, targetMode)
      }
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
    const lockPath = exclusivePublishLockPath(fullPath)
    // Serialize ALL POSIX publishes (hard-link exclusive, kernel-atomic
    // non-replacing fallback, and ordinary replacement) under the same per-key
    // exclusive file lease (strictly inner to store-wide `.blobs-tx.lock`).
    const lease = acquireExclusivePublishLease(lockPath)
    try {
      lease.check()
      verifyNoSymlinkEscape(rootDir, fullPath, { allowMissingLeaf: true })
      const current = fs.lstatSync(fullPath, { throwIfNoEntry: false })
      if (current) {
        if (current.isSymbolicLink() || !current.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (exclusive) {
          throw Object.assign(new Error(`EEXIST: blob already exists: ${fullPath}`), { code: 'EEXIST' })
        }
      }
      if (exclusive) {
        lease.check()
        atomicPublishExclusive(tmp, fullPath, {
          onPublished: () => { onPublished?.() },
        })
        tmpRemoved = true
        return
      }
      lease.check()
      atomicRename(tmp, fullPath)
      tmpRemoved = true
      onPublished?.()
      syncDir(parent)
    } finally {
      lease.release()
    }
  } finally {
    if (fd !== null) {
      const cur = fd
      fd = null
      try { fs.closeSync(cur) } catch {}
    }
    if (!tmpRemoved) {
      try { fs.unlinkSync(tmp) } catch {}
    }
  }
}

function removePreImageEntry(frame, folded, entry) {
  if (!frame || !entry) return
  const bucket = frame.preImages.get(folded)
  if (!bucket) return
  const idx = bucket.indexOf(entry)
  if (idx !== -1) bucket.splice(idx, 1)
  if (bucket.length === 0) frame.preImages.delete(folded)
}

const HARDLINK_PIN_FALLBACK_CODES = new Set(['EMLINK', 'EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EXDEV'])
const BLOBS_TX_PIN_FILE_RE = /^pin-\d+$/
const RFC4122_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/

function ensureFilesTxHardLinkPin(rootDir, full, stat, bytes, txPins, restoredHardLinks) {
  if (!txPins || !stat || (stat.nlink ?? 1n) <= 1n) return
  if (stat.dev === null || stat.dev === undefined || stat.ino === null || stat.ino === undefined) return
  const rawKey = `${stat.dev}:${stat.ino}`
  const orig = restoredHardLinks?.origByRestored.get(rawKey) ?? { key: rawKey, dev: stat.dev, ino: stat.ino }
  const existing = txPins.byOrigKey.get(orig.key)
  if (existing) {
    const pinSt = lstatSafe(existing.pinPath, { bigint: true })
    if (pinSt && !pinSt.isSymbolicLink() && pinSt.isFile() && pinSt.dev === existing.dev && pinSt.ino === existing.ino) {
      return
    }
    txPins.byOrigKey.delete(orig.key)
  }
  if (!txPins.pinDirCreated) {
    fs.mkdirSync(txPins.pinDir, { mode: 0o700 })
    txPins.pinDirCreated = true
  }
  const pinPath = path.join(txPins.pinDir, `pin-${++txPins.nextId}`)
  try {
    fs.linkSync(full, pinPath)
  } catch (err) {
    if (HARDLINK_PIN_FALLBACK_CODES.has(err?.code)) {
      txPins.failedOrigKeys.add(orig.key)
      return
    }
    throw err
  }
  const pinSt = lstatSafe(pinPath, { bigint: true })
  if (!pinSt || pinSt.isSymbolicLink() || !pinSt.isFile() || pinSt.dev !== stat.dev || pinSt.ino !== stat.ino) {
    try { fs.unlinkSync(pinPath) } catch {}
    txPins.failedOrigKeys.add(orig.key)
    return
  }
  txPins.byOrigKey.set(orig.key, {
    pinPath,
    dev: stat.dev,
    ino: stat.ino,
    size: bytes.length,
    mode: extractPosixMode(stat.mode),
    bytes,
  })
}

function cleanupFilesTxPins(rootDir, txPins) {
  if (!txPins || !txPins.pinDirCreated) return
  let cleanupError = null
  for (const rec of txPins.byOrigKey.values()) {
    try {
      fs.unlinkSync(rec.pinPath)
    } catch (err) {
      if (err?.code !== 'ENOENT' && !cleanupError) cleanupError = err
    }
  }
  txPins.byOrigKey.clear()
  try {
    for (const name of fs.readdirSync(txPins.pinDir)) {
      if (!BLOBS_TX_PIN_FILE_RE.test(name)) continue
      const childFull = path.join(txPins.pinDir, name)
      const childSt = lstatSafe(childFull)
      if (!childSt || childSt.isSymbolicLink() || !childSt.isFile()) continue
      try {
        fs.unlinkSync(childFull)
      } catch (err) {
        if (err?.code !== 'ENOENT' && !cleanupError) cleanupError = err
      }
    }
  } catch (err) {
    if (err?.code !== 'ENOENT' && !cleanupError) cleanupError = err
  }
  try {
    fs.rmdirSync(txPins.pinDir)
    syncDir(rootDir)
  } catch (err) {
    if (err?.code !== 'ENOENT' && !cleanupError) cleanupError = err
  }
  txPins.pinDirCreated = false
  if (cleanupError) throw cleanupError
}

function sweepStaleBlobsTxPins(rootDir) {
  let entries
  try {
    entries = fs.readdirSync(rootDir, { withFileTypes: true })
  } catch (err) {
    if (err?.code === 'ENOENT') return
    throw err
  }
  let removedAny = false
  for (const entry of entries) {
    if (!BLOBS_TX_PIN_DIR_RE.test(entry.name)) continue
    const full = path.join(rootDir, entry.name)
    const st = lstatSafe(full)
    if (!st || st.isSymbolicLink() || !st.isDirectory()) continue
    try {
      const children = fs.readdirSync(full)
      const pinFilesToUnlink = []
      let allSafePinFiles = true
      for (const child of children) {
        if (!BLOBS_TX_PIN_FILE_RE.test(child)) {
          allSafePinFiles = false
          break
        }
        const childFull = path.join(full, child)
        const childSt = lstatSafe(childFull)
        if (!childSt) continue
        if (childSt.isSymbolicLink() || !childSt.isFile()) {
          allSafePinFiles = false
          break
        }
        pinFilesToUnlink.push(childFull)
      }
      if (!allSafePinFiles) continue
      for (const childFull of pinFilesToUnlink) {
        try { fs.unlinkSync(childFull) } catch (err) { if (err?.code !== 'ENOENT') throw err }
      }
      fs.rmdirSync(full)
      removedAny = true
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err
    }
  }
  if (removedAny) syncDir(rootDir)
}

function captureFilesTxPreImage(frame, norm, full, txPins = null, restoredHardLinks = null) {
  if (!frame) return null
  const folded = foldedBucketKey(norm)
  let bucket = frame.preImages.get(folded)
  if (bucket) {
    // NEVER reuse an entry with mutated === false (e.g. a prior failed exclusive write).
    const exact = bucket.find(
      entry => entry.mutated && (entry.norm === norm || entry.aliases.has(norm) || entry.createdAliases.has(norm)),
    )
    if (exact) {
      return { entry: exact, folded, isNew: false, commitAlias: null }
    }
    const stFull = lstatSafe(full, { bigint: true })
    for (const entry of bucket) {
      if (!entry.mutated) continue
      // NEVER merge two distinct keys solely because their (dev, ino) matched
      // (which would alias distinct hard links on case-sensitive filesystems!).
      // Alias ONLY when keys share the same parent directory and folded basename
      // AND that specific parent directory is proven case-insensitive.
      if (keysAliasInFilesTx(frame.rootDir, entry.norm, norm, frame.dirCaseCache)) {
        return {
          entry,
          folded,
          isNew: false,
          commitAlias: () => {
            if (!stFull && entry.existed) entry.createdAliases.set(norm, full)
            else entry.aliases.set(norm, full)
          },
        }
      }
    }
  } else {
    bucket = []
    frame.preImages.set(folded, bucket)
  }
  const st = lstatSafe(full, { bigint: true })
  if (!st) {
    const entry = {
      existed: false,
      norm,
      full,
      dev: null,
      ino: null,
      nlink: 0n,
      currentDev: null,
      currentIno: null,
      mutated: false,
      aliases: new Map([[norm, full]]),
      createdAliases: new Map(),
    }
    bucket.push(entry)
    return { entry, folded, isNew: true, commitAlias: null }
  }
  if (st.isSymbolicLink() || !st.isFile()) return null
  // Probe and cache directory chain case-sensitivity & Unicode normalization while this entry is still on disk.
  warmDirectoryChainCaseSensitivity(frame.rootDir, norm, frame.dirCaseCache)
  const { fd, stat } = openPinnedReadFd(full, { bigint: true })
  let bytes
  try {
    bytes = fs.readFileSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  // Pin pre-existing hard-linked regular files (nlink > 1) BEFORE mutating or unlinking
  // so the OS can never recycle the freed inode number during the tx AND rollback can
  // restore exact original inode identity even when surviving links live outside rootDir.
  ensureFilesTxHardLinkPin(frame.rootDir, full, stat, bytes, txPins, restoredHardLinks)
  const entry = {
    existed: true,
    norm,
    full,
    bytes,
    mode: extractPosixMode(stat.mode),
    dev: stat.dev,
    ino: stat.ino,
    nlink: stat.nlink ?? 1n,
    currentDev: stat.dev,
    currentIno: stat.ino,
    mutated: false,
    aliases: new Map([[norm, full]]),
    createdAliases: new Map(),
  }
  bucket.push(entry)
  return { entry, folded, isNew: true, commitAlias: null }
}

const EXCLUSIVE_PUBLISH_LOCK_RE = /^\.exclusive-publish-[a-f0-9]{16}\.lock(?:\.gate)?$/

function linkAtomicPosixFile(rootDir, sourceFull, targetFull) {
  const parent = path.dirname(targetFull)
  ensurePrivateDirectoryChain(rootDir, parent, null)
  const existing = fs.lstatSync(targetFull, { throwIfNoEntry: false })
  if (existing && (existing.isSymbolicLink() || !existing.isFile())) {
    storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  }
  const tmpLink = path.join(parent, `.tmp-${process.pid}-${randomUUID()}`)
  let tmpRemoved = false
  try {
    fs.linkSync(sourceFull, tmpLink)
    const lockPath = exclusivePublishLockPath(targetFull)
    const lease = acquireExclusivePublishLease(lockPath)
    try {
      lease.check()
      verifyNoSymlinkEscape(rootDir, targetFull, { allowMissingLeaf: true })
      const current = fs.lstatSync(targetFull, { throwIfNoEntry: false })
      if (current && (current.isSymbolicLink() || !current.isFile())) {
        storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      }
      lease.check()
      atomicRename(tmpLink, targetFull)
      tmpRemoved = true
      syncDir(parent)
    } finally {
      lease.release()
    }
  } finally {
    if (!tmpRemoved) {
      try { fs.unlinkSync(tmpLink) } catch {}
    }
  }
}

function findSurvivingHardLinkInRoot(rootDir, dev, ino, expectedSize, expectedMode, excludedFullPaths, preferredParentDir, expectedBytes = null) {
  const shallowCheckedFiles = new Set()
  const deepVisitedDirs = new Set()
  const matchesTarget = (fullPath, st) => {
    if (excludedFullPaths.has(fullPath)) return false
    if (!st || st.isSymbolicLink() || !st.isFile()) return false
    if (st.dev !== dev || st.ino !== ino || st.size !== BigInt(expectedSize) || extractPosixMode(st.mode) !== expectedMode) {
      return false
    }
    if (expectedBytes !== null && expectedBytes !== undefined) {
      try {
        const { fd, stat } = openPinnedReadFd(fullPath, { bigint: true })
        try {
          if (stat.dev !== dev || stat.ino !== ino || stat.size !== BigInt(expectedSize) || extractPosixMode(stat.mode) !== expectedMode) {
            return false
          }
          const actual = fs.readFileSync(fd)
          if (!actual.equals(expectedBytes)) return false
        } finally {
          fs.closeSync(fd)
        }
      } catch (err) {
        if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') return false
        throw err
      }
    }
    return true
  }
  const scanShallow = (dirPath, relPrefix) => {
    let entries
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true })
    } catch (error) {
      if (error?.code === 'ENOENT') return null
      throw error
    }
    for (const entry of entries) {
      const childRel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name
      if (isReservedPhysicalStorageKey(childRel)) continue
      const childFull = path.join(dirPath, entry.name)
      const st = lstatSafe(childFull, { bigint: true })
      if (!st || st.isSymbolicLink()) continue
      if (st.isFile()) {
        shallowCheckedFiles.add(childFull)
        if (matchesTarget(childFull, st)) return childFull
      }
    }
    return null
  }
  if (preferredParentDir && preferredParentDir !== rootDir) {
    const relPref = path.relative(rootDir, preferredParentDir)
    if (relPref && !isOutsideRoot(relPref)) {
      const hit = scanShallow(preferredParentDir, relPref.split(path.sep).join('/'))
      if (hit) return hit
    }
  }
  // Iterative breadth-first traversal with NO arbitrary directory count cap;
  // cycle detection via (dev, ino) guarantees termination cleanly.
  const queue = [{ dirPath: rootDir, relPrefix: '' }]
  for (let head = 0; head < queue.length; head++) {
    const { dirPath, relPrefix } = queue[head]
    const dirSt = lstatSafe(dirPath, { bigint: true })
    const dirKey = dirSt ? `${dirSt.dev}:${dirSt.ino}` : dirPath
    if (deepVisitedDirs.has(dirKey)) continue
    deepVisitedDirs.add(dirKey)
    let entries
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true })
    } catch (error) {
      if (error?.code === 'ENOENT') continue
      throw error
    }
    for (const entry of entries) {
      const childRel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name
      if (isReservedPhysicalStorageKey(childRel)) continue
      const childFull = path.join(dirPath, entry.name)
      if (shallowCheckedFiles.has(childFull)) continue
      const st = lstatSafe(childFull, { bigint: true })
      if (!st || st.isSymbolicLink()) continue
      if (st.isFile()) {
        if (matchesTarget(childFull, st)) return childFull
      } else if (st.isDirectory()) {
        queue.push({ dirPath: childFull, relPrefix: childRel })
      }
    }
  }
  return null
}

function tryRemoveCreatedEmptyDir(dir) {
  try {
    const entries = fs.readdirSync(dir)
    if (entries.length > 0 && entries.every(name => EXCLUSIVE_PUBLISH_LOCK_RE.test(name))) {
      for (const name of entries) {
        const lockFile = path.join(dir, name)
        const st = fs.lstatSync(lockFile, { throwIfNoEntry: false })
        if (st && !st.isSymbolicLink() && st.isFile() && st.size === 0) {
          try { fs.unlinkSync(lockFile) } catch (err) { if (err.code !== 'ENOENT') throw err }
        }
      }
    }
    fs.rmdirSync(dir)
    syncDir(path.dirname(dir))
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error
  }
}

function rollbackFilesTxFrame(rootDir, frame, restoredHardLinks = null, txPins = null) {
  const rollbackErrors = []
  const allEntries = []
  for (const bucket of frame.preImages.values()) {
    for (const snap of bucket) allEntries.push(snap)
  }
  // Phase 1: remove newly created files first so any newly created parent
  // directories (including ones replacing a previously deleted regular file)
  // become empty before Phase 2 removes them.
  for (const snap of allEntries) {
    if (!snap.mutated) continue
    if (!snap.existed) {
      for (const [aliasNorm, aliasFull] of snap.aliases) {
        try {
          unlinkPhysicalRegularFileIfPresent(rootDir, aliasFull, aliasNorm)
        } catch (err) {
          rollbackErrors.push(err)
        }
      }
    } else if (snap.createdAliases.size > 0) {
      for (const [aliasNorm, aliasFull] of snap.createdAliases) {
        if (aliasFull === snap.full) continue
        try {
          unlinkPhysicalRegularFileIfPresent(rootDir, aliasFull, aliasNorm)
        } catch (err) {
          rollbackErrors.push(err)
        }
      }
    }
  }
  // Phase 2: remove newly created empty directories strictly deepest-first.
  const uniqueDirs = [...new Set(frame.createdDirs)].sort((a, b) => {
    const depthDiff = b.split(path.sep).length - a.split(path.sep).length
    return depthDiff !== 0 ? depthDiff : b.length - a.length
  })
  for (const dir of uniqueDirs) {
    try {
      tryRemoveCreatedEmptyDir(dir)
    } catch (err) {
      rollbackErrors.push(err)
    }
  }
  // Phase 3: restore overwritten or deleted pre-existing files with original
  // bytes, POSIX mode, and hard-link inode identity.
  const resolveOrigIdentity = (dev, ino) => {
    const rawKey = `${dev}:${ino}`
    const mapped = restoredHardLinks?.origByRestored.get(rawKey)
    if (mapped) return mapped
    return { key: rawKey, dev, ino }
  }
  const recordRestoredAnchor = (orig, fullPath, bytes, mode) => {
    if (!restoredHardLinks) return
    const st = lstatSafe(fullPath, { bigint: true })
    if (!st || st.isSymbolicLink() || !st.isFile()) return
    const rec = {
      full: fullPath,
      dev: st.dev,
      ino: st.ino,
      size: bytes.length,
      mode,
      bytes,
    }
    let list = restoredHardLinks.anchors.get(orig.key)
    if (!list) {
      list = []
      restoredHardLinks.anchors.set(orig.key, list)
    }
    const existingIdx = list.findIndex(item => item.full === fullPath)
    if (existingIdx !== -1) list[existingIdx] = rec
    else list.push(rec)
    const restoredKey = `${st.dev}:${st.ino}`
    if (restoredKey !== orig.key) {
      restoredHardLinks.origByRestored.set(restoredKey, orig)
    }
  }
  const findRestoredHardLinkAnchor = (origKey, first, excluded) => {
    const list = restoredHardLinks?.anchors.get(origKey)
    if (!list || list.length === 0) return null
    for (const rec of list) {
      if (excluded.has(rec.full)) continue
      if (rec.mode !== first.mode || !rec.bytes.equals(first.bytes)) continue
      const st = lstatSafe(rec.full, { bigint: true })
      if (!st || st.isSymbolicLink() || !st.isFile()) continue
      if (
        st.dev !== rec.dev
        || st.ino !== rec.ino
        || st.size !== BigInt(first.bytes.length)
        || extractPosixMode(st.mode) !== first.mode
      ) {
        continue
      }
      const { fd, stat: pinnedSt } = openPinnedReadFd(rec.full, { bigint: true })
      let actual
      try {
        actual = fs.readFileSync(fd)
      } finally {
        fs.closeSync(fd)
      }
      if (
        pinnedSt.dev === rec.dev
        && pinnedSt.ino === rec.ino
        && pinnedSt.size === BigInt(first.bytes.length)
        && extractPosixMode(pinnedSt.mode) === first.mode
        && Buffer.compare(actual, first.bytes) === 0
      ) {
        return rec.full
      }
    }
    return null
  }
  const restoreGroups = new Map()
  const ungrouped = []
  for (const snap of allEntries) {
    if (!snap.mutated || !snap.existed) continue
    if (snap.dev !== null && snap.dev !== undefined && snap.ino !== null && snap.ino !== undefined) {
      const orig = resolveOrigIdentity(snap.dev, snap.ino)
      let entry = restoreGroups.get(orig.key)
      if (!entry) {
        entry = { orig, group: [] }
        restoreGroups.set(orig.key, entry)
      }
      entry.group.push(snap)
    } else {
      ungrouped.push(snap)
    }
  }
  for (const { orig, group } of restoreGroups.values()) {
    const hasPriorAnchor = Boolean(restoredHardLinks?.anchors.has(orig.key))
    const hasPin = Boolean(txPins?.byOrigKey.has(orig.key))
    const isHardLinkGroup = group.length > 1 || group.some(snap => (snap.nlink ?? 1n) > 1n) || hasPriorAnchor || hasPin
    let anchorPath = null
    if (isHardLinkGroup) {
      const first = group[0]
      const groupExcluded = new Set(group.map(snap => snap.full))
      let pinInodeMutated = false
      const pinRec = txPins?.byOrigKey.get(orig.key) ?? null
      if (pinRec && pinRec.mode === first.mode && Buffer.compare(pinRec.bytes, first.bytes) === 0) {
        try {
          const { fd, stat: pinSt } = openPinnedReadFd(pinRec.pinPath, { bigint: true })
          let pinBytes
          try {
            pinBytes = fs.readFileSync(fd)
          } finally {
            fs.closeSync(fd)
          }
          if (pinSt.dev === pinRec.dev && pinSt.ino === pinRec.ino) {
            if (
              pinSt.size === BigInt(first.bytes.length)
              && extractPosixMode(pinSt.mode) === first.mode
              && Buffer.compare(pinBytes, first.bytes) === 0
            ) {
              anchorPath = pinRec.pinPath
            } else {
              pinInodeMutated = true
              rollbackErrors.push(Object.assign(
                new Error(`WORKFLOW_STORAGE_HARDLINK_ROLLBACK_FAILED: pinned hard-link inode ${orig.key} changed in-place`),
                { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
              ))
            }
          }
        } catch (err) {
          if (err?.code !== 'ENOENT') rollbackErrors.push(err)
        }
      }
      if (pinInodeMutated) continue
      if (!anchorPath) {
        const scanExcluded = new Set(groupExcluded)
        if (txPins?.mutatedFullPaths) {
          for (const mutatedPath of txPins.mutatedFullPaths) scanExcluded.add(mutatedPath)
        }
        try {
          anchorPath = findSurvivingHardLinkInRoot(
            rootDir,
            orig.dev,
            orig.ino,
            first.bytes.length,
            first.mode,
            scanExcluded,
            path.dirname(first.full),
            first.bytes,
          )
        } catch (err) {
          rollbackErrors.push(err)
        }
      }
      if (!anchorPath) {
        try {
          anchorPath = findRestoredHardLinkAnchor(orig.key, first, groupExcluded)
        } catch (err) {
          rollbackErrors.push(err)
        }
      }
      if (!anchorPath) {
        let maxOrigNlink = 1n
        const accountedPaths = new Set()
        for (const snap of group) {
          if ((snap.nlink ?? 1n) > maxOrigNlink) maxOrigNlink = snap.nlink
          accountedPaths.add(snap.full)
        }
        for (let enclosing = frame.parent; enclosing; enclosing = enclosing.parent) {
          if (enclosing.rootDir !== rootDir) continue
          for (const bucket of enclosing.preImages.values()) {
            for (const snap of bucket) {
              if (!snap.mutated || !snap.existed) continue
              if (snap.dev === null || snap.dev === undefined || snap.ino === null || snap.ino === undefined) continue
              if (resolveOrigIdentity(snap.dev, snap.ino).key === orig.key) {
                accountedPaths.add(snap.full)
                if ((snap.nlink ?? 1n) > maxOrigNlink) maxOrigNlink = snap.nlink
              }
            }
          }
        }
        if (BigInt(accountedPaths.size) < maxOrigNlink) {
          rollbackErrors.push(Object.assign(
            new Error(`WORKFLOW_STORAGE_HARDLINK_ROLLBACK_FAILED: cannot restore external hard-link identity for ${orig.key}`),
            { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
          ))
          continue
        }
      }
    }
    for (const snap of group) {
      try {
        if (isHardLinkGroup && anchorPath) {
          linkAtomicPosixFile(rootDir, anchorPath, snap.full)
          recordRestoredAnchor(orig, snap.full, snap.bytes, snap.mode)
        } else {
          writeAtomicPosixFile(rootDir, snap.full, snap.bytes, { exclusive: false, mode: snap.mode })
          recordRestoredAnchor(orig, snap.full, snap.bytes, snap.mode)
          if (isHardLinkGroup) anchorPath = snap.full
        }
      } catch (err) {
        rollbackErrors.push(err)
      }
    }
  }
  for (const snap of ungrouped) {
    try {
      writeAtomicPosixFile(rootDir, snap.full, snap.bytes, { exclusive: false, mode: snap.mode })
    } catch (err) {
      rollbackErrors.push(err)
    }
  }
  return rollbackErrors
}

function normalizeStat(raw) {
  if (!raw) return null
  const isDir = typeof raw.isDirectory === 'function' ? raw.isDirectory() : Boolean(raw.isDirectory)
  const isSym = typeof raw.isSymbolicLink === 'function' ? raw.isSymbolicLink() : Boolean(raw.isSymbolicLink)
  return {
    size: Number(raw.size ?? 0),
    mtimeMs: raw.mtimeMs !== undefined ? Number(raw.mtimeMs) : undefined,
    mtimeNs: normalizeJsonSafeInt(raw.mtimeNs),
    ctimeNs: normalizeJsonSafeInt(raw.ctimeNs),
    dev: normalizeJsonSafeInt(raw.dev),
    ino: normalizeJsonSafeInt(raw.ino),
    nlink: raw.nlink !== undefined ? Number(raw.nlink) : 1,
    isDirectory: isDir,
    isSymbolicLink: isSym,
  }
}

function hasPublicVirtualDir(db, norm) {
  if (!db) return false
  if (typeof db.hasVirtualDirectory === 'function') {
    return db.hasVirtualDirectory(norm, { publicOnly: true })
  }
  if (typeof db.q === 'function') {
    return Boolean(
      db.q('SELECT 1 FROM files WHERE parent = ? OR (parent >= ? AND parent < ?) LIMIT 1')
        .get(norm, norm + '/', norm + '0')
    )
  }
  return false
}

export class DshBlobStore {
  #rootDir
  #projectRoot
  #storageRoot
  #storage
  #leaseOwner
  #platform
  #readOnly
  #filesMode
  #dirCaseCache = new Map()
  #txLease = null
  #txLeaseDepth = 0
  #txEpoch = null
  #filesTxRollbackFailed = false
  #filesTxRestoredHardLinks = null
  #filesTxPins = null

  constructor(config, storage = null) {
    const dir = typeof config === 'string' ? config : config?.directory
    if (typeof dir !== 'string' || !dir.trim()) storageError('BLOB_ROOT_REQUIRED')
    this.#rootDir = path.resolve(dir)
    this.#projectRoot = typeof config === 'object' && typeof config?.projectRoot === 'string'
      ? path.resolve(config.projectRoot)
      : null
    this.#storageRoot = typeof config === 'object' && typeof config?.storageRoot === 'string'
      ? path.resolve(config.storageRoot)
      : this.#projectRoot
    this.#storage = storage ?? null
    this.#leaseOwner = typeof config === 'object' && config?.leaseOwner ? config.leaseOwner : this
    this.#platform = typeof config === 'object' && typeof config?.platform === 'string'
      ? config.platform
      : process.platform
    this.#readOnly = Boolean(
      (typeof config === 'object' && config?.readOnly)
      || storage?.readOnly
      || storage?.db?.readOnly
    )
    this.#filesMode = Boolean(
      (typeof config === 'object' && config?.filesMode)
      || (this.#readOnly && !this.#boundDb())
    )
  }

  get directory() {
    return this.#rootDir
  }

  #boundDb() {
    if (this.#storage && typeof this.#storage.put === 'function' && typeof this.#storage.info === 'function') {
      return this.#storage
    }
    if (this.#storage?.db && typeof this.#storage.db.put === 'function' && typeof this.#storage.db.info === 'function') {
      return this.#storage.db
    }
    return null
  }

  #db() {
    const bound = this.#boundDb()
    if (bound) return bound
    if (this.#filesMode) return null
    const loc = workflowLocation(path.join(this.#rootDir, '.probe'))
    return loc?.db ?? null
  }

  #preservePosixBackslash(db = this.#db()) {
    return this.#platform !== 'win32' && (!db || Boolean(db.preservePosixBackslash))
  }

  #isReservedKey(norm, db = this.#db()) {
    if (!norm) return false
    if (isReservedPhysicalStorageKey(norm, this.#platform)) return true
    if (
      !db
      && isReservedLedgerKey(this.#rootDir, norm, this.#platform, {
        projectRoot: this.#projectRoot,
        storageRoot: this.#storageRoot,
      })
    ) {
      return true
    }
    return false
  }

  #txOwnerKeys() {
    return blobsTxOwnerKeys(this.#rootDir, this.#platform)
  }

  #assertNoOtherSameThreadTx() {
    assertNoOtherSameThreadBlobsTx(this.#leaseOwner, this.#txOwnerKeys(), this.#rootDir, {
      allowSameOwnerKind: 'blob',
    })
  }

  #flushPendingReleaseLease() {
    if (this.#readOnly) return
    drainPendingFileLease(path.join(this.#rootDir, '.blobs-tx.lock'))
  }

  hasPendingLeaseRelease() {
    if (this.#readOnly) return false
    return hasPendingFileLeases(this.#rootDir)
  }

  close() {
    if (this.#readOnly) return
    flushPendingFileLeases(this.#rootDir)
  }

  #acquireFilesTxLease({ createDir = true } = {}) {
    this.#flushPendingReleaseLease()
    if (createDir) fs.mkdirSync(this.#rootDir, { recursive: true, mode: 0o700 })
    const ownerKeys = this.#txOwnerKeys()
    assertNoOtherSameThreadBlobsTx(this.#leaseOwner, ownerKeys, this.#rootDir, {
      allowSameOwnerKind: 'blob',
    })
    const lockPath = path.join(this.#rootDir, '.blobs-tx.lock')
    const lease = acquireExclusivePublishLease(lockPath)
    return { lease, ownerKeys }
  }

  #runWithAcquiredLease(lease, ownerKeys, fn) {
    this.#txLease = lease
    this.#txLeaseDepth = 1
    const ownerEntry = registerSameThreadBlobsTxOwner(ownerKeys, this.#leaseOwner, 'blob')
    try {
      return fn()
    } finally {
      this.#txLeaseDepth--
      if (this.#txLeaseDepth === 0) {
        unregisterSameThreadBlobsTxOwner(ownerKeys, ownerEntry)
        const cur = this.#txLease
        this.#txLease = null
        // Tracked lease retains itself in pendingFileLeaseReleases whenever
        // cur.release() throws EIO OR when an unfinished even-epoch completion
        // was deferred onto cur via deferRelease(), so next op / close() retries
        // cleanly instead of stranding this process in EBUSY or an odd epoch.
        cur.release()
      }
    }
  }

  #withFilesTxLease(fn, { createDir = true } = {}) {
    if (this.#txLeaseDepth > 0) {
      this.#txLeaseDepth++
      try {
        return fn()
      } finally {
        this.#txLeaseDepth--
      }
    }
    const { lease, ownerKeys } = this.#acquireFilesTxLease({ createDir })
    return this.#runWithAcquiredLease(lease, ownerKeys, fn)
  }

  #withFilesWriteEpoch(fn) {
    if (this.#txEpoch) {
      if (this.#filesTxRollbackFailed || this.#txEpoch.rollbackFailed) storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
      return fn()
    }
    assertBlobsTxEpochClean(this.#rootDir)
    sweepStaleBlobsTxPins(this.#rootDir)
    let rawToken
    try {
      rawToken = beginBlobsTxEpoch(this.#rootDir)
    } catch (beginError) {
      if (beginError?.strandedEpochToken && this.#txLease && typeof this.#txLease.deferRelease === 'function') {
        const rootDir = this.#rootDir
        const strandedToken = beginError.strandedEpochToken
        this.#txLease.deferRelease(() => rollbackStrandedBeginEpoch(rootDir, strandedToken))
      }
      throw beginError
    }
    const token = Object.assign(rawToken, { rollbackFailed: false })
    const pinUuid = RFC4122_UUID_RE.test(String(token.txId ?? '')) ? token.txId : randomUUID()
    const txPins = {
      txId: token.txId,
      pinDir: path.join(this.#rootDir, `.blobs-tx-pins-${pinUuid}`),
      pinDirCreated: false,
      nextId: 0,
      byOrigKey: new Map(),
      failedOrigKeys: new Set(),
      mutatedFullPaths: new Set(),
    }
    this.#txEpoch = token
    this.#filesTxRollbackFailed = false
    this.#filesTxRestoredHardLinks = {
      anchors: new Map(),
      origByRestored: new Map(),
    }
    this.#filesTxPins = txPins
    let bodyError = null
    try {
      return fn()
    } catch (error) {
      bodyError = error
      throw error
    } finally {
      const poisoned = this.#filesTxRollbackFailed || token.rollbackFailed
      this.#txEpoch = null
      this.#filesTxRollbackFailed = false
      this.#filesTxRestoredHardLinks = null
      this.#filesTxPins = null
      if (poisoned) {
        try {
          markBlobsTxEpochRollbackFailed(this.#rootDir, token)
        } catch {}
        try {
          cleanupFilesTxPins(this.#rootDir, txPins)
        } catch {}
        if (!bodyError) {
          storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
        }
      } else {
        let epochDone = false
        try {
          finishBlobsTxEpoch(this.#rootDir, token)
          epochDone = Boolean(token.finished)
        } catch (epochError) {
          if (!token.finished && this.#txLease && typeof this.#txLease.deferRelease === 'function') {
            const rootDir = this.#rootDir
            const pins = txPins
            this.#txLease.deferRelease(() => {
              finishBlobsTxEpoch(rootDir, token)
              try {
                cleanupFilesTxPins(rootDir, pins)
              } catch {}
            })
          }
          if (!bodyError) throw epochError
        } finally {
          if (epochDone) {
            try {
              cleanupFilesTxPins(this.#rootDir, txPins)
            } catch {
              // Best-effort post-commit / post-rollback pin cleanup:
              // `.blobs-tx.epoch` is already clean even, and stale UUID pin dirs
              // are swept automatically on the next clean-epoch write.
            }
          }
        }
      }
    }
  }

  #classifyOddEpochInReadOnlySeqlock(epoch) {
    if (epoch.seq % 2 === 0) return 'clean'
    if (epoch.state === 'rollback_failed') {
      storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
    }
    this.#assertNoOtherSameThreadTx()
    if (!hasLiveBlobsTxWriter(this.#rootDir)) {
      // Guard against TOCTOU where a live writer finished committing and unlinked
      // `.blobs-tx.lock.owner` right between `readBlobsTxEpoch` and liveness check:
      // re-read `.blobs-tx.epoch` and confirm the SAME odd epoch remains stranded
      // with no live writer before failing closed with INCOMPLETE_TRANSACTION.
      const recheck = readBlobsTxEpoch(this.#rootDir)
      if (recheck.seq % 2 === 0) return 'retry'
      if (recheck.state === 'rollback_failed') {
        storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
      }
      if (sameBlobsTxEpoch(epoch, recheck) && !hasLiveBlobsTxWriter(this.#rootDir)) {
        storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
      }
      return 'retry'
    }
    return 'live_writer'
  }

  #runWithReadOnlySeqlock(fn, openErr) {
    const lockPath = path.join(this.#rootDir, '.blobs-tx.lock')
    const ownerPath = lockPath + '.owner'
    const MAX_SEQLOCK_ATTEMPTS = 6
    const waitBuf = new Int32Array(new SharedArrayBuffer(4))
    const sameOwnerStat = (a, b) => {
      if (!a && !b) return true
      if (!a || !b) return false
      return a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs
    }
    let sawOnlyPreExistingOwner = true
    for (let attempt = 0; attempt < MAX_SEQLOCK_ATTEMPTS; attempt++) {
      this.#assertNoOtherSameThreadTx()
      const epochBefore = readBlobsTxEpoch(this.#rootDir)
      const ownerBeforeStat = fs.lstatSync(ownerPath, { throwIfNoEntry: false, bigint: true })
      if (epochBefore.seq % 2 !== 0) {
        const status = this.#classifyOddEpochInReadOnlySeqlock(epochBefore)
        sawOnlyPreExistingOwner = false
        if (status === 'retry') continue
        if (attempt + 1 < MAX_SEQLOCK_ATTEMPTS) {
          Atomics.wait(waitBuf, 0, 0, Math.min(25, 2 * (attempt + 1)))
          continue
        }
        storageError('WORKFLOW_STORAGE_BUSY')
      }
      // On an ALREADY-COMMITTED EVEN epoch, a stale dead-PID / aborted `.blobs-tx.lock.owner`
      // sentinel MUST NOT block read-only access; only a LIVE writer blocks.
      const liveOwnerBefore = ownerBeforeStat ? hasLiveBlobsTxWriter(this.#rootDir) : false
      if (liveOwnerBefore) {
        if (attempt + 1 < MAX_SEQLOCK_ATTEMPTS) {
          Atomics.wait(waitBuf, 0, 0, Math.min(25, 2 * (attempt + 1)))
          continue
        }
        if (sawOnlyPreExistingOwner && openErr) throw openErr
        storageError('WORKFLOW_STORAGE_BUSY')
      }
      sawOnlyPreExistingOwner = false
      const lockBefore = fs.lstatSync(lockPath, { throwIfNoEntry: false, bigint: true })
      let threw = false
      let res
      let fnError
      try {
        res = fn()
      } catch (e) {
        threw = true
        fnError = e
      }
      this.#assertNoOtherSameThreadTx()
      const ownerAfterStat = fs.lstatSync(ownerPath, { throwIfNoEntry: false, bigint: true })
      const ownerChanged = !sameOwnerStat(ownerBeforeStat, ownerAfterStat)
      const liveOwnerAfter = ownerAfterStat ? hasLiveBlobsTxWriter(this.#rootDir) : false
      const epochAfter = readBlobsTxEpoch(this.#rootDir)
      const lockAfter = fs.lstatSync(lockPath, { throwIfNoEntry: false, bigint: true })
      const lockChanged = Boolean(lockBefore) !== Boolean(lockAfter)
        || (lockBefore && lockAfter && (lockBefore.dev !== lockAfter.dev || lockBefore.ino !== lockAfter.ino))
      if (
        liveOwnerAfter
        || ownerChanged
        || epochAfter.seq % 2 !== 0
        || !sameBlobsTxEpoch(epochBefore, epochAfter)
        || lockChanged
      ) {
        if (epochAfter.seq % 2 !== 0) {
          const status = this.#classifyOddEpochInReadOnlySeqlock(epochAfter)
          if (status === 'retry') continue
        }
        if (attempt + 1 < MAX_SEQLOCK_ATTEMPTS) {
          Atomics.wait(waitBuf, 0, 0, Math.min(25, 2 * (attempt + 1)))
          continue
        }
        storageError('WORKFLOW_STORAGE_BUSY')
      }
      if (threw) throw fnError
      return res
    }
    storageError('WORKFLOW_STORAGE_BUSY')
  }

  #withFilesReadIsolation(fn, { onAbsentDir = null } = {}) {
    if (this.#txLeaseDepth > 0) {
      if (this.#filesTxRollbackFailed || this.#txEpoch?.rollbackFailed) {
        storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
      }
      return fn()
    }
    this.#flushPendingReleaseLease()
    const activeSameThread = findSameThreadBlobsTxOwner(this.#txOwnerKeys())
    if (activeSameThread) {
      if (activeSameThread.owner === this.#leaseOwner && activeSameThread.kind === 'ledger-commit') {
        return fn()
      }
      throw Object.assign(
        new Error(`EBUSY: files-mode blob transaction active on ${this.#rootDir}`),
        { code: 'EBUSY' },
      )
    }
    const MAX_ROOT_CREATE_ATTEMPTS = 6
    for (let rootAttempt = 0; rootAttempt < MAX_ROOT_CREATE_ATTEMPTS; rootAttempt++) {
      this.#assertNoOtherSameThreadTx()
      const rootBefore = fs.lstatSync(this.#rootDir, { throwIfNoEntry: false })
      if (!rootBefore) {
        if (typeof onAbsentDir === 'function') {
          this.#assertNoOtherSameThreadTx()
          const rootAfter = fs.lstatSync(this.#rootDir, { throwIfNoEntry: false })
          if (!rootAfter) return onAbsentDir()
          continue
        }
        let threw = false
        let res
        let fnError
        try {
          res = fn()
        } catch (e) {
          threw = true
          fnError = e
        }
        this.#assertNoOtherSameThreadTx()
        const rootAfter = fs.lstatSync(this.#rootDir, { throwIfNoEntry: false })
        if (!rootAfter) {
          if (threw) throw fnError
          return res
        }
        continue
      }
      if (this.#readOnly) {
        return this.#runWithReadOnlySeqlock(fn, null)
      }
      let acquired
      try {
        acquired = this.#acquireFilesTxLease({ createDir: false })
      } catch (err) {
        if (err?.code === 'ENOENT') continue
        if (!READ_ONLY_FALLBACK_CODES.has(err?.code)) throw err
        return this.#runWithReadOnlySeqlock(fn, err)
      }
      return this.#runWithAcquiredLease(acquired.lease, acquired.ownerKeys, () => {
        assertBlobsTxEpochClean(this.#rootDir)
        return fn()
      })
    }
    storageError('WORKFLOW_STORAGE_BUSY')
  }

  withReadIsolation(fn) {
    const db = this.#db()
    if (db) {
      return typeof db.withReadSnapshot === 'function' ? db.withReadSnapshot(fn) : fn()
    }
    return this.#withFilesReadIsolation(fn)
  }

  #fullPath(key, opts = {}) {
    const db = 'db' in opts ? opts.db : this.#db()
    const norm = normalizeKey(key, {
      allowEmpty: Boolean(opts?.allowEmpty),
      preserveBackslash: this.#preservePosixBackslash(db),
    })
    if (opts?.deferLedgerCheck) {
      if (norm && (isReservedPhysicalStorageKey(norm, this.#platform) || (!db && isInMemoryReservedLedgerKey(this.#rootDir, norm, this.#platform)))) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
    } else if (this.#isReservedKey(norm, db)) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    const full = norm ? path.join(this.#rootDir, ...norm.split('/')) : this.#rootDir
    return { norm, full }
  }

  #isReservedKeyIsolated(norm, db = this.#db()) {
    if (!norm) return false
    if (isReservedPhysicalStorageKey(norm, this.#platform)) return true
    if (db) return false
    return this.#withFilesReadIsolation(
      () => this.#isReservedKey(norm, null),
      { onAbsentDir: () => this.#isReservedKey(norm, null) },
    )
  }

  refFor(key) {
    const db = this.#db()
    const norm = normalizeKey(key, { allowEmpty: true, preserveBackslash: this.#preservePosixBackslash(db) })
    if (this.#isReservedKeyIsolated(norm, db)) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    return norm ? path.join(this.#rootDir, ...norm.split('/')) : this.#rootDir
  }

  keyFromRef(ref) {
    if (typeof ref !== 'string' || !ref.trim()) return null
    const db = this.#db()
    const preserveBackslash = this.#preservePosixBackslash(db)
    let norm
    if (!path.isAbsolute(ref)) {
      try {
        norm = normalizeKey(ref, { allowEmpty: true, preserveBackslash })
      } catch {
        return null
      }
    } else {
      const resolved = path.resolve(ref)
      const rel = relativeWithin(this.#rootDir, resolved, this.#platform)
      if (rel === null) return null
      if (rel === '') return ''
      const rawKey = this.#platform === 'win32' ? rel.split(/[\\/]/).join('/') : rel
      try {
        norm = normalizeKey(rawKey, { allowEmpty: true, preserveBackslash })
      } catch {
        return null
      }
    }
    if (this.#isReservedKeyIsolated(norm, db)) return null
    return norm
  }

  exists(key) {
    const db = this.#db()
    const { norm, full } = this.#fullPath(key, { allowEmpty: true, deferLedgerCheck: true, db })
    if (!norm) {
      return db
        ? fs.existsSync(this.#rootDir)
        : this.#withFilesReadIsolation(() => fs.existsSync(this.#rootDir), { onAbsentDir: () => false })
    }
    const run = () => {
      if (!db && this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true, allowNonDirAncestor: true })
      if (db) {
        const checkSql = () => {
          if (db.info(norm, { publicOnly: true })) return true
          if (hasPublicVirtualDir(db, norm)) return true
          if (isDbTombstoned(db, norm)) return false
          return null
        }
        const sqlResult = typeof db.withReadSnapshot === 'function' ? db.withReadSnapshot(checkSql) : checkSql()
        if (sqlResult !== null) return sqlResult
      }
      if (!db && this.#filesMode) {
        return Boolean(lstatSafe(full, { ignoreNotDir: true }))
      }
      return hasStored(full, db ? { db } : undefined)
    }
    return db ? run() : this.#withFilesReadIsolation(run, {
      onAbsentDir: () => {
        if (this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
        return false
      },
    })
  }

  stat(key) {
    const db = this.#db()
    const { norm, full } = this.#fullPath(key, { allowEmpty: true, deferLedgerCheck: true, db })
    const run = () => {
      if (!db && norm && this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true, allowNonDirAncestor: true })
      if (!norm) {
        const st = fs.lstatSync(this.#rootDir, { throwIfNoEntry: false, bigint: true })
        return st ? normalizeStat(st) : null
      }
      let tombstoned = false
      if (db) {
        const checkSql = () => {
          const info = db.info(norm, { publicOnly: true })
          if (info) return { info, tombstoned: false }
          return { info: null, tombstoned: isDbTombstoned(db, norm) }
        }
        const snap = typeof db.withReadSnapshot === 'function' ? db.withReadSnapshot(checkSql) : checkSql()
        tombstoned = snap.tombstoned
        if (snap.info) {
          const info = snap.info
          const ns = BigInt(info.updated) * 1000000n + BigInt(info.generation)
          return {
            size: Number(info.size),
            mtimeMs: Number(info.updated),
            mtimeNs: normalizeJsonSafeInt(ns),
            ctimeNs: normalizeJsonSafeInt(ns),
            dev: 0,
            ino: normalizeJsonSafeInt(info.doc),
            nlink: 1,
            isDirectory: false,
            isSymbolicLink: false,
          }
        }
      }
      if (!tombstoned) {
        try {
          const st = (!db && this.#filesMode)
            ? fs.lstatSync(full, { bigint: true })
            : statStored(full, db ? { bigint: true, db } : { bigint: true })
          if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          return normalizeStat(st)
        } catch (error) {
          if (error.code !== 'ENOENT' && error.code !== 'ENOTDIR') throw error
        }
      }
      if (db && hasPublicVirtualDir(db, norm)) {
        return { size: 0, isDirectory: true, isSymbolicLink: false, nlink: 1 }
      }
      return null
    }
    return db ? run() : this.#withFilesReadIsolation(run, {
      onAbsentDir: () => {
        if (norm && this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
        return null
      },
    })
  }

  list(prefix = '') {
    const db = this.#db()
    const { norm, full } = this.#fullPath(prefix, { allowEmpty: true, deferLedgerCheck: true, db })
    const run = () => {
      if (!db && norm && this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true, allowNonDirAncestor: Boolean(db) })
      const names = new Set()
      const collect = () => {
        if (db) {
          const parentKey = norm || '.'
          for (const name of db.list(parentKey, { publicOnly: true })) {
            const childKey = norm ? `${norm}/${name}` : name
            if (!this.#isReservedKey(childKey, db)) names.add(name)
          }
        }
        const st = lstatSafe(full, { ignoreNotDir: Boolean(db) })
        if (st) {
          if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (st.isDirectory()) {
            const entries = (!db && this.#filesMode)
              ? fs.readdirSync(full)
              : namesStored(full, db ? { db } : undefined)
            for (const name of entries) {
              const childKey = norm ? `${norm}/${name}` : name
              if (!this.#isReservedKey(childKey, db) && !isDbTombstoned(db, childKey)) {
                names.add(name)
              }
            }
          }
        }
      }
      if (db && typeof db.withReadSnapshot === 'function') db.withReadSnapshot(collect)
      else collect()
      return [...names].sort()
    }
    return db ? run() : this.#withFilesReadIsolation(run, {
      onAbsentDir: () => {
        if (norm && this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
        return []
      },
    })
  }

  readBytes(key) {
    const db = this.#db()
    const { norm, full } = this.#fullPath(key, { deferLedgerCheck: true, db })
    const run = () => {
      if (!db && this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      verifyNoSymlinkEscape(this.#rootDir, full, { allowNonDirAncestor: Boolean(db) })
      if (db) {
        const readSql = () => {
          const bytes = typeof db.readFileRange === 'function'
            ? db.readFileRange(norm, 0, undefined, undefined, { publicOnly: true })
            : (() => {
                const info = db.info(norm, { publicOnly: true })
                return info ? db.range(info) : null
              })()
          if (bytes !== null) return { bytes, tombstoned: false }
          return { bytes: null, tombstoned: isDbTombstoned(db, norm) }
        }
        const snap = typeof db.withReadSnapshot === 'function' ? db.withReadSnapshot(readSql) : readSql()
        if (snap.bytes !== null) {
          return new Uint8Array(snap.bytes.buffer, snap.bytes.byteOffset, snap.bytes.byteLength)
        }
        if (snap.tombstoned) {
          throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
        }
      }
      const loc = (db || this.#filesMode) ? null : workflowLocation(full)
      if (loc) {
        const readLoc = () => {
          const bytes = typeof loc.db.readFileRange === 'function'
            ? loc.db.readFileRange(loc.name, 0, undefined, undefined, { publicOnly: true })
            : (() => {
                const info = loc.db.info(loc.name, { publicOnly: true })
                return info ? loc.db.range(info) : null
              })()
          if (bytes !== null) return { bytes, tombstoned: false }
          return { bytes: null, tombstoned: isDbTombstoned(loc.db, loc.name) }
        }
        const snap = typeof loc.db.withReadSnapshot === 'function' ? loc.db.withReadSnapshot(readLoc) : readLoc()
        if (snap.bytes !== null) {
          return new Uint8Array(snap.bytes.buffer, snap.bytes.byteOffset, snap.bytes.byteLength)
        }
        if (snap.tombstoned) {
          throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
        }
      }
      const { fd } = openPinnedReadFd(full)
      try {
        const buf = fs.readFileSync(fd)
        return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
      } finally {
        fs.closeSync(fd)
      }
    }
    return db ? run() : this.#withFilesReadIsolation(run, {
      onAbsentDir: () => {
        if (this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
        throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
      },
    })
  }

  readText(key) {
    return decoder.decode(this.readBytes(key))
  }

  readJson(key) {
    return JSON.parse(this.readText(key))
  }

  readRange(key, start = 0, end = undefined) {
    const rawStart = start === undefined || start === null ? 0 : Number(start)
    const from = rawStart === Infinity ? Infinity : (Number.isFinite(rawStart) ? Math.max(0, Math.trunc(rawStart)) : 0)
    const rawEnd = end === undefined || end === null ? undefined : Number(end)
    const to = rawEnd === undefined || rawEnd === Infinity
      ? undefined
      : (Number.isNaN(rawEnd) ? from : Math.max(from, Math.trunc(rawEnd)))
    const db = this.#db()
    const { norm, full } = this.#fullPath(key, { deferLedgerCheck: true, db })
    const run = () => {
      if (!db && this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      verifyNoSymlinkEscape(this.#rootDir, full, { allowNonDirAncestor: Boolean(db) })
      if (db) {
        const readSql = () => {
          const bytes = typeof db.readFileRange === 'function'
            ? db.readFileRange(norm, from, to, undefined, { publicOnly: true })
            : (() => {
                const info = db.info(norm, { publicOnly: true })
                if (!info) return null
                if (from >= info.size) return Buffer.alloc(0)
                const clampedEnd = to === undefined ? info.size : Math.min(info.size, to)
                const length = Math.max(0, clampedEnd - from)
                return length === 0 ? Buffer.alloc(0) : db.range(info, from, length)
              })()
          if (bytes !== null) return { bytes, tombstoned: false }
          return { bytes: null, tombstoned: isDbTombstoned(db, norm) }
        }
        const snap = typeof db.withReadSnapshot === 'function' ? db.withReadSnapshot(readSql) : readSql()
        if (snap.bytes !== null) {
          return new Uint8Array(snap.bytes.buffer, snap.bytes.byteOffset, snap.bytes.byteLength)
        }
        if (snap.tombstoned) {
          throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
        }
      }
      const loc = (db || this.#filesMode) ? null : workflowLocation(full)
      if (loc) {
        const readLoc = () => {
          const bytes = typeof loc.db.readFileRange === 'function'
            ? loc.db.readFileRange(loc.name, from, to, undefined, { publicOnly: true })
            : (() => {
                const info = loc.db.info(loc.name, { publicOnly: true })
                if (!info) return null
                if (from >= info.size) return Buffer.alloc(0)
                const clampedEnd = to === undefined ? info.size : Math.min(info.size, to)
                const length = Math.max(0, clampedEnd - from)
                return length === 0 ? Buffer.alloc(0) : loc.db.range(info, from, length)
              })()
          if (bytes !== null) return { bytes, tombstoned: false }
          return { bytes: null, tombstoned: isDbTombstoned(loc.db, loc.name) }
        }
        const snap = typeof loc.db.withReadSnapshot === 'function' ? loc.db.withReadSnapshot(readLoc) : readLoc()
        if (snap.bytes !== null) {
          return new Uint8Array(snap.bytes.buffer, snap.bytes.byteOffset, snap.bytes.byteLength)
        }
        if (snap.tombstoned) {
          throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
        }
      }
      const { fd, stat } = openPinnedReadFd(full)
      try {
        if (from >= stat.size) return new Uint8Array(0)
        const clampedEnd = to === undefined ? stat.size : Math.min(stat.size, to)
        const length = Math.max(0, clampedEnd - from)
        if (length === 0) return new Uint8Array(0)
        const buf = Buffer.allocUnsafe(length)
        let offset = 0
        while (offset < length) {
          const n = fs.readSync(fd, buf, offset, length - offset, from + offset)
          if (n <= 0) break
          offset += n
        }
        return new Uint8Array(buf.buffer, buf.byteOffset, offset)
      } finally {
        fs.closeSync(fd)
      }
    }
    return db ? run() : this.#withFilesReadIsolation(run, {
      onAbsentDir: () => {
        if (this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
        throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
      },
    })
  }

  writeBytes(key, bytes, options = {}) {
    assertNotRejectedBlobAsync()
    if (this.#readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    const db = this.#db()
    const { norm, full } = this.#fullPath(key, { deferLedgerCheck: true, db })
    const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes)
    const exclusive = Boolean(options.exclusive && !options.replace)
    const loc = this.#filesMode ? null : workflowLocation(full, { platform: this.#platform })
    const activeDb = loc?.db ?? db

    if (!activeDb) {
      return this.#withFilesTxLease(() => {
        if (this.#filesTxRollbackFailed || this.#txEpoch?.rollbackFailed) {
          storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
        }
        if (!this.#txEpoch) assertBlobsTxEpochClean(this.#rootDir)
        if (this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
        for (let slash = norm.indexOf('/'); slash !== -1; slash = norm.indexOf('/', slash + 1)) {
          const ancestor = norm.slice(0, slash)
          const ancestorFull = path.join(this.#rootDir, ...ancestor.split('/'))
          const ancestorStat = fs.lstatSync(ancestorFull, { throwIfNoEntry: false })
          if (ancestorStat) {
            if (ancestorStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
            if (!ancestorStat.isDirectory()) {
              storageError(ancestorStat.isFile() ? 'ENOTDIR' : 'WORKFLOW_STORAGE_UNSAFE_FILE')
            }
          }
        }
        const leafStat = fs.lstatSync(full, { throwIfNoEntry: false })
        if (leafStat) {
          if (leafStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (!leafStat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        }
        return this.#withFilesWriteEpoch(() => {
          const filesFrame = activeFilesTxFrame(this, this.#rootDir)
          ensurePrivateDirectoryChain(this.#rootDir, path.dirname(full), filesFrame?.createdDirs ?? null)
          verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true })
          const captured = captureFilesTxPreImage(filesFrame, norm, full, this.#filesTxPins, this.#filesTxRestoredHardLinks)
          const preImage = captured?.entry ?? null
          const markPublished = () => {
            if (this.#filesTxPins) this.#filesTxPins.mutatedFullPaths.add(full)
            if (!preImage) return
            preImage.mutated = true
            captured?.commitAlias?.()
            const publishedStat = lstatSafe(full, { bigint: true })
            preImage.currentDev = publishedStat?.dev ?? null
            preImage.currentIno = publishedStat?.ino ?? null
            if (filesFrame) {
              warmDirectoryChainCaseSensitivity(this.#rootDir, norm, filesFrame.dirCaseCache)
            }
          }
          try {
            writeAtomicPosixFile(this.#rootDir, full, buf, {
              exclusive,
              createdDirs: filesFrame?.createdDirs ?? null,
              onPublished: markPublished,
            })
            markPublished()
          } finally {
            if (captured?.isNew && !captured.entry.mutated) {
              removePreImageEntry(filesFrame, captured.folded, captured.entry)
            }
          }
          return { kind: 'artifact', ref: full, sha256: sha256Hex(buf) }
        })
      })
    }

    // SQLite mode: NEVER create physical parent directories on disk so aborted
    // transactions leave zero stray directories. Validate existing physical path
    // prefixes/symlinks and treat tombstoned regular-file ancestors (committed
    // or pending-delete in the current transaction) as logically absent.
    let hasTombstonedPhysicalAncestor = false
    for (let slash = norm.indexOf('/'); slash !== -1; slash = norm.indexOf('/', slash + 1)) {
      const ancestor = norm.slice(0, slash)
      if (!hasTombstonedPhysicalAncestor) {
        const ancestorFull = path.join(this.#rootDir, ...ancestor.split('/'))
        let ancestorStat = fs.lstatSync(ancestorFull, { throwIfNoEntry: false })
        if (
          ancestorStat
          && !ancestorStat.isSymbolicLink()
          && ancestorStat.isFile()
          && !activeDb.info?.(ancestor, { publicOnly: true })
          && isDbTombstoned(activeDb, ancestor)
        ) {
          if (activeDb.hasCommittedTombstone?.(ancestor)) {
            unlinkPhysicalRegularFileIfPresent(this.#rootDir, ancestorFull, ancestor, {
              ignoreBusy: true,
              allowReservedLedger: true,
            })
            ancestorStat = fs.lstatSync(ancestorFull, { throwIfNoEntry: false })
          }
          if (ancestorStat && !ancestorStat.isSymbolicLink() && ancestorStat.isFile()) {
            hasTombstonedPhysicalAncestor = true
          }
        }
        if (!hasTombstonedPhysicalAncestor && ancestorStat) {
          if (ancestorStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (!ancestorStat.isDirectory()) {
            storageError(ancestorStat.isFile() ? 'ENOTDIR' : 'WORKFLOW_STORAGE_UNSAFE_FILE')
          }
        }
      }
      if (activeDb.info?.(ancestor, { publicOnly: true })) {
        storageError('ENOTDIR')
      }
    }
    const leafStat = hasTombstonedPhysicalAncestor
      ? null
      : fs.lstatSync(full, { throwIfNoEntry: false })
    if (leafStat) {
      if (leafStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (leafStat.isDirectory()) {
        storageError(exclusive ? 'EEXIST' : 'EISDIR')
      }
      if (!leafStat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    if (hasPublicVirtualDir(activeDb, norm)) {
      storageError(exclusive ? 'EEXIST' : 'EISDIR')
    }
    verifyNoSymlinkEscape(this.#rootDir, full, {
      allowMissingLeaf: true,
      allowNonDirAncestor: hasTombstonedPhysicalAncestor,
    })

    if (loc) {
      const written = writeStored(full, buf, { exclusive, platform: this.#platform })
      if (written) {
        return { kind: 'artifact', ref: written.ref, sha256: written.sha256 }
      }
    }
    const runPut = () => {
      const physical = hasTombstonedPhysicalAncestor
        ? null
        : fs.lstatSync(full, { throwIfNoEntry: false })
      if (exclusive) {
        if (physical) {
          if (physical.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (physical.isDirectory() || !isDbTombstoned(db, norm)) {
            throw Object.assign(new Error(`EEXIST: blob already exists: ${full}`), { code: 'EEXIST' })
          }
        }
        if (hasPublicVirtualDir(db, norm)) {
          throw Object.assign(new Error(`EEXIST: blob already exists: ${full}`), { code: 'EEXIST' })
        }
      }
      const res = db.put(norm, buf, { exclusive, publicBlob: true })
      if (!hasTombstonedPhysicalAncestor && (!exclusive || physical?.isFile())) {
        const cleanup = () => unlinkPhysicalRegularFileIfPresent(this.#rootDir, full, norm, {
          ignoreBusy: true,
          allowReservedLedger: true,
        })
        if (typeof db.onCommit === 'function') db.onCommit(cleanup)
        else if (!db.inTransaction) cleanup()
      }
      return res
    }
    const result = typeof db.transaction === 'function' ? db.transaction(runPut) : runPut()
    return { kind: 'artifact', ref: full, sha256: result.sha }
  }

  writeJson(key, value, options = {}) {
    const bytes = encoder.encode(JSON.stringify(value) + '\n')
    return this.writeBytes(key, bytes, options)
  }

  delete(key) {
    assertNotRejectedBlobAsync()
    if (this.#readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    const db = this.#db()
    const { norm, full } = this.#fullPath(key, { deferLedgerCheck: true, db })
    if (db) {
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true, allowNonDirAncestor: true })
      const physical = lstatSafe(full, { ignoreNotDir: true })
      if (physical?.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      const hasSql = Boolean(db.info(norm, { publicOnly: true }))
      if (!hasSql && physical && !physical.isFile()) {
        unlinkStored(full)
        return
      }
      const hasPhysicalFile = Boolean(physical && physical.isFile())
      if (hasSql || hasPhysicalFile) {
        const runDelete = () => {
          if (db.info(norm, { publicOnly: true })) db.remove(norm)
          db.markTombstone?.(norm)
          if (hasPhysicalFile) {
            const cleanup = () => unlinkPhysicalRegularFileIfPresent(this.#rootDir, full, norm, {
              ignoreBusy: true,
              allowReservedLedger: true,
            })
            if (typeof db.onCommit === 'function') db.onCommit(cleanup)
            else if (!db.inTransaction) cleanup()
          }
        }
        if (typeof db.transaction === 'function') db.transaction(runDelete)
        else runDelete()
      }
      return
    }
    return this.#withFilesTxLease(() => {
      if (this.#filesTxRollbackFailed || this.#txEpoch?.rollbackFailed) {
        storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
      }
      if (!this.#txEpoch) assertBlobsTxEpochClean(this.#rootDir)
      if (this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true })
      const physical = fs.lstatSync(full, { throwIfNoEntry: false })
      if (!physical) return
      if (physical.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (!physical.isFile()) {
        if (this.#filesMode) fs.unlinkSync(full)
        else unlinkStored(full)
        return
      }
      return this.#withFilesWriteEpoch(() => {
        const filesFrame = activeFilesTxFrame(this, this.#rootDir)
        const captured = captureFilesTxPreImage(filesFrame, norm, full, this.#filesTxPins, this.#filesTxRestoredHardLinks)
        const preImage = captured?.entry ?? null
        try {
          try {
            fs.unlinkSync(full)
          } catch (error) {
            if (error.code === 'ENOENT') return
            throw error
          }
          if (this.#filesTxPins) this.#filesTxPins.mutatedFullPaths.add(full)
          if (preImage) {
            preImage.mutated = true
            captured?.commitAlias?.()
            preImage.currentDev = null
            preImage.currentIno = null
          }
          syncDir(path.dirname(full))
        } finally {
          if (captured?.isNew && !captured.entry.mutated) {
            removePreImageEntry(filesFrame, captured.folded, captured.entry)
          }
        }
      })
    })
  }

  usageBytes(prefix = '') {
    const db = this.#db()
    const { norm, full } = this.#fullPath(prefix, { allowEmpty: true, deferLedgerCheck: true, db })
    const run = () => {
      if (!db && norm && this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true, allowNonDirAncestor: Boolean(db) })
      let total = 0
      const seenKeys = new Set()
      const compute = () => {
        if (db) {
          const originClause = db.hasOriginColumn ? " AND f.origin = 'public'" : ''
          const rows = norm
            ? db.q(
              `SELECT f.name, d.size FROM files f JOIN documents d ON d.id = f.doc
               WHERE (f.name = ? OR (f.name >= ? AND f.name < ?))${originClause}`,
            ).all(norm, norm + '/', norm + '0')
            : db.q(`SELECT f.name, d.size FROM files f JOIN documents d ON d.id = f.doc WHERE 1=1${originClause}`).all()
          for (const row of rows) {
            if (norm && row.name !== norm && !row.name.startsWith(norm + '/')) continue
            if (this.#isReservedKey(row.name, db)) continue
            if (!db.hasOriginColumn && !db.info(row.name, { publicOnly: true })) continue
            seenKeys.add(row.name)
            total += Number(row.size ?? 0)
          }
        }
        const walkDisk = (dirPath, relPrefix) => {
          if (relPrefix && this.#isReservedKey(relPrefix, db)) return
          const st = lstatSafe(dirPath, { ignoreNotDir: Boolean(db) })
          if (!st) return
          if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (st.isFile()) {
            if (!seenKeys.has(relPrefix) && !isDbTombstoned(db, relPrefix)) total += st.size
            return
          }
          if (!st.isDirectory()) return
          for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
            const childFull = path.join(dirPath, entry.name)
            const childRel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name
            if (this.#isReservedKey(childRel, db)) continue
            const childStat = fs.lstatSync(childFull, { throwIfNoEntry: false })
            if (!childStat) continue
            if (childStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
            if (childStat.isDirectory()) walkDisk(childFull, childRel)
            else if (childStat.isFile() && !seenKeys.has(childRel) && !isDbTombstoned(db, childRel)) {
              total += childStat.size
            }
          }
        }
        walkDisk(full, norm)
      }
      if (db && typeof db.withReadSnapshot === 'function') db.withReadSnapshot(compute)
      else compute()
      return total
    }
    return db ? run() : this.#withFilesReadIsolation(run, {
      onAbsentDir: () => {
        if (norm && this.#isReservedKey(norm, null)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
        return 0
      },
    })
  }

  generation() {
    const db = this.#db()
    if (!db) return null
    const dataVersion = db.q('PRAGMA data_version').get()?.data_version ?? 0
    const totalChanges = db.q('SELECT total_changes() AS n').get()?.n ?? 0
    const writeGen = Number.isSafeInteger(db.writeGeneration) ? db.writeGeneration : db.generation
    return `${dataVersion}:${totalChanges}:${writeGen}`
  }

  tx(fn) {
    assertNotRejectedBlobAsync()
    if (this.#readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    const tag = typeof fn === 'function' ? Object.prototype.toString.call(fn) : ''
    if (tag === '[object AsyncFunction]' || tag === '[object AsyncGeneratorFunction]') {
      storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    }
    this.#flushPendingReleaseLease()
    const db = this.#db()
    if (db && typeof db.transaction === 'function') {
      return db.transaction(fn)
    }
    return this.#withFilesTxLease(() => this.#withFilesWriteEpoch(() => {
      const parentScope = blobTxContext.getStore() ?? null
      const scope = {
        owner: this,
        rootDir: this.#rootDir,
        parent: parentScope,
        active: true,
        rejectedAsync: false,
        preImages: new Map(),
        createdDirs: [],
        dirCaseCache: this.#dirCaseCache,
      }
      try {
        if (this.#filesTxRollbackFailed || this.#txEpoch?.rollbackFailed) {
          storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
        }
        const res = blobTxContext.run(scope, () => fn())
        if (res && typeof res.then === 'function') {
          scope.rejectedAsync = true
          scope.active = false
          try { res.then(() => {}, () => {}) } catch {}
          storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        }
        if (this.#filesTxRollbackFailed || this.#txEpoch?.rollbackFailed) {
          storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
        }
        const enclosing = activeFilesTxFrame(this, this.#rootDir, parentScope)
        if (enclosing) {
          const sharesExactPath = (candidate, snap) => {
            if (
              candidate.norm === snap.norm
              || candidate.aliases.has(snap.norm)
              || candidate.createdAliases.has(snap.norm)
              || snap.aliases.has(candidate.norm)
              || snap.createdAliases.has(candidate.norm)
            ) {
              return true
            }
            for (const aNorm of snap.aliases.keys()) {
              if (candidate.aliases.has(aNorm) || candidate.createdAliases.has(aNorm)) return true
            }
            for (const aNorm of snap.createdAliases.keys()) {
              if (candidate.aliases.has(aNorm) || candidate.createdAliases.has(aNorm)) return true
            }
            return false
          }
          for (const [folded, bucket] of scope.preImages) {
            let enclosingBucket = enclosing.preImages.get(folded)
            if (!enclosingBucket) {
              enclosingBucket = []
              enclosing.preImages.set(folded, enclosingBucket)
            }
            for (const snap of bucket) {
              if (!snap.mutated) continue
              let prior = enclosingBucket.find(candidate => candidate.mutated && sharesExactPath(candidate, snap))
              if (!prior && enclosingBucket.length > 0) {
                for (const candidate of enclosingBucket) {
                  if (!candidate.mutated) continue
                  // NEVER alias two distinct keys based on historical (dev, ino)
                  // (which wrongly merges hard links on case-sensitive stores!).
                  if (keysAliasInFilesTx(this.#rootDir, candidate.norm, snap.norm, enclosing.dirCaseCache)) {
                    prior = candidate
                    break
                  }
                }
              }
              if (!prior) {
                enclosingBucket.push(snap)
              } else {
                prior.mutated = true
                prior.currentDev = snap.currentDev
                prior.currentIno = snap.currentIno
                for (const [aNorm, aFull] of snap.aliases) {
                  if (prior.existed && aNorm !== prior.norm && !prior.aliases.has(aNorm)) {
                    if (!snap.existed) {
                      prior.createdAliases.set(aNorm, aFull)
                    } else {
                      const stP = lstatSafe(prior.full, { bigint: true })
                      const stA = lstatSafe(aFull, { bigint: true })
                      if (!stP || !stA || !sameFileIdentity(stP, stA)) {
                        prior.createdAliases.set(aNorm, aFull)
                      } else {
                        prior.aliases.set(aNorm, aFull)
                      }
                    }
                  } else {
                    prior.aliases.set(aNorm, aFull)
                  }
                }
                for (const [aNorm, aFull] of snap.createdAliases) {
                  if (prior.existed) prior.createdAliases.set(aNorm, aFull)
                  else prior.aliases.set(aNorm, aFull)
                }
              }
            }
          }
          if (scope.createdDirs.length) {
            enclosing.createdDirs.push(...scope.createdDirs)
          }
        }
        return res
      } catch (error) {
        scope.active = false
        let rollbackErrors
        try {
          rollbackErrors = rollbackFilesTxFrame(this.#rootDir, scope, this.#filesTxRestoredHardLinks, this.#filesTxPins)
        } catch (unexpectedRollbackErr) {
          rollbackErrors = [unexpectedRollbackErr]
        }
        if (rollbackErrors.length > 0) {
          this.#filesTxRollbackFailed = true
          if (this.#txEpoch) {
            this.#txEpoch.rollbackFailed = true
          }
          throw new AggregateError(
            [error, ...rollbackErrors],
            `Files-mode blob transaction rollback failed: ${[error, ...rollbackErrors].map(e => e?.message ?? String(e)).join('; ')}`,
          )
        }
        throw error
      } finally {
        scope.active = false
      }
    }))
  }
}

export function createDshBlobStore(config, storage = null) {
  return new DshBlobStore(config, storage)
}
