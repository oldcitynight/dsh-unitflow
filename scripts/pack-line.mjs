#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
// 10-line DSH compatibility packager for dsh-unitflow.
// Reads compat/lines.json, stamps per-slot engines/peerDependencies/client.inject
// and DSH-COMPATIBILITY.json in an isolated staging copy, packs .tgz tarballs,
// and emits SHA256SUMS.json.
import { sandboxTiers } from '../platform/sandbox.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import { atomicRename, syncDirectory } from '../platform/fs.mjs'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { gunzipSync } from 'node:zlib'
import { createHash, randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'

const PACKAGE_ROOT = path.resolve(fileURLToPath(new URL('../', import.meta.url)))
const DEFAULT_LINES_PATH = path.join(PACKAGE_ROOT, 'compat', 'lines.json')
const DEFAULT_OUT_DIR = path.join(PACKAGE_ROOT, 'dist', 'lines')
const coreRequire = createRequire(import.meta.resolve('unitflow-core/package.json'))
const semver = coreRequire('semver')
const sleepBuffer = new Int32Array(new SharedArrayBuffer(4))

const PACK_TX_FILE = '.pack-tx.json'
const PACK_EPOCH_FILE = '.pack-tx.epoch'
const PACK_LOCK_PREFIX = '.pack-manifest.lock'
const PACK_STAGE_PREFIX = '.pack-stage-'
const PACK_STAGING_PREFIX = '.pack-staging-'
const PACK_BACKUP_PREFIX = '.pack-backup-'
const PACK_SYM_PREFIX = '.pack-sym-'
const SHA256_RE = /^[0-9a-f]{64}$/
const SHA512_RE = /^[0-9a-f]{128}$/
const SAFE_TX_ID_RE = /^[A-Za-z0-9._-]+$/
const STAGE_DIR_RE = /^\.pack-stage-[A-Za-z0-9._-]+$/
const BACKUP_DIR_RE = /^\.pack-backup-[A-Za-z0-9._-]+$/
const STALE_UUID_TX_DIR_RE = /^\.pack-(?:stage|staging|backup)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const LINK_FALLBACK_CODES = new Set(['EXDEV', 'EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EMLINK', 'EACCES'])
const READ_ONLY_LOCK_CODES = new Set(['EROFS', 'EACCES', 'EPERM'])
const READ_ONLY_SEQLOCK_MAX_RETRIES = 5
const READ_ONLY_SEQLOCK_RETRY_DELAY_MS = 5
const EXPECTED_RELEASE_SLOTS = Object.freeze([0, 1, 2, 3, 4, 5, 6, 7, 8, 9])

function fail(code, message) {
  return Object.assign(new Error(message ? `${code}: ${message}` : code), { code })
}

function lstatOrNull(targetPath) {
  try {
    return fs.lstatSync(targetPath, { bigint: true })
  } catch (err) {
    if (err?.code === 'ENOENT') return null
    throw err
  }
}

function toggleAsciiCase(name) {
  let out = ''
  let changed = false
  for (let i = 0; i < name.length; i++) {
    const ch = name[i]
    const lower = ch.toLowerCase()
    const upper = ch.toUpperCase()
    if (lower !== upper) {
      out += ch === lower ? upper : lower
      changed = true
    } else {
      out += ch
    }
  }
  return changed ? out : null
}

export function isDirectoryCaseInsensitive(dir, probeNames = []) {
  const candidates = []
  for (const name of probeNames) {
    if (typeof name === 'string' && name && toggleAsciiCase(name)) candidates.push(name)
  }
  for (const fallback of ['SHA256SUMS.json', 'DSH-COMPATIBILITY.json', PACK_LOCK_PREFIX]) {
    if (!candidates.includes(fallback)) candidates.push(fallback)
  }
  for (const name of candidates) {
    const origStat = lstatOrNull(path.join(dir, name))
    if (!origStat) continue
    const toggled = toggleAsciiCase(name)
    if (!toggled || toggled === name) continue
    const altStat = lstatOrNull(path.join(dir, toggled))
    if (altStat && altStat.dev === origStat.dev && altStat.ino === origStat.ino) {
      return true
    }
    return false
  }
  return process.platform === 'win32' || process.platform === 'darwin'
}

function statRegularArchiveOrNull(targetPath) {
  const lst = lstatOrNull(targetPath)
  if (!lst) return null
  try {
    const st = fs.statSync(targetPath, { bigint: true })
    if (!st.isFile()) {
      throw fail('PACK_EXISTING_ARCHIVE_INVALID', `${targetPath} is not a regular file`)
    }
    return st
  } catch (err) {
    if (err?.code === 'ENOENT') return null
    throw err
  }
}

function statRetainedRegularArchiveOrNull(targetPath) {
  const lst = lstatOrNull(targetPath)
  if (!lst) return null
  if (lst.isSymbolicLink()) {
    throw fail('PACK_SYMLINK_ARCHIVE_UNSUPPORTED', `Retained published archive must not be a symlink: ${targetPath}`)
  }
  if (!lst.isFile()) {
    throw fail('PACK_EXISTING_ARCHIVE_INVALID', `${targetPath} is not a regular file`)
  }
  try {
    const st = fs.statSync(targetPath, { bigint: true })
    if (!st.isFile()) {
      throw fail('PACK_EXISTING_ARCHIVE_INVALID', `${targetPath} is not a regular file`)
    }
    return st
  } catch (err) {
    if (err?.code === 'ENOENT') return null
    throw err
  }
}

function writeExclusiveFsynced(targetPath, bytes, mode = null) {
  const exactPosixMode = process.platform !== 'win32' && typeof mode === 'number'
  const targetMode = exactPosixMode ? (mode & 0o7777) : 0o644
  const openMode = exactPosixMode ? 0o600 : 0o644
  const fd = fs.openSync(targetPath, 'wx', openMode)
  try {
    fs.writeFileSync(fd, bytes)
    if (process.platform !== 'win32') {
      fs.fchmodSync(fd, targetMode)
    }
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  if (exactPosixMode) {
    const st = lstatOrNull(targetPath)
    if (st && !st.isSymbolicLink() && st.isFile() && Number(st.mode & 0o7777n) !== targetMode) {
      fs.chmodSync(targetPath, targetMode)
    }
  }
}

function writeFileAtomic(dir, name, bytes, { onRenamed } = {}) {
  const staged = path.join(dir, '.' + name + '.' + randomUUID() + '.tmp')
  let renamed = false
  try {
    writeExclusiveFsynced(staged, bytes)
    atomicRename(staged, path.join(dir, name))
    renamed = true
    if (typeof onRenamed === 'function') {
      onRenamed()
    }
  } finally {
    if (!renamed) {
      try { fs.rmSync(staged, { force: true }) } catch {}
    }
  }
}

const pendingPackLeaseReleases = new Map()

function normalizePackLockKey(lockPath) {
  const resolved = path.resolve(lockPath)
  const dir = path.dirname(resolved)
  let canonicalDir = dir
  try {
    canonicalDir = fs.realpathSync(dir)
  } catch {}
  return path.join(canonicalDir, path.basename(resolved))
}

function trackPendingPackLeaseRelease(lockPath, lease) {
  if (!lease || typeof lease.release !== 'function') return
  const key = normalizePackLockKey(lockPath)
  let pending = pendingPackLeaseReleases.get(key)
  if (!pending) {
    pending = new Set()
    pendingPackLeaseReleases.set(key, pending)
  }
  pending.add(lease)
}

function drainPendingPackLeaseReleases(lockPath) {
  if (typeof lockPath !== 'string' || !lockPath) return
  const key = normalizePackLockKey(lockPath)
  const pending = pendingPackLeaseReleases.get(key)
  if (!pending || pending.size === 0) return
  let firstErr = null
  for (const lease of [...pending]) {
    try {
      lease.release()
      pending.delete(lease)
    } catch (err) {
      if (!firstErr) firstErr = err
    }
  }
  if (pending.size === 0) {
    pendingPackLeaseReleases.delete(key)
  }
  if (firstErr) throw firstErr
}

function releasePackLease(lockPath, lease) {
  try {
    lease.release()
  } catch (err) {
    if (err?.code !== 'LOCK_OWNERSHIP_CHANGED') {
      trackPendingPackLeaseRelease(lockPath, lease)
    }
    throw err
  }
}

function acquirePackLease(lockPath, timeoutMs = 30000) {
  drainPendingPackLeaseReleases(lockPath)
  const deadline = Date.now() + timeoutMs
  for (let attempt = 0; ; attempt++) {
    try {
      return acquireFileLease(lockPath, { busy: 'PACK_MANIFEST_BUSY' })
    } catch (error) {
      if (error?.code !== 'PACK_MANIFEST_BUSY' || Date.now() >= deadline) throw error
      const waitMs = Math.min(100, 10 * 2 ** Math.min(attempt, 4))
      Atomics.wait(sleepBuffer, 0, 0, Math.min(waitMs, Math.max(1, deadline - Date.now())))
    }
  }
}

function compatibilityTarballName(row) {
  if (typeof row?.tarball === 'string' && row.tarball) return row.tarball
  if (typeof row?.archive === 'string' && row.archive) return row.archive
  if (typeof row?.package === 'string' && typeof row?.version === 'string') {
    return `${row.package.replace(/^@/, '').replace('/', '-')}-${row.version}.tgz`
  }
  return null
}

function isSafeChildName(name) {
  return typeof name === 'string' &&
    name.length > 0 &&
    name !== '.' &&
    name !== '..' &&
    !name.includes('/') &&
    !name.includes('\\') &&
    !name.includes('\0') &&
    path.basename(name) === name
}

function assertSafeChildName(name, label) {
  if (!isSafeChildName(name)) {
    throw fail('PACK_TX_INVALID_PATH', `Invalid ${label}: ${String(name)}`)
  }
}

function isSafeTargetName(name) {
  return isSafeChildName(name) &&
    name !== PACK_TX_FILE &&
    name !== PACK_EPOCH_FILE &&
    !name.startsWith(PACK_LOCK_PREFIX) &&
    !name.startsWith(PACK_STAGE_PREFIX) &&
    !name.startsWith(PACK_STAGING_PREFIX) &&
    !name.startsWith(PACK_BACKUP_PREFIX) &&
    !name.startsWith(PACK_SYM_PREFIX)
}

function readPackEpoch(outDir, { tolerateEnoent = false } = {}) {
  const epochPath = path.join(outDir, PACK_EPOCH_FILE)
  const st = lstatOrNull(epochPath)
  if (!st) {
    return { exists: false, seq: 0, txId: null, raw: null, dev: null, ino: null, mtimeNs: null, size: null }
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw fail('PACK_WAL_CORRUPT', `${PACK_EPOCH_FILE} must be a regular file`)
  }
  let raw
  try {
    raw = fs.readFileSync(epochPath, 'utf8')
  } catch (err) {
    if (tolerateEnoent && err?.code === 'ENOENT') {
      return { exists: false, seq: 0, txId: null, raw: null, dev: null, ino: null, mtimeNs: null, size: null, raced: true }
    }
    throw err
  }
  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch (err) {
    throw fail('PACK_WAL_CORRUPT', `Unparseable ${PACK_EPOCH_FILE}: ${err?.message ?? err}`)
  }
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    !Number.isSafeInteger(parsed.seq) ||
    parsed.seq < 0 ||
    (parsed.txId !== null && parsed.txId !== undefined && typeof parsed.txId !== 'string')
  ) {
    throw fail('PACK_WAL_CORRUPT', `Malformed ${PACK_EPOCH_FILE}`)
  }
  return {
    exists: true,
    seq: parsed.seq,
    txId: parsed.txId ?? null,
    raw,
    dev: st.dev,
    ino: st.ino,
    mtimeNs: st.mtimeNs,
    size: st.size,
  }
}

function writePackEpoch(outDir, { seq, txId = null, onRenamed } = {}) {
  const payload = Buffer.from(JSON.stringify({ schema: 1, seq, txId }) + '\n', 'utf8')
  writeFileAtomic(outDir, PACK_EPOCH_FILE, payload, { onRenamed })
  syncDirectory(outDir)
}

function advancePackEpochToEven(outDir, txId = null) {
  const cur = readPackEpoch(outDir)
  const nextEven = cur.exists
    ? (cur.seq % 2 === 0 ? cur.seq + 2 : cur.seq + 1)
    : 2
  writePackEpoch(outDir, { seq: nextEven, txId })
  return nextEven
}

function snapshotManifestStat(targetPath) {
  const st = statRegularArchiveOrNull(targetPath)
  if (!st) return null
  return { dev: st.dev, ino: st.ino, mtimeNs: st.mtimeNs, size: st.size }
}

function sameFileSnapshot(a, b) {
  if (a === null && b === null) return true
  if (a === null || b === null) return false
  return a.dev === b.dev && a.ino === b.ino && a.mtimeNs === b.mtimeNs && a.size === b.size
}

function sameEpochSnapshot(a, b) {
  if (a.exists !== b.exists) return false
  if (!a.exists) return true
  return a.seq === b.seq &&
    a.txId === b.txId &&
    a.raw === b.raw &&
    a.dev === b.dev &&
    a.ino === b.ino &&
    a.mtimeNs === b.mtimeNs &&
    a.size === b.size
}

function inspectReadOnlyQuiescence(outDir) {
  const txStat = lstatOrNull(path.join(outDir, PACK_TX_FILE))
  if (txStat !== null) {
    return {
      quiescent: false,
      reasonCode: 'PACK_READONLY_RECOVERY_REQUIRED',
      message: `Pending ${PACK_TX_FILE} cannot be recovered on read-only distribution: ${outDir}`,
      epoch: null,
    }
  }
  const ownerStat = lstatOrNull(path.join(outDir, PACK_LOCK_PREFIX + '.owner'))
  if (ownerStat !== null) {
    return {
      quiescent: false,
      reasonCode: 'PACK_LOCK_BUSY',
      message: `Active lock sentinel ${PACK_LOCK_PREFIX}.owner present in read-only directory: ${outDir}`,
      epoch: null,
    }
  }
  const epoch = readPackEpoch(outDir, { tolerateEnoent: true })
  if (epoch.raced || (epoch.exists && (epoch.seq % 2) !== 0)) {
    return {
      quiescent: false,
      reasonCode: 'PACK_LOCK_BUSY',
      message: `Active publication epoch (${PACK_EPOCH_FILE} seq=${epoch.seq}) in read-only directory: ${outDir}`,
      epoch,
    }
  }
  return { quiescent: true, reasonCode: null, message: null, epoch }
}

function assertReadOnlyPackQuiescent(outDir) {
  const state = inspectReadOnlyQuiescence(outDir)
  if (!state.quiescent) {
    throw fail(state.reasonCode, state.message)
  }
  return state.epoch
}

function mkdtempWithMode(prefix, mode = 0o700) {
  const dir = fs.mkdtempSync(prefix)
  if (process.platform !== 'win32') fs.chmodSync(dir, mode)
  return dir
}

function ensureDirWithMode(targetDir, mode = 0o755) {
  const resolved = path.resolve(targetDir)
  if (fs.existsSync(resolved)) {
    if (process.platform !== 'win32') {
      const st = fs.statSync(resolved)
      if (st.isDirectory() && (st.mode & 0o700) !== 0o700) {
        fs.chmodSync(resolved, (st.mode & 0o7777) | (mode & 0o700))
      }
    }
    return resolved
  }
  const missing = []
  let cursor = resolved
  while (!fs.existsSync(cursor)) {
    missing.push(cursor)
    const parent = path.dirname(cursor)
    if (parent === cursor) break
    cursor = parent
  }
  for (let i = missing.length - 1; i >= 0; i--) {
    const dirPath = missing[i]
    try {
      fs.mkdirSync(dirPath, { mode })
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
    }
    if (process.platform !== 'win32') {
      fs.chmodSync(dirPath, mode)
    }
  }
  return resolved
}

function withPackManifestLock(outDir, lockTimeoutMs, fn) {
  ensureDirWithMode(outDir, 0o755)
  const lockPath = path.join(outDir, PACK_LOCK_PREFIX)
  const lease = acquirePackLease(lockPath, lockTimeoutMs)
  try {
    return fn(lease)
  } finally {
    releasePackLease(lockPath, lease)
  }
}

function withPackManifestLockReadOnly(outDir, lockTimeoutMs, fn, { allowSeqlockRetry = false, maxRetries = READ_ONLY_SEQLOCK_MAX_RETRIES } = {}) {
  const lockPath = path.join(outDir, PACK_LOCK_PREFIX)
  let lease
  try {
    lease = acquirePackLease(lockPath, lockTimeoutMs)
  } catch (err) {
    if (!READ_ONLY_LOCK_CODES.has(err?.code)) throw err
    if (!allowSeqlockRetry) {
      const epochBefore = assertReadOnlyPackQuiescent(outDir)
      const result = fn({ readOnly: true, lockError: err })
      const epochAfter = assertReadOnlyPackQuiescent(outDir)
      if (!sameEpochSnapshot(epochBefore, epochAfter)) {
        throw fail('PACK_LOCK_BUSY', `Concurrent pack publication detected in read-only directory: ${outDir}`)
      }
      return result
    }
    const compatPath = path.join(outDir, 'DSH-COMPATIBILITY.json')
    const sumsPath = path.join(outDir, 'SHA256SUMS.json')
    const retries = Number.isInteger(maxRetries) && maxRetries >= 0 ? maxRetries : READ_ONLY_SEQLOCK_MAX_RETRIES
    for (let attempt = 0; attempt <= retries; attempt++) {
      const preQ = inspectReadOnlyQuiescence(outDir)
      if (!preQ.quiescent) {
        if (attempt < retries) {
          Atomics.wait(sleepBuffer, 0, 0, READ_ONLY_SEQLOCK_RETRY_DELAY_MS)
          continue
        }
        throw fail(preQ.reasonCode, preQ.message)
      }
      const epochBefore = preQ.epoch
      const compatBefore = snapshotManifestStat(compatPath)
      const sumsBefore = snapshotManifestStat(sumsPath)
      let result
      let readErr = null
      try {
        result = fn({ readOnly: true, lockError: err })
      } catch (caught) {
        readErr = caught
      }
      const postQ = inspectReadOnlyQuiescence(outDir)
      const compatAfter = snapshotManifestStat(compatPath)
      const sumsAfter = snapshotManifestStat(sumsPath)
      const snapshotUnchanged =
        postQ.quiescent &&
        sameEpochSnapshot(epochBefore, postQ.epoch) &&
        sameFileSnapshot(compatBefore, compatAfter) &&
        sameFileSnapshot(sumsBefore, sumsAfter)
      if (snapshotUnchanged) {
        if (readErr !== null) throw readErr
        return result
      }
      if (attempt < retries) {
        if (!postQ.quiescent) {
          Atomics.wait(sleepBuffer, 0, 0, READ_ONLY_SEQLOCK_RETRY_DELAY_MS)
        }
        continue
      }
      if (!postQ.quiescent) {
        throw fail(postQ.reasonCode, postQ.message)
      }
      throw fail(
        'PACK_LOCK_BUSY',
        `Concurrent pack publication detected during read-only read after ${retries + 1} attempts: ${outDir}`,
      )
    }
  }
  try {
    return fn({ readOnly: false, lease })
  } finally {
    releasePackLease(lockPath, lease)
  }
}

function backupRegularFile(sourcePath, backupPath, bytes, mode = null) {
  try {
    fs.linkSync(sourcePath, backupPath)
    return
  } catch (err) {
    if (!LINK_FALLBACK_CODES.has(err?.code)) throw err
  }
  writeExclusiveFsynced(backupPath, bytes, mode)
}

function restoreSymlinkAtomic(outDir, targetName, linkTarget) {
  const targetPath = path.join(outDir, targetName)
  const cur = lstatOrNull(targetPath)
  if (cur && cur.isSymbolicLink() && fs.readlinkSync(targetPath) === linkTarget) return
  const tmpLink = path.join(outDir, PACK_SYM_PREFIX + randomUUID() + '.tmp')
  let renamed = false
  fs.symlinkSync(linkTarget, tmpLink)
  try {
    atomicRename(tmpLink, targetPath)
    renamed = true
  } finally {
    if (!renamed) {
      try { fs.unlinkSync(tmpLink) } catch {}
    }
  }
}

function getPriorExpectedSize(prior, targetName) {
  const hasSize = prior.size !== undefined
  const hasBytes = prior.bytes !== undefined
  if (!hasSize && !hasBytes) {
    throw fail('PACK_WAL_CORRUPT', `Missing prior size for ${targetName}`)
  }
  if (hasSize && (!Number.isSafeInteger(prior.size) || prior.size < 0)) {
    throw fail('PACK_WAL_CORRUPT', `Invalid prior.size for ${targetName}: ${String(prior.size)}`)
  }
  if (hasBytes && (!Number.isSafeInteger(prior.bytes) || prior.bytes < 0)) {
    throw fail('PACK_WAL_CORRUPT', `Invalid prior.bytes for ${targetName}: ${String(prior.bytes)}`)
  }
  if (hasSize && hasBytes && prior.size !== prior.bytes) {
    throw fail('PACK_WAL_CORRUPT', `Contradictory prior.size (${prior.size}) and prior.bytes (${prior.bytes}) for ${targetName}`)
  }
  return hasSize ? prior.size : prior.bytes
}

function validateWalTransaction(tx, { caseInsensitive = false } = {}) {
  if (!tx || typeof tx !== 'object' || Array.isArray(tx)) {
    throw fail('PACK_WAL_CORRUPT', 'Malformed .pack-tx.json journal')
  }
  if (tx.schema !== 1 || typeof tx.txId !== 'string' || !SAFE_TX_ID_RE.test(tx.txId)) {
    throw fail('PACK_WAL_CORRUPT', 'Invalid WAL schema or txId')
  }
  if (
    tx.state !== 'STAGING' &&
    tx.state !== 'staging' &&
    tx.state !== 'prepared' &&
    tx.state !== 'COMMITTED' &&
    tx.state !== 'committed'
  ) {
    throw fail('PACK_WAL_CORRUPT', `Unknown WAL state: ${String(tx.state)}`)
  }
  const expectedStageDir = PACK_STAGE_PREFIX + tx.txId
  const expectedBackupDir = PACK_BACKUP_PREFIX + tx.txId
  if (
    typeof tx.stageDir !== 'string' ||
    !STAGE_DIR_RE.test(tx.stageDir) ||
    !isSafeChildName(tx.stageDir) ||
    tx.stageDir !== expectedStageDir
  ) {
    throw fail('PACK_WAL_CORRUPT', `Invalid WAL stageDir: ${String(tx.stageDir)} (expected ${expectedStageDir})`)
  }
  if (
    typeof tx.backupDir !== 'string' ||
    !BACKUP_DIR_RE.test(tx.backupDir) ||
    !isSafeChildName(tx.backupDir) ||
    tx.backupDir !== expectedBackupDir
  ) {
    throw fail('PACK_WAL_CORRUPT', `Invalid WAL backupDir: ${String(tx.backupDir)} (expected ${expectedBackupDir})`)
  }
  if (!Array.isArray(tx.targets)) {
    throw fail('PACK_WAL_CORRUPT', 'WAL targets must be an array')
  }
  const seenTargets = new Set()
  for (const entry of tx.targets) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw fail('PACK_WAL_CORRUPT', 'Invalid WAL target entry')
    }
    const targetKey = typeof entry.name === 'string' && caseInsensitive ? entry.name.toLowerCase() : entry.name
    if (!isSafeTargetName(entry.name) || seenTargets.has(targetKey)) {
      throw fail('PACK_WAL_CORRUPT', `Invalid or duplicate WAL target name: ${String(entry.name)}`)
    }
    seenTargets.add(targetKey)
    const prior = entry.prior
    if (!prior || typeof prior !== 'object' || Array.isArray(prior)) {
      throw fail('PACK_WAL_CORRUPT', `Missing or invalid WAL prior for ${entry.name}`)
    }
    if (prior.kind === 'absent') continue
    if (prior.kind === 'symlink') {
      if (typeof prior.target !== 'string' || !prior.target.length || prior.target.includes('\0')) {
        throw fail('PACK_WAL_CORRUPT', `Invalid symlink prior target for ${entry.name}`)
      }
      continue
    }
    if (prior.kind === 'file') {
      if (typeof prior.sha256 !== 'string' || !SHA256_RE.test(prior.sha256)) {
        throw fail('PACK_WAL_CORRUPT', `Invalid prior.sha256 for ${entry.name}`)
      }
      getPriorExpectedSize(prior, entry.name)
      if (prior.mode !== undefined && (!Number.isInteger(prior.mode) || prior.mode < 0 || prior.mode > 0o7777)) {
        throw fail('PACK_WAL_CORRUPT', `Invalid prior.mode for ${entry.name}: ${String(prior.mode)}`)
      }
      continue
    }
    throw fail('PACK_WAL_CORRUPT', `Unsupported prior kind for ${entry.name}: ${String(prior.kind)}`)
  }
  return tx
}

function assertSafeWalDirectory(outDir, dirName, label) {
  const dirPath = path.join(outDir, dirName)
  const st = lstatOrNull(dirPath)
  if (st !== null && (st.isSymbolicLink() || !st.isDirectory())) {
    throw fail('PACK_WAL_CORRUPT', `WAL ${label} must be a real directory: ${dirName}`)
  }
  return { dirPath, exists: st !== null }
}

function writeTxJournal(outDir, txRecord) {
  writeFileAtomic(outDir, PACK_TX_FILE, Buffer.from(JSON.stringify(txRecord, null, 2) + '\n', 'utf8'))
  syncDirectory(outDir)
}

function cleanupFinalizedWal(outDir, tx, { syncBeforeRemove = false } = {}) {
  const txPath = path.join(outDir, PACK_TX_FILE)
  const backup = assertSafeWalDirectory(outDir, tx.backupDir, 'backupDir')
  const stage = assertSafeWalDirectory(outDir, tx.stageDir, 'stageDir')
  // On COMMITTED WAL recovery, ALWAYS syncDirectory(outDir) FIRST so the
  // COMMITTED WAL entry and all target renames are guaranteed durable on disk
  // BEFORE deleting a single backup or stage file/directory!
  if (syncBeforeRemove) {
    syncDirectory(outDir)
  }
  // Strict ordering: remove backupDir and stageDir + syncDirectory(outDir) FIRST,
  // and ONLY unlink .pack-tx.json + syncDirectory(outDir) AFTER both dirs are gone.
  if (backup.exists) fs.rmSync(backup.dirPath, { recursive: true, force: true })
  if (stage.exists) fs.rmSync(stage.dirPath, { recursive: true, force: true })
  syncDirectory(outDir)
  fs.rmSync(txPath, { force: true })
  syncDirectory(outDir)
}

function restorePosixModeIfNeeded(targetPath, mode) {
  if (process.platform === 'win32' || typeof mode !== 'number') return
  const expectedMode = mode & 0o7777
  const st = lstatOrNull(targetPath)
  if (st && !st.isSymbolicLink() && st.isFile() && Number(st.mode & 0o7777n) !== expectedMode) {
    fs.chmodSync(targetPath, expectedMode)
  }
}

function rollbackPreparedTransaction(outDir, tx) {
  validateWalTransaction(tx, { caseInsensitive: isDirectoryCaseInsensitive(outDir) })
  const backupDirPath = path.join(outDir, tx.backupDir)

  // Pre-flight verification BEFORE mutating ANY published target: verify EVERY
  // file pre-image backup's exact byte length AND SHA-256 against the WAL's
  // recorded prior.size and prior.sha256 (even when the backup exists on disk!).
  // Any corruption fails closed with PACK_WAL_CORRUPT without overwriting any
  // published target and without removing .pack-tx.json.
  const verifiedBackups = new Map()
  for (const entry of tx.targets) {
    const prior = entry.prior
    if (prior.kind !== 'file') continue
    const expectedSize = getPriorExpectedSize(prior, entry.name)
    const backupPath = path.join(backupDirPath, entry.name)
    const targetPath = path.join(outDir, entry.name)
    const backupStat = lstatOrNull(backupPath)
    if (backupStat) {
      if (backupStat.isSymbolicLink() || !backupStat.isFile()) {
        throw fail('PACK_WAL_CORRUPT', `Backup pre-image for ${entry.name} is not a regular file`)
      }
      const backupBytes = fs.readFileSync(backupPath)
      const backupSha256 = createHash('sha256').update(backupBytes).digest('hex')
      if (backupBytes.length !== expectedSize || backupSha256 !== prior.sha256) {
        throw fail(
          'PACK_WAL_CORRUPT',
          `Backup pre-image for ${entry.name} failed integrity verification (expected ${expectedSize}B ${prior.sha256}, actual ${backupBytes.length}B ${backupSha256})`,
        )
      }
      verifiedBackups.set(entry.name, { backupPath, backupStat })
    } else {
      const targetStat = lstatOrNull(targetPath)
      if (!targetStat || targetStat.isSymbolicLink() || !targetStat.isFile()) {
        throw fail('PACK_WAL_CORRUPT', `Missing backup and target for ${entry.name}`)
      }
      const actualBytes = fs.readFileSync(targetPath)
      const actualSha256 = createHash('sha256').update(actualBytes).digest('hex')
      if (actualBytes.length !== expectedSize || actualSha256 !== prior.sha256) {
        throw fail(
          'PACK_WAL_CORRUPT',
          `Target ${entry.name} does not match pre-image digest and backup is absent (expected ${expectedSize}B ${prior.sha256}, actual ${actualBytes.length}B ${actualSha256})`,
        )
      }
      verifiedBackups.set(entry.name, { backupPath: null, backupStat: null })
    }
  }

  const rollbackErrors = []
  // Roll back every target in reverse order using ONLY non-truncating renames,
  // atomic symlink replacement, or unlink of newly created files — NEVER
  // open(..., 'w') / in-place truncation.
  for (let i = tx.targets.length - 1; i >= 0; i--) {
    const entry = tx.targets[i]
    const targetPath = path.join(outDir, entry.name)
    const prior = entry.prior
    try {
      if (prior.kind === 'absent') {
        const cur = lstatOrNull(targetPath)
        if (cur) fs.unlinkSync(targetPath)
      } else if (prior.kind === 'symlink') {
        restoreSymlinkAtomic(outDir, entry.name, prior.target)
      } else if (prior.kind === 'file') {
        const verified = verifiedBackups.get(entry.name)
        const targetStat = lstatOrNull(targetPath)
        if (verified?.backupStat) {
          const alreadySameInode = Boolean(
            targetStat && !targetStat.isSymbolicLink() && targetStat.isFile() &&
            targetStat.dev === verified.backupStat.dev && targetStat.ino === verified.backupStat.ino,
          )
          if (!alreadySameInode) {
            atomicRename(verified.backupPath, targetPath)
          }
        }
        restorePosixModeIfNeeded(targetPath, prior.mode)
      } else {
        throw fail('PACK_WAL_CORRUPT', `Missing or unsupported prior kind for ${entry.name}`)
      }
    } catch (rollbackErr) {
      rollbackErrors.push(rollbackErr)
    }
  }

  if (rollbackErrors.length === 0) {
    try { syncDirectory(outDir) } catch (syncErr) { rollbackErrors.push(syncErr) }
  }
  // Remove ONLY the WAL's explicitly recorded backup/stage dirs first, sync, and
  // ONLY THEN unlink .pack-tx.json once EVERY target has been cleanly restored;
  // if any step fails (e.g. persistent ENOSPC/EBUSY/EIO), retain .pack-tx.json
  // so the next recoverPackPublication(outDir) completes cleanup deterministically.
  if (rollbackErrors.length === 0) {
    try {
      cleanupFinalizedWal(outDir, tx)
    } catch (cleanupErr) {
      rollbackErrors.push(cleanupErr)
    }
  }
  return rollbackErrors
}

function sweepUntrackedStaleTxDirs(outDir) {
  const removed = []
  for (const name of fs.readdirSync(outDir)) {
    if (!STALE_UUID_TX_DIR_RE.test(name)) continue
    const full = path.join(outDir, name)
    const st = lstatOrNull(full)
    if (!st || st.isSymbolicLink() || !st.isDirectory()) continue
    fs.rmSync(full, { recursive: true, force: true })
    removed.push(name)
  }
  if (removed.length > 0) {
    syncDirectory(outDir)
  }
  return removed
}

function recoverPackPublicationLocked(outDir, { readOnly = false } = {}) {
  const txPath = path.join(outDir, PACK_TX_FILE)
  const txStat = lstatOrNull(txPath)
  if (!txStat) {
    // If a prior writer finalized/rolled back .pack-tx.json and crashed before
    // closing an odd seqlock epoch, heal the odd epoch to even while holding
    // the exclusive manifest lock. Also sweep only exact UUID-named stale
    // .pack-(stage|staging|backup)-<uuid> directories left by an untracked
    // pre-WAL crash (never touching non-UUID user directories or .tmp files).
    if (!readOnly) {
      const epoch = readPackEpoch(outDir)
      if (epoch.exists && (epoch.seq % 2) !== 0) {
        writePackEpoch(outDir, { seq: epoch.seq + 1, txId: epoch.txId })
      }
      const removed = sweepUntrackedStaleTxDirs(outDir)
      if (removed.length > 0) {
        return { recovered: true, txId: null, action: 'cleaned-stale-staging', removedDirs: removed }
      }
    }
    return { recovered: false, txId: null, action: 'none' }
  }
  if (readOnly) {
    throw fail(
      'PACK_READONLY_RECOVERY_REQUIRED',
      `Pending ${PACK_TX_FILE} cannot be recovered on read-only distribution: ${outDir}`,
    )
  }
  if (txStat.isSymbolicLink() || !txStat.isFile()) {
    throw fail('PACK_WAL_CORRUPT', `${txPath} must be a regular file`)
  }
  let tx
  try {
    tx = JSON.parse(fs.readFileSync(txPath, 'utf8'))
  } catch (parseErr) {
    throw fail('PACK_WAL_CORRUPT', `Unparseable .pack-tx.json journal: ${parseErr?.message ?? parseErr}`)
  }
  validateWalTransaction(tx, { caseInsensitive: isDirectoryCaseInsensitive(outDir) })
  if (tx.state === 'STAGING' || tx.state === 'staging') {
    cleanupFinalizedWal(outDir, tx)
    const epoch = readPackEpoch(outDir)
    if (epoch.exists && (epoch.seq % 2) !== 0) {
      advancePackEpochToEven(outDir, tx.txId)
    }
    return { recovered: true, txId: tx.txId, action: 'cleaned-staging' }
  }
  if (tx.state === 'COMMITTED' || tx.state === 'committed') {
    // Guarantee the COMMITTED WAL entry and all target renames are durable in
    // outDir via syncDirectory(outDir) BEFORE deleting a single backup file/dir;
    // then finish idempotent cleanup (backupDir & stageDir first, .pack-tx.json last).
    cleanupFinalizedWal(outDir, tx, { syncBeforeRemove: true })
    advancePackEpochToEven(outDir, tx.txId)
    return { recovered: true, txId: tx.txId, action: 'cleaned-committed' }
  }
  const errors = rollbackPreparedTransaction(outDir, tx)
  if (errors.length > 0) {
    const corrupt = errors.find(e => e?.code === 'PACK_WAL_CORRUPT')
    if (corrupt) throw corrupt
    throw Object.assign(
      fail('PACK_RECOVERY_FAILED', errors.map(e => e?.message ?? String(e)).join('; ')),
      { rollbackErrors: errors, cause: errors[0] },
    )
  }
  advancePackEpochToEven(outDir, tx.txId)
  return { recovered: true, txId: tx.txId, action: 'rolled-back' }
}

export function recoverPackPublication(outDir, { lockTimeoutMs = 30000 } = {}) {
  if (typeof outDir === 'string' && outDir) {
    drainPendingPackLeaseReleases(path.join(outDir, PACK_LOCK_PREFIX))
  }
  const dirStat = lstatOrNull(outDir)
  if (!dirStat) return { recovered: false, txId: null, action: 'none' }
  return withPackManifestLockReadOnly(outDir, lockTimeoutMs, ({ readOnly }) =>
    recoverPackPublicationLocked(outDir, { readOnly }),
  )
}

function stampCompatibilityReceipt(row, measured) {
  if (!row || typeof row !== 'object') return row
  const hasReceiptField =
    Object.hasOwn(row, 'size') ||
    Object.hasOwn(row, 'bytes') ||
    Object.hasOwn(row, 'sha256') ||
    Object.hasOwn(row, 'sha512')
  if (!hasReceiptField) return row
  const updated = { ...row }
  if (Object.hasOwn(updated, 'size')) updated.size = measured.bytes
  if (Object.hasOwn(updated, 'bytes')) updated.bytes = measured.bytes
  if (Object.hasOwn(updated, 'sha256')) updated.sha256 = measured.sha256
  if (Object.hasOwn(updated, 'sha512')) updated.sha512 = measured.sha512
  return updated
}

function assertCompatibilityReceiptConsistent(row, measured, manifestEntry) {
  if (!row || typeof row !== 'object') return
  const label = `DSH-COMPATIBILITY.json slot ${row.slot}`
  if (Object.hasOwn(row, 'size')) {
    if (!Number.isSafeInteger(row.size) || row.size !== measured.bytes ||
        (manifestEntry && row.size !== manifestEntry.bytes)) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} size (${String(row.size)}) contradicts measured archive size (${measured.bytes})`,
      )
    }
  }
  if (Object.hasOwn(row, 'bytes')) {
    if (!Number.isSafeInteger(row.bytes) || row.bytes !== measured.bytes ||
        (manifestEntry && row.bytes !== manifestEntry.bytes)) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} bytes (${String(row.bytes)}) contradicts measured archive size (${measured.bytes})`,
      )
    }
  }
  if (Object.hasOwn(row, 'sha256')) {
    if (typeof row.sha256 !== 'string' || row.sha256 !== measured.sha256 ||
        (manifestEntry && row.sha256 !== manifestEntry.sha256)) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} sha256 (${String(row.sha256)}) contradicts measured archive sha256 (${measured.sha256})`,
      )
    }
  }
  if (Object.hasOwn(row, 'sha512')) {
    if (typeof row.sha512 !== 'string' || row.sha512 !== measured.sha512 ||
        (manifestEntry && typeof manifestEntry.sha512 === 'string' && row.sha512 !== manifestEntry.sha512)) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} sha512 (${String(row.sha512)}) contradicts measured archive sha512 (${measured.sha512})`,
      )
    }
  }
}

function verifyTarHeaderChecksum(header) {
  const rawChecksum = header.subarray(148, 156).toString('ascii').replace(/\0.*$/, '').trim()
  if (!rawChecksum || !/^[0-7]+$/.test(rawChecksum)) {
    return false
  }
  const expected = Number.parseInt(rawChecksum, 8)
  if (!Number.isSafeInteger(expected)) return false
  let unsignedSum = 0
  let signedSum = 0
  for (let i = 0; i < 512; i++) {
    const byte = (i >= 148 && i < 156) ? 0x20 : header[i]
    unsignedSum += byte
    signedSum += byte > 127 ? byte - 256 : byte
  }
  return expected === unsignedSum || expected === signedSum
}

function canonicalizeTarMemberPath(rawPath, { isDir = false } = {}) {
  if (typeof rawPath !== 'string' || !rawPath || rawPath.includes('\0') || rawPath.includes('\\')) {
    throw fail('PACK_INTEGRITY_MISMATCH', 'Malformed empty, NUL, or backslash tar member path inside published archive')
  }
  if (rawPath.startsWith('/')) {
    throw fail('PACK_INTEGRITY_MISMATCH', `Absolute tar member path inside published archive: ${rawPath}`)
  }
  const withoutLeadingDotSlash = rawPath.startsWith('./') ? rawPath.slice(2) : rawPath
  const trimmed = isDir && withoutLeadingDotSlash.endsWith('/')
    ? withoutLeadingDotSlash.slice(0, -1)
    : withoutLeadingDotSlash
  const segments = trimmed.split('/')
  if (!trimmed || segments.some(seg => seg === '' || seg === '.' || seg === '..')) {
    throw fail('PACK_INTEGRITY_MISMATCH', `Non-canonical tar member path inside published archive: ${rawPath}`)
  }
  const normalized = path.posix.normalize(withoutLeadingDotSlash).replace(/\/+$/, '')
  if (!normalized || normalized === '.' || normalized === '..' || normalized.startsWith('../') || normalized.startsWith('/')) {
    throw fail('PACK_INTEGRITY_MISMATCH', `Invalid normalized tar member path inside published archive: ${rawPath}`)
  }
  return normalized
}

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/
const ENCODED_SLASH_RE = /%2f|%5c/i
const TRAILING_URL_ASCII_WS_RE = /[\x00-\x20]+$/
const URL_IGNORABLE_TAB_CRLF_RE = /[\t\n\r]/g
const HEX_DIGIT_RE = /^[0-9a-fA-F]$/
const TRAILING_PARTIAL_PERCENT_RE = /(%[0-9a-fA-F]?)$/
const LEADING_UTF8_CONT_BYTE_RE = /^%([89abAB][0-9a-fA-F])/
const SINGLE_CHAR_SEAM_CANDIDATES = '0123456789abcdefABCDEF%'
const PACKAGE_BASE_URL = new URL('file:///package/')
// Mirrors Node 24 PACKAGE_TARGET_RESOLVE invalidSegmentRegEx over target.slice(2)
// (rejecting ., .., %2e, %2e%2e, and node_modules segments bounded by / or \,
// including inside query/fragment strings, matching Node ERR_INVALID_PACKAGE_TARGET).
const INVALID_EXPORT_SEGMENT_RE = /(^|\\|\/)((\.|%2e)(\.|%2e)?|(n|%6e|%4e)(o|%6f|%4f)(d|%64|%44)(e|%65|%45)(_|%5f)(m|%6d|%4d)(o|%6f|%4f)(d|%64|%44)(u|%75|%55)(l|%6c|%4c)(e|%65|%45)(s|%73|%53))(\\|\/|$)/i

function splitExportTargetUrl(spec) {
  const hashIdx = spec.indexOf('#')
  const beforeHash = hashIdx === -1 ? spec : spec.slice(0, hashIdx)
  const fragment = hashIdx === -1 ? '' : spec.slice(hashIdx)
  const queryIdx = beforeHash.indexOf('?')
  const pathname = queryIdx === -1 ? beforeHash : beforeHash.slice(0, queryIdx)
  const query = queryIdx === -1 ? '' : beforeHash.slice(queryIdx)
  return { pathname, query, fragment }
}

// Match Node 24's first-stage `new URL(target, packageJSONUrl)`:
//   1. Trim trailing raw ASCII C0 controls and space ([\x00-\x20]+) and strip
//      ASCII tab/LF/CR (\t, \n, \r) from ANY position;
//   2. Split #fragment first, then ?query;
//   3. Percent-encode remaining non-trailing ASCII C0/space (code <= 0x20) in
//      pathname BEFORE wildcard '*' substitution so interior spaces/C0
//      (e.g. "./index.mjs *" or "./index.mjs* *") become %20/%01 and are NOT
//      stripped in Stage 2.
function normalizePatternTargetStage1(spec) {
  const trimmed = spec
    .replace(TRAILING_URL_ASCII_WS_RE, '')
    .replace(URL_IGNORABLE_TAB_CRLF_RE, '')
  const { pathname, query, fragment } = splitExportTargetUrl(trimmed)
  let encodedPathname = ''
  for (let i = 0; i < pathname.length; i++) {
    const code = pathname.charCodeAt(i)
    if (code <= 0x20) {
      encodedPathname += `%${code.toString(16).toUpperCase().padStart(2, '0')}`
    } else {
      encodedPathname += pathname[i]
    }
  }
  return `${encodedPathname}${query}${fragment}`
}

function hasExactJsModuleExtension(memberPath) {
  return typeof memberPath === 'string' &&
    (memberPath.endsWith('.mjs') || memberPath.endsWith('.js') || memberPath.endsWith('.cjs'))
}

function assertLoadableJsModuleMember(memberPath, fieldLabel, label) {
  if (!hasExactJsModuleExtension(memberPath)) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} ${fieldLabel} resolves to ${memberPath} without a loadable lowercase JS module extension (.mjs, .js, .cjs)`,
    )
  }
}

function resolveDeclaredArchiveMember(spec, fieldLabel, label) {
  if (typeof spec !== 'string' || !spec || spec.includes('\0') || spec.includes('\\') || CONTROL_CHAR_RE.test(spec)) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares invalid ${fieldLabel} entry point: ${String(spec)}`)
  }
  if (spec.includes('*')) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares wildcard ${fieldLabel} entry point: ${spec}`)
  }
  if (spec.startsWith('/')) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares absolute ${fieldLabel} entry point: ${spec}`)
  }
  const rel = spec.startsWith('./') ? spec.slice(2) : spec
  if (!rel || rel.split('/').some(seg => seg === '' || seg === '.' || seg === '..')) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares non-canonical ${fieldLabel} entry point: ${spec}`)
  }
  return `package/${path.posix.normalize(rel)}`
}

function isHexChar(ch) {
  return typeof ch === 'string' && ch.length === 1 && HEX_DIGIT_RE.test(ch)
}

function hexNibbleVariants(nibble) {
  const h = (nibble & 0x0f).toString(16)
  const lower = h.toLowerCase()
  const upper = h.toUpperCase()
  return lower === upper ? [lower] : [lower, upper]
}

function hexByteVariants(byte, { withPercent = true } = {}) {
  const hi = hexNibbleVariants((byte >> 4) & 0x0f)
  const lo = hexNibbleVariants(byte & 0x0f)
  const prefix = withPercent ? '%' : ''
  const out = []
  for (let i = 0; i < hi.length; i++) {
    for (let j = 0; j < lo.length; j++) {
      out.push(`${prefix}${hi[i]}${lo[j]}`)
    }
  }
  return out
}

function isValidUtf8Prefix(bytes) {
  if (!Array.isArray(bytes) || bytes.length < 1 || bytes.length > 3) return false
  const b0 = bytes[0]
  if (b0 >= 0xc2 && b0 <= 0xdf) {
    return bytes.length === 1
  }
  if (b0 >= 0xe0 && b0 <= 0xef) {
    if (bytes.length === 1) return true
    if (bytes.length !== 2) return false
    const b1 = bytes[1]
    if (b0 === 0xe0) return b1 >= 0xa0 && b1 <= 0xbf
    if (b0 === 0xed) return b1 >= 0x80 && b1 <= 0x9f
    return b1 >= 0x80 && b1 <= 0xbf
  }
  if (b0 >= 0xf0 && b0 <= 0xf4) {
    if (bytes.length === 1) return true
    const b1 = bytes[1]
    const b1Ok = b0 === 0xf0
      ? (b1 >= 0x90 && b1 <= 0xbf)
      : b0 === 0xf4
        ? (b1 >= 0x80 && b1 <= 0x8f)
        : (b1 >= 0x80 && b1 <= 0xbf)
    if (!b1Ok) return false
    if (bytes.length === 2) return true
    const b2 = bytes[2]
    return b2 >= 0x80 && b2 <= 0xbf
  }
  return false
}

function isDisallowedCompletedPercentByte(byte) {
  return byte === 0x2f || byte === 0x5c || byte < 0x20 || byte === 0x7f
}

function splitTrailingIncompleteUtf8(buf) {
  if (buf.length === 0) return { cleanStr: '', trailingBytes: [] }
  for (let trim = 0; trim <= Math.min(3, buf.length); trim++) {
    const splitPos = buf.length - trim
    if (trim > 0) {
      const tail = Array.from(buf.subarray(splitPos))
      if (!isValidUtf8Prefix(tail)) continue
    }
    const head = buf.subarray(0, splitPos)
    const headStr = head.toString('utf8')
    if (Buffer.from(headStr, 'utf8').equals(head)) {
      return {
        cleanStr: headStr,
        trailingBytes: trim > 0 ? Array.from(buf.subarray(splitPos)) : [],
      }
    }
  }
  return null
}

function parsePatternRawPart(rawPart, { allowLeading = false, allowTrailing = false } = {}, rejectEntry) {
  if (ENCODED_SLASH_RE.test(rawPart)) {
    throw rejectEntry()
  }
  let work = rawPart
  const leadingContBytes = []
  if (allowLeading) {
    while (leadingContBytes.length < 3) {
      const m = LEADING_UTF8_CONT_BYTE_RE.exec(work)
      if (!m) break
      leadingContBytes.push(Number.parseInt(m[1], 16))
      work = work.slice(3)
    }
  }
  let partialHex = ''
  let completeLeadBytes = []
  if (allowTrailing) {
    const partialMatch = TRAILING_PARTIAL_PERCENT_RE.exec(work)
    if (partialMatch) {
      partialHex = partialMatch[1]
      work = work.slice(0, work.length - partialHex.length)
    }
    let decodedDirectly = false
    try {
      decodeURIComponent(work)
      decodedDirectly = true
    } catch {
      decodedDirectly = false
    }
    if (!decodedDirectly) {
      let matched = false
      for (let k = 1; k <= 3; k++) {
        if (work.length < 3 * k) break
        const tailStr = work.slice(work.length - 3 * k)
        const bytes = []
        let allHex = true
        for (let j = 0; j < k; j++) {
          const slice = tailStr.slice(j * 3, j * 3 + 3)
          if (slice[0] !== '%' || !HEX_DIGIT_RE.test(slice[1]) || !HEX_DIGIT_RE.test(slice[2])) {
            allHex = false
            break
          }
          bytes.push(Number.parseInt(slice.slice(1), 16))
        }
        if (!allHex || !isValidUtf8Prefix(bytes)) continue
        const candidateInterior = work.slice(0, work.length - 3 * k)
        try {
          decodeURIComponent(candidateInterior)
          completeLeadBytes = bytes
          work = candidateInterior
          matched = true
          break
        } catch {
          // continue trying larger k
        }
      }
      if (!matched) {
        throw rejectEntry()
      }
    }
  }
  let interiorDecoded
  try {
    interiorDecoded = decodeURIComponent(work)
  } catch {
    throw rejectEntry()
  }
  const hasBoundarySplit =
    leadingContBytes.length > 0 ||
    completeLeadBytes.length > 0 ||
    partialHex.length > 0
  return {
    raw: rawPart,
    interiorRaw: work,
    interiorDecoded,
    leadingContBytes,
    completeLeadBytes,
    partialHex,
    hasBoundarySplit,
  }
}

function parseExportTargetPath(spec, fieldLabel, label, { allowWildcard = false } = {}) {
  if (typeof spec !== 'string' || !spec.startsWith('./')) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares invalid ${fieldLabel} target: ${String(spec)}`)
  }
  if (INVALID_EXPORT_SEGMENT_RE.test(spec.slice(2))) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares forbidden path segment in ${fieldLabel} target: ${spec}`)
  }
  // Match Node 24 WHATWG URL parsing (OC R14 #8): trim raw trailing ASCII
  // C0 controls and space ([\x00-\x20]+, NOT %20) and strip ASCII tab/LF/CR
  // (\t, \n, \r) anywhere BEFORE splitting #fragment and ?query.
  const trimmedSpec = spec
    .replace(TRAILING_URL_ASCII_WS_RE, '')
    .replace(URL_IGNORABLE_TAB_CRLF_RE, '')
  const { pathname, query, fragment } = splitExportTargetUrl(trimmedSpec)
  if (!pathname.startsWith('./')) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares invalid ${fieldLabel} target: ${String(spec)}`)
  }
  const rel = pathname.slice(2)
  if (!rel) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares empty ${fieldLabel} target: ${spec}`)
  }
  // Count RAW literal '*' wildcards BEFORE percent-decoding so %2A / %2a is ALWAYS
  // treated as a literal '*' character (NEVER a wildcard substitution!).
  // DSH R16 #10: Exact non-pattern export keys (allowWildcard === false) perform
  // NO '*' substitution in Node 24, so literal '*' resolves to the exact literal
  // regular file in package/ (e.g. "./fixed": "./session*.mjs" -> package/session*.mjs).
  const rawStarCount = pathname.split('*').length - 1
  const isPattern = allowWildcard && rawStarCount > 0
  if (!isPattern) {
    if (pathname.includes('\\') || pathname.includes('\0') || CONTROL_CHAR_RE.test(pathname)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares invalid ${fieldLabel} target: ${String(spec)}`)
    }
    if (ENCODED_SLASH_RE.test(pathname)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares encoded path separator in ${fieldLabel} target: ${spec}`)
    }
    const rawSegments = rel.split('/')
    const decodedSegments = []
    for (const rawSeg of rawSegments) {
      if (!rawSeg) {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares non-canonical ${fieldLabel} target: ${spec}`)
      }
      let decoded
      try {
        decoded = decodeURIComponent(rawSeg)
      } catch {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares malformed percent-encoding in ${fieldLabel} target: ${spec}`)
      }
      if (
        !decoded ||
        decoded === '.' ||
        decoded === '..' ||
        decoded.toLowerCase() === 'node_modules' ||
        decoded.includes('/') ||
        decoded.includes('\\') ||
        CONTROL_CHAR_RE.test(decoded)
      ) {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares forbidden decoded segment in ${fieldLabel} target: ${spec}`)
      }
      decodedSegments.push(decoded)
    }
    const member = `package/${decodedSegments.join('/')}`
    return {
      rawSpec: spec,
      trimmedSpec,
      stage1Template: trimmedSpec,
      pathname,
      query,
      fragment,
      hasQueryOrHash: query !== '' || fragment !== '',
      starCount: 0,
      isPattern: false,
      member,
      rawParts: [rel],
      parsedParts: null,
      hasBoundarySplitPercent: false,
      hasMalformedPostStarPercent: false,
      hasPostStarEmptyOrTrailingSlash: false,
      hasPostStarBackslash: false,
      templateParts: [member],
    }
  }

  // Pattern key with >= 1 raw '*' in pathname (before any '?' or '#').
  // Reject raw '\\' or non-ignorable C0 control chars strictly BEFORE the first '*'.
  const rawFirstStarIdx = pathname.indexOf('*')
  const rawBeforeFirstStarUnencoded = pathname.slice(0, rawFirstStarIdx)
  if (
    rawBeforeFirstStarUnencoded.includes('\\') ||
    rawBeforeFirstStarUnencoded.includes('\0') ||
    CONTROL_CHAR_RE.test(rawBeforeFirstStarUnencoded)
  ) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares invalid ${fieldLabel} target: ${String(spec)}`)
  }
  const stage1Template = normalizePatternTargetStage1(spec)
  const { pathname: s1Pathname, query: s1Query, fragment: s1Fragment } = splitExportTargetUrl(stage1Template)
  const firstStarIdx = s1Pathname.indexOf('*')
  const rawBeforeFirstStar = s1Pathname.slice(0, firstStarIdx)
  const rawAfterFirstStar = s1Pathname.slice(firstStarIdx + 1)
  if (ENCODED_SLASH_RE.test(rawBeforeFirstStar)) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares encoded path separator in ${fieldLabel} target: ${spec}`)
  }
  // Strictly reject pre-'*' '//' and invalid complete prefix segments, while
  // allowing trailing '/' and '//' strictly AFTER the first '*' on exports
  // pattern targets so Mode 2 query/fragment truncation (e.g. "./compat/*/" and
  // "./compat/*//unused.mjs" -> "./n/file.mjs?1", Pi R18) matches Node 24.22.2!
  const rawPrefixRel = rawBeforeFirstStar.slice(2)
  if (rawPrefixRel.startsWith('/') || rawPrefixRel.includes('//')) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares non-canonical ${fieldLabel} target: ${spec}`)
  }
  const prefixSegments = rawPrefixRel.split('/')
  for (let i = 0; i < prefixSegments.length - 1; i++) {
    const seg = prefixSegments[i]
    if (!seg) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares non-canonical ${fieldLabel} target: ${spec}`)
    }
    let decoded
    try {
      decoded = decodeURIComponent(seg)
    } catch {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares malformed percent-encoding in ${fieldLabel} target: ${spec}`)
    }
    if (
      !decoded ||
      decoded === '.' ||
      decoded === '..' ||
      decoded.toLowerCase() === 'node_modules' ||
      decoded.includes('/') ||
      decoded.includes('\\') ||
      CONTROL_CHAR_RE.test(decoded)
    ) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares forbidden decoded segment in ${fieldLabel} target: ${spec}`)
    }
  }

  const s1Rel = s1Pathname.slice(2)
  const rawParts = s1Rel.split('*')
  const rejectTarget = () =>
    fail('PACK_INTEGRITY_MISMATCH', `${label} declares malformed percent-encoding in ${fieldLabel} target: ${spec}`)
  let hasMalformedPostStarPercent = false
  const parsedParts = rawParts.map((part, idx) => {
    if (idx === 0) {
      const p0 = parsePatternRawPart(part, { allowLeading: false, allowTrailing: true }, rejectTarget)
      if (p0.interiorDecoded.includes('\\') || CONTROL_CHAR_RE.test(p0.interiorDecoded)) {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares unsafe decoded segment in ${fieldLabel} target: ${spec}`)
      }
      return p0
    }
    try {
      const pi = parsePatternRawPart(part, { allowLeading: true, allowTrailing: idx < rawParts.length - 1 }, rejectTarget)
      if (pi.interiorDecoded.includes('\\') || CONTROL_CHAR_RE.test(pi.interiorDecoded)) {
        hasMalformedPostStarPercent = true
        return null
      }
      return pi
    } catch {
      hasMalformedPostStarPercent = true
      return null
    }
  })

  const hasPostStarEmptyOrTrailingSlash =
    s1Pathname.endsWith('/') || rawAfterFirstStar.includes('//')
  const hasPostStarBackslash = rawAfterFirstStar.includes('\\')
  const hasBoundarySplitPercent = parsedParts.some(p => p !== null && p.hasBoundarySplit)

  if (!hasMalformedPostStarPercent && !hasPostStarEmptyOrTrailingSlash && !hasPostStarBackslash) {
    const fixedSegments = s1Rel.split('/').filter(rawSeg => !rawSeg.includes('*'))
    for (const rawSeg of fixedSegments) {
      if (!rawSeg) {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares non-canonical ${fieldLabel} target: ${spec}`)
      }
      let decoded
      try {
        decoded = decodeURIComponent(rawSeg)
      } catch {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares malformed percent-encoding in ${fieldLabel} target: ${spec}`)
      }
      if (
        !decoded ||
        decoded === '.' ||
        decoded === '..' ||
        decoded.toLowerCase() === 'node_modules' ||
        decoded.includes('/') ||
        decoded.includes('\\') ||
        CONTROL_CHAR_RE.test(decoded)
      ) {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares forbidden decoded segment in ${fieldLabel} target: ${spec}`)
      }
    }
  }

  const templateParts =
    !hasMalformedPostStarPercent &&
    !hasPostStarEmptyOrTrailingSlash &&
    !hasPostStarBackslash &&
    !hasBoundarySplitPercent
      ? [`package/${parsedParts[0].interiorDecoded}`, ...parsedParts.slice(1).map(p => p.interiorDecoded)]
      : null

  return {
    rawSpec: spec,
    trimmedSpec,
    stage1Template,
    pathname: s1Pathname,
    query: s1Query,
    fragment: s1Fragment,
    hasQueryOrHash: s1Query !== '' || s1Fragment !== '',
    starCount: rawStarCount,
    isPattern: true,
    member: null,
    rawParts,
    parsedParts,
    hasBoundarySplitPercent,
    hasMalformedPostStarPercent,
    hasPostStarEmptyOrTrailingSlash,
    hasPostStarBackslash,
    templateParts,
  }
}

function decodeExportTargetPath(spec, fieldLabel, label, { allowWildcard = false } = {}) {
  const parsed = parseExportTargetPath(spec, fieldLabel, label, { allowWildcard })
  if (!parsed.isPattern) return parsed.member
  return parsed.templateParts ? parsed.templateParts.join('*') : `package/${parsed.rawParts.join('*')}`
}

function compareExportPatternKeys(keyA, keyB) {
  const baseLengthA = keyA.indexOf('*')
  const baseLengthB = keyB.indexOf('*')
  if (baseLengthA > baseLengthB) return -1
  if (baseLengthB > baseLengthA) return 1
  if (keyA.length > keyB.length) return -1
  if (keyB.length > keyA.length) return 1
  return 0
}

function resolveWinningExportKey(exportsObj, subpath, sortedPatternKeys) {
  if (Object.hasOwn(exportsObj, subpath) && !subpath.includes('*') && !subpath.endsWith('/')) {
    return subpath
  }
  for (const key of sortedPatternKeys) {
    const starIdx = key.indexOf('*')
    const prefix = key.slice(0, starIdx)
    const suffix = key.slice(starIdx + 1)
    if (
      subpath.length >= key.length &&
      subpath.startsWith(prefix) &&
      subpath.endsWith(suffix)
    ) {
      return key
    }
  }
  return null
}

function extractWildcardPatternMatch(templateParts, starCount, memberPath) {
  if (!templateParts || starCount < 1 || templateParts.length !== starCount + 1) return null
  const prefix = templateParts[0]
  const suffix = templateParts[starCount]
  if (!memberPath.startsWith(prefix) || !memberPath.endsWith(suffix)) return null
  let fixedLen = 0
  for (const part of templateParts) fixedLen += part.length
  const remLen = memberPath.length - fixedLen
  if (remLen < starCount || remLen % starCount !== 0) return null
  const matchLen = remLen / starCount
  const match = memberPath.slice(prefix.length, prefix.length + matchLen)
  if (!match) return null
  return templateParts.join(match) === memberPath ? match : null
}

function decodeSubstitutedUrlToMember(substituted) {
  const cleaned = substituted
    .replace(TRAILING_URL_ASCII_WS_RE, '')
    .replace(URL_IGNORABLE_TAB_CRLF_RE, '')
  if (splitExportTargetUrl(cleaned).pathname.includes('\\')) {
    return null
  }
  let url
  try {
    url = new URL(substituted, PACKAGE_BASE_URL)
  } catch {
    return null
  }
  if (url.protocol !== 'file:' || !url.pathname.startsWith('/package/')) {
    return null
  }
  if (ENCODED_SLASH_RE.test(url.pathname)) {
    return null
  }
  let decoded
  try {
    decoded = decodeURIComponent(url.pathname.slice(1))
  } catch {
    return null
  }
  if (!decoded || decoded.includes('\0') || decoded.includes('\\') || CONTROL_CHAR_RE.test(decoded)) {
    return null
  }
  const rel = decoded.slice('package/'.length)
  if (!rel || rel.startsWith('/') || rel.endsWith('/') || rel.includes('//')) {
    return null
  }
  if (rel.split('/').some(seg => seg === '' || seg === '.' || seg === '..')) {
    return null
  }
  return decoded
}

// Exact Node 24 PACKAGE_TARGET_RESOLVE + finalizeResolution witness verifier
// (DSH R17 #8: callback substitution `() => candidateMatch` NEVER expands
// `$&`, `$$`, `` $` ``, or `$'`; matches exact `invalidSegmentRegEx` before
// `new URL()` ordering and rejects `\` / `%2f` / `%5c` / control chars in pathname).
function verifySubstitutedPatternTarget(
  stage1Template,
  candidateMatch,
  memberPath,
  subpathLabel,
  keyPrefix,
  keySuffix,
  exportsMap,
  sortedPatternKeys,
  { allowQuery = false } = {},
) {
  if (
    typeof candidateMatch !== 'string' ||
    candidateMatch.length === 0 ||
    INVALID_EXPORT_SEGMENT_RE.test(candidateMatch)
  ) {
    return false
  }
  if (!allowQuery && (candidateMatch.includes('?') || candidateMatch.includes('#'))) {
    return false
  }
  if (exportsMap && sortedPatternKeys) {
    const concreteSubpath = `${keyPrefix}${candidateMatch}${keySuffix}`
    if (resolveWinningExportKey(exportsMap, concreteSubpath, sortedPatternKeys) !== subpathLabel) {
      return false
    }
  }
  const substituted = stage1Template.replaceAll('*', () => candidateMatch)
  return decodeSubstitutedUrlToMember(substituted) === memberPath
}

function createSpellingDag() {
  return { nodes: [[]] }
}

function appendDagChoices(dag, labels) {
  const u = dag.nodes.length - 1
  const next = u + 1
  dag.nodes.push([])
  for (let i = 0; i < labels.length; i++) {
    dag.nodes[u].push({ to: next, label: labels[i] })
  }
}

function appendNormalStringToDag(dag, str) {
  for (const ch of str) {
    if (ch === '/') {
      appendDagChoices(dag, ['/'])
      continue
    }
    if (ch === '%') {
      appendDagChoices(dag, ['%25'])
      continue
    }
    if (ch === '#') {
      appendDagChoices(dag, ['%23'])
      continue
    }
    if (ch === '?') {
      appendDagChoices(dag, ['%3f', '%3F'])
      continue
    }
    const bytes = Buffer.from(ch, 'utf8')
    if (bytes.length === 1) {
      appendDagChoices(dag, [ch, ...hexByteVariants(bytes[0], { withPercent: true })])
      continue
    }
    const u = dag.nodes.length - 1
    const endNode = u + bytes.length
    for (let j = 0; j < bytes.length; j++) {
      dag.nodes.push([])
    }
    dag.nodes[u].push({ to: endNode, label: ch })
    for (let j = 0; j < bytes.length; j++) {
      const from = u + j
      const to = u + j + 1
      for (const enc of hexByteVariants(bytes[j], { withPercent: true })) {
        dag.nodes[from].push({ to, label: enc })
      }
    }
  }
}

function sampleFirstPathFromDag(dag) {
  const N = dag.nodes.length - 1
  if (N <= 0) return ''
  let out = ''
  let u = 0
  while (u < N) {
    const edge = dag.nodes[u][0]
    if (!edge) return null
    out += edge.label
    u = edge.to
  }
  return out
}

function breakBadSegmentsForSample(sample) {
  return sample
    .split('/')
    .map(seg => (INVALID_EXPORT_SEGMENT_RE.test(seg) ? `\t${seg}` : seg))
    .join('/')
}

function intersectStringSets(current, next) {
  if (current === null) return [...next]
  const nextSet = new Set(next)
  return current.filter(item => nextSet.has(item))
}

function buildPrefixConstrainedDag(prefixMeta, remBytes) {
  const { completeLeadBytes, partialHex } = prefixMeta
  if (remBytes.length < completeLeadBytes.length) return null
  for (let i = 0; i < completeLeadBytes.length; i++) {
    if (remBytes[i] !== completeLeadBytes[i]) return null
  }
  const dag = createSpellingDag()
  let offset = completeLeadBytes.length

  if (partialHex === '%') {
    if (offset >= remBytes.length) return null
    const byte = remBytes[offset]
    if (isDisallowedCompletedPercentByte(byte)) return null
    appendDagChoices(dag, hexByteVariants(byte, { withPercent: false }))
    offset += 1
  } else if (partialHex.length === 2) {
    if (offset >= remBytes.length) return null
    const byte = remBytes[offset]
    if (isDisallowedCompletedPercentByte(byte)) return null
    const expectedHi = Number.parseInt(partialHex[1], 16)
    if ((byte >> 4) !== expectedHi) return null
    appendDagChoices(dag, hexNibbleVariants(byte & 0x0f))
    offset += 1
  } else if (completeLeadBytes.length > 0) {
    if (offset >= remBytes.length || (remBytes[offset] & 0xc0) !== 0x80) return null
  }

  while (offset < remBytes.length && (remBytes[offset] & 0xc0) === 0x80) {
    appendDagChoices(dag, hexByteVariants(remBytes[offset], { withPercent: true }))
    offset += 1
  }

  const tailSplit = splitTrailingIncompleteUtf8(remBytes.subarray(offset))
  if (!tailSplit) return null
  appendNormalStringToDag(dag, tailSplit.cleanStr)
  for (const leadByte of tailSplit.trailingBytes) {
    appendDagChoices(dag, hexByteVariants(leadByte, { withPercent: true }))
  }
  return dag
}

// Exact, unbounded, linear-time multi-star intersection DAG builder for
// post-substitution percent-decoding targets (DSH R17 #7 bare-'%' middle
// separators "./mods/*%*.mjs", OC R14 #7 adjacent '**'/'*H*' seams, and
// Pi R16 #10 / Pi R17 #6-#8 multi-star split percent escapes).
function buildAlignedPatternDag(
  stage1Template,
  rawParts,
  effectiveParsedParts,
  memberPath,
  relBytes,
  { stolenBytesAfterStar = null, trailLowNibbles = null, trailStealsNextHead = null } = {},
) {
  const starCount = rawParts.length - 1
  const hasTrailPct1 = stolenBytesAfterStar !== null
  const hasTrailPct2 = trailLowNibbles !== null
  const anyTrailStealsNextHead =
    hasTrailPct2 && Array.isArray(trailStealsNextHead) && trailStealsNextHead.some(Boolean)

  const staticPartsBytes = effectiveParsedParts.map((p, i) => {
    const chunks = []
    if (hasTrailPct1 && i > 0 && stolenBytesAfterStar[i - 1] !== null) {
      chunks.push(Buffer.from([stolenBytesAfterStar[i - 1]]))
    }
    if (p.leadingContBytes.length > 0) chunks.push(Buffer.from(p.leadingContBytes))
    if (p.interiorDecoded.length > 0) chunks.push(Buffer.from(p.interiorDecoded, 'utf8'))
    if (p.completeLeadBytes.length > 0) chunks.push(Buffer.from(p.completeLeadBytes))
    return chunks.length === 1 ? chunks[0] : Buffer.concat(chunks)
  })

  let hasPct1 = false
  let hasPct2 = false
  for (let j = 0; j < starCount; j++) {
    const ph = effectiveParsedParts[j].partialHex
    if (ph === '%') hasPct1 = true
    else if (ph.length === 2) hasPct2 = true
  }
  const forcedHexChars = hasPct1 ? 2 : (hasPct2 || anyTrailStealsNextHead ? 1 : 0)
  const headBytes = new Array(starCount)
  let totalHeadBytes = 0
  for (let j = 0; j < starCount; j++) {
    const ph = effectiveParsedParts[j].partialHex
    let hb = 0
    if (hasTrailPct2 && j > 0 && trailStealsNextHead?.[j - 1]) {
      hb = forcedHexChars - 1
    } else if (forcedHexChars === 2) {
      hb = ph === '%' ? 1 : 2
    } else if (forcedHexChars === 1) {
      hb = 1
    }
    headBytes[j] = hb
    totalHeadBytes += hb
  }

  let totalStaticLen = 0
  for (let i = 0; i <= starCount; i++) totalStaticLen += staticPartsBytes[i].length
  const trailEndBytePerStar = hasTrailPct2 ? 1 : 0
  const remForTail = relBytes.length - totalStaticLen - totalHeadBytes - starCount * trailEndBytePerStar
  const minTailLen = forcedHexChars === 0 && !hasTrailPct1 && !hasTrailPct2 ? 1 : 0
  if (remForTail < 0 || remForTail % starCount !== 0) return null
  const tailLen = remForTail / starCount
  if (tailLen < minTailLen) return null
  if (forcedHexChars === 1 && tailLen === 0 && !hasTrailPct1 && !hasTrailPct2) return null

  let pos = 0
  const slotHeadSlices = []
  const slotEndBytes = []
  let commonTail = null

  for (let i = 0; i <= starCount; i++) {
    const sb = staticPartsBytes[i]
    if (pos + sb.length > relBytes.length || !relBytes.subarray(pos, pos + sb.length).equals(sb)) {
      return null
    }
    pos += sb.length
    if (i < starCount) {
      const hb = headBytes[i]
      slotHeadSlices.push(relBytes.subarray(pos, pos + hb))
      pos += hb
      const tailSlice = relBytes.subarray(pos, pos + tailLen)
      pos += tailLen
      if (commonTail === null) {
        commonTail = tailSlice
      } else if (!tailSlice.equals(commonTail)) {
        return null
      }
      if (hasTrailPct2) {
        slotEndBytes.push(relBytes[pos])
        pos += 1
      }
    }
  }
  if (pos !== relBytes.length) return null

  let validHeads = null
  if (forcedHexChars === 2) {
    for (let j = 0; j < starCount; j++) {
      const ph = effectiveParsedParts[j].partialHex
      const hs = slotHeadSlices[j]
      let cands
      if (hasTrailPct2 && j > 0 && trailStealsNextHead?.[j - 1]) {
        const ebPrev = slotEndBytes[j - 1]
        if (isDisallowedCompletedPercentByte(ebPrev)) return null
        const c1 = String.fromCharCode(hs[0])
        if (!HEX_DIGIT_RE.test(c1)) return null
        cands = hexNibbleVariants(ebPrev & 0x0f).map(c0 => c0 + c1)
      } else if (ph === '%') {
        const b = hs[0]
        if (isDisallowedCompletedPercentByte(b)) return null
        cands = hexByteVariants(b, { withPercent: false })
      } else if (ph.length === 2) {
        const b0 = hs[0]
        const b1 = hs[1]
        const expectedHi = Number.parseInt(ph[1], 16)
        if (isDisallowedCompletedPercentByte(b0) || (b0 >> 4) !== expectedHi) return null
        const c1 = String.fromCharCode(b1)
        if (!HEX_DIGIT_RE.test(c1)) return null
        cands = hexNibbleVariants(b0 & 0x0f).map(c0 => c0 + c1)
      } else {
        const c0 = String.fromCharCode(hs[0])
        const c1 = String.fromCharCode(hs[1])
        if (!HEX_DIGIT_RE.test(c0) || !HEX_DIGIT_RE.test(c1)) return null
        cands = [c0 + c1]
      }
      validHeads = intersectStringSets(validHeads, cands)
      if (validHeads.length === 0) return null
    }
  } else if (forcedHexChars === 1) {
    for (let j = 0; j < starCount; j++) {
      const ph = effectiveParsedParts[j].partialHex
      const hs = slotHeadSlices[j]
      let cands
      if (hasTrailPct2 && j > 0 && trailStealsNextHead?.[j - 1]) {
        const ebPrev = slotEndBytes[j - 1]
        if (isDisallowedCompletedPercentByte(ebPrev)) return null
        cands = hexNibbleVariants(ebPrev & 0x0f)
      } else if (ph.length === 2) {
        const b0 = hs[0]
        const expectedHi = Number.parseInt(ph[1], 16)
        if (isDisallowedCompletedPercentByte(b0) || (b0 >> 4) !== expectedHi) return null
        cands = hexNibbleVariants(b0 & 0x0f)
      } else {
        const c0 = String.fromCharCode(hs[0])
        if (!HEX_DIGIT_RE.test(c0)) return null
        cands = [c0]
      }
      validHeads = intersectStringSets(validHeads, cands)
      if (validHeads.length === 0) return null
    }
  }

  let validTrailPct2 = null
  if (hasTrailPct2) {
    for (let j = 0; j < starCount; j++) {
      const eb = slotEndBytes[j]
      if (isDisallowedCompletedPercentByte(eb)) return null
      if (!trailStealsNextHead?.[j] && (eb & 0x0f) !== trailLowNibbles[j]) return null
      const cands = hexNibbleVariants(eb >> 4).map(h => `%${h}`)
      validTrailPct2 = intersectStringSets(validTrailPct2, cands)
      if (validTrailPct2.length === 0) return null
    }
  }

  const dag = createSpellingDag()
  if (validHeads !== null) {
    appendDagChoices(dag, validHeads)
  }
  let offset = 0
  while (offset < commonTail.length && (commonTail[offset] & 0xc0) === 0x80) {
    appendDagChoices(dag, hexByteVariants(commonTail[offset], { withPercent: true }))
    offset += 1
  }
  const tailSplit = splitTrailingIncompleteUtf8(commonTail.subarray(offset))
  if (!tailSplit) return null
  appendNormalStringToDag(dag, tailSplit.cleanStr)
  for (const leadByte of tailSplit.trailingBytes) {
    appendDagChoices(dag, hexByteVariants(leadByte, { withPercent: true }))
  }
  if (hasTrailPct1) {
    appendDagChoices(dag, ['%'])
  } else if (hasTrailPct2) {
    appendDagChoices(dag, validTrailPct2)
  }

  if (dag.nodes.length <= 1) return null
  const sample = sampleFirstPathFromDag(dag)
  if (
    sample === null ||
    !verifySubstitutedPatternTarget(
      stage1Template,
      breakBadSegmentsForSample(sample),
      memberPath,
      null,
      '',
      '',
      null,
      null,
      { allowQuery: false },
    )
  ) {
    return null
  }
  return dag
}

function buildDirectMatchDagsForFile(resolved, memberPath, relPath, zeroPayloadMember, singleCharSeamMatches) {
  const stage1Template = resolved.stage1Template
  const rawParts = resolved.rawParts
  const parsedParts = resolved.parsedParts
  const starCount = resolved.starCount
  if (starCount <= 0) return []
  if (
    resolved.hasMalformedPostStarPercent ||
    resolved.hasPostStarEmptyOrTrailingSlash ||
    resolved.hasPostStarBackslash
  ) {
    return []
  }

  const dags = []

  // Empty-base match (""): Node 24 forbids empty patternMatch "", BUT WHATWG URL
  // ignorable chars (\t, \n, \r, or trailing 0x00..0x20 when all '*' are contiguous
  // at end of URL with no ?/#) satisfy non-empty patternMatch while stripping to "".
  if (zeroPayloadMember === memberPath) {
    dags.push(createSpellingDag())
  }

  // Single-character hex/'%' seam matches across ALL starCount >= 1 targets
  // (OC R14 #7: %**, %***, %*6*, %c3%**, *66*66, %*1, %3*, etc.).
  const singleSeamChars = singleCharSeamMatches.get(memberPath)
  if (singleSeamChars && singleSeamChars.length > 0) {
    const singleDag = createSpellingDag()
    appendDagChoices(singleDag, singleSeamChars)
    dags.push(singleDag)
  }

  const canTrailPct = rawParts
    .slice(1)
    .every(
      (part, idx) =>
        (part.length >= 1 && HEX_DIGIT_RE.test(part[0])) ||
        (part.length === 0 && idx + 1 < starCount),
    )

  if (!resolved.hasBoundarySplitPercent) {
    const decodedMatch = extractWildcardPatternMatch(resolved.templateParts, starCount, memberPath)
    if (decodedMatch) {
      const dag = createSpellingDag()
      appendNormalStringToDag(dag, decodedMatch)
      dags.push(dag)
    }
    if (!canTrailPct) {
      return dags
    }
  }

  const prefixMeta = parsedParts[0]
  if (prefixMeta.interiorDecoded.length > 0 && !relPath.startsWith(prefixMeta.interiorDecoded)) {
    return dags
  }

  const relBytes = Buffer.from(relPath, 'utf8')

  // Branch B: Exact unbounded multi-star alignment + per-slot head intersection DAG
  // (DSH R17 #7 bare-'%' middle separators "./mods/*%*.mjs" and arbitrary-length
  // multi-star split percent escapes).
  if (resolved.hasBoundarySplitPercent) {
    const alignedDag = buildAlignedPatternDag(stage1Template, rawParts, parsedParts, memberPath, relBytes)
    if (alignedDag !== null) {
      dags.push(alignedDag)
    }
  }

  // Branch C: Pattern match ending with '%' or '%<hex>' completing leading hex digit(s)
  // in every static part after '*' — including adjacent '**' and single-hex '*H*' seams
  // (e.g. "./mods/*61.mjs" -> "%", "./mods/*1.mjs" -> "%6", "./mods/%**66.mjs" -> "66%",
  // "./mods/**66.mjs" -> "66%", "./mods/**6.mjs" -> "6%6").
  if (canTrailPct) {
    const rejectDummy = () => new Error('invalid')
    {
      const stolenBytes = []
      const strippedParsed = [prefixMeta]
      let okTrail1 = true
      for (let i = 1; i <= starCount; i++) {
        const part = rawParts[i]
        if (part.length >= 2 && HEX_DIGIT_RE.test(part[0]) && HEX_DIGIT_RE.test(part[1])) {
          const byte = Number.parseInt(part.slice(0, 2), 16)
          if (isDisallowedCompletedPercentByte(byte)) {
            okTrail1 = false
            break
          }
          stolenBytes.push(byte)
          try {
            strippedParsed.push(
              parsePatternRawPart(
                part.slice(2),
                { allowLeading: true, allowTrailing: i < starCount },
                rejectDummy,
              ),
            )
          } catch {
            okTrail1 = false
            break
          }
        } else if (part.length === 1 && HEX_DIGIT_RE.test(part[0]) && i < starCount) {
          stolenBytes.push(null)
          strippedParsed.push({
            raw: `%${part}`,
            interiorRaw: '',
            interiorDecoded: '',
            leadingContBytes: [],
            completeLeadBytes: [],
            partialHex: `%${part}`,
            hasBoundarySplit: true,
          })
        } else if (part.length === 0 && i < starCount) {
          stolenBytes.push(null)
          strippedParsed.push({
            raw: '%',
            interiorRaw: '',
            interiorDecoded: '',
            leadingContBytes: [],
            completeLeadBytes: [],
            partialHex: '%',
            hasBoundarySplit: true,
          })
        } else {
          okTrail1 = false
          break
        }
      }
      if (okTrail1) {
        const dag = buildAlignedPatternDag(stage1Template, rawParts, strippedParsed, memberPath, relBytes, {
          stolenBytesAfterStar: stolenBytes,
        })
        if (dag !== null) dags.push(dag)
      }
    }

    {
      const lowNibbles = []
      const stealsNextHead = []
      const strippedParsed = [prefixMeta]
      let okTrail2 = true
      for (let i = 1; i <= starCount; i++) {
        const part = rawParts[i]
        if (part.length >= 1 && HEX_DIGIT_RE.test(part[0])) {
          lowNibbles.push(Number.parseInt(part[0], 16))
          stealsNextHead.push(false)
          try {
            strippedParsed.push(
              parsePatternRawPart(
                part.slice(1),
                { allowLeading: true, allowTrailing: i < starCount },
                rejectDummy,
              ),
            )
          } catch {
            okTrail2 = false
            break
          }
        } else if (part.length === 0 && i < starCount) {
          lowNibbles.push(null)
          stealsNextHead.push(true)
          strippedParsed.push({
            raw: '',
            interiorRaw: '',
            interiorDecoded: '',
            leadingContBytes: [],
            completeLeadBytes: [],
            partialHex: '',
            hasBoundarySplit: false,
          })
        } else {
          okTrail2 = false
          break
        }
      }
      if (okTrail2) {
        const dag = buildAlignedPatternDag(stage1Template, rawParts, strippedParsed, memberPath, relBytes, {
          trailLowNibbles: lowNibbles,
          trailStealsNextHead: stealsNextHead,
        })
        if (dag !== null) dags.push(dag)
      }
    }
  }

  return dags
}

function buildQueryTruncatedDagForFile(resolved, memberPath, relPath) {
  const stage1Template = resolved.stage1Template
  const prefixMeta = resolved.parsedParts[0]
  if (prefixMeta.interiorDecoded.length > 0 && !relPath.startsWith(prefixMeta.interiorDecoded)) {
    return null
  }
  const restStr = relPath.slice(prefixMeta.interiorDecoded.length)
  if (!prefixMeta.hasBoundarySplit) {
    const dag = createSpellingDag()
    appendNormalStringToDag(dag, restStr)
    const sampleBody = sampleFirstPathFromDag(dag)
    if (sampleBody === null) return null
    const sample = `${breakBadSegmentsForSample(sampleBody)}?1`
    if (
      !verifySubstitutedPatternTarget(
        stage1Template,
        sample,
        memberPath,
        null,
        '',
        '',
        null,
        null,
        { allowQuery: true },
      )
    ) {
      return null
    }
    return dag
  }
  const remBytes = Buffer.from(restStr, 'utf8')
  const dag = buildPrefixConstrainedDag(prefixMeta, remBytes)
  if (dag === null) return null
  const sampleBody = sampleFirstPathFromDag(dag)
  if (sampleBody === null) return null
  const safeSample = `${breakBadSegmentsForSample(sampleBody)}?1`
  if (
    !verifySubstitutedPatternTarget(
      stage1Template,
      safeSample,
      memberPath,
      null,
      '',
      '',
      null,
      null,
      { allowQuery: true },
    )
  ) {
    return null
  }
  return dag
}

function extractExportBlockers(exportsMap, sortedPatternKeys, subpathLabel) {
  const starIdx = subpathLabel.indexOf('*')
  const keyPrefix = subpathLabel.slice(0, starIdx)
  const keySuffix = subpathLabel.slice(starIdx + 1)
  const exactBlockers = new Set()
  if (exportsMap) {
    for (const key of Object.keys(exportsMap)) {
      if (key.includes('*') || key.endsWith('/')) continue
      if (
        key.startsWith(keyPrefix) &&
        key.endsWith(keySuffix) &&
        key.length > keyPrefix.length + keySuffix.length
      ) {
        exactBlockers.add(key.slice(keyPrefix.length, key.length - keySuffix.length))
      }
    }
  }
  const patternBlockers = []
  if (sortedPatternKeys) {
    const selfIdx = sortedPatternKeys.indexOf(subpathLabel)
    const limit = selfIdx === -1 ? sortedPatternKeys.length : selfIdx
    for (let i = 0; i < limit; i++) {
      const qKey = sortedPatternKeys[i]
      const qStar = qKey.indexOf('*')
      if (qStar === -1) continue
      const qPrefix = qKey.slice(0, qStar)
      const qSuffix = qKey.slice(qStar + 1)
      if (!qPrefix.startsWith(keyPrefix)) continue
      const reqPrefix = qPrefix.slice(keyPrefix.length)
      if (qSuffix.length > keySuffix.length) {
        if (!qSuffix.endsWith(keySuffix)) continue
        const reqSuffix = qSuffix.slice(0, qSuffix.length - keySuffix.length)
        const minLen = reqPrefix.length + reqSuffix.length + 1
        patternBlockers.push({ reqPrefix, reqSuffix, minLen })
      } else {
        if (!keySuffix.endsWith(qSuffix)) continue
        const rawMinLen = Math.max(1, reqPrefix.length + (qSuffix.length - keySuffix.length) + 1)
        for (let len = rawMinLen; len < reqPrefix.length; len++) {
          const spill = reqPrefix.slice(len)
          if (keySuffix.startsWith(spill)) {
            exactBlockers.add(reqPrefix.slice(0, len))
          }
        }
        const minLen = Math.max(rawMinLen, reqPrefix.length)
        patternBlockers.push({ reqPrefix, reqSuffix: '', minLen })
      }
    }
  }
  return { keyPrefix, keySuffix, exactBlockers, patternBlockers }
}

function buildPrefixTrie(patternBlockers) {
  const nodes = [{ children: new Map(), ownBlockers: [], matchedBlockers: [], canonicalDeadNode: 0 }]
  for (let bi = 0; bi < patternBlockers.length; bi++) {
    const pre = patternBlockers[bi].reqPrefix
    let cur = 0
    for (let i = 0; i < pre.length; i++) {
      const ch = pre[i]
      let next = nodes[cur].children.get(ch)
      if (next === undefined) {
        next = nodes.length
        nodes.push({ children: new Map(), ownBlockers: [], matchedBlockers: [], canonicalDeadNode: 0 })
        nodes[cur].children.set(ch, next)
      }
      cur = next
    }
    nodes[cur].ownBlockers.push(bi)
  }
  const stack = [[0, [], 0]]
  while (stack.length > 0) {
    const [u, inherited, inheritedDeadNode] = stack.pop()
    const hasOwn = nodes[u].ownBlockers.length > 0
    const combined = hasOwn ? [...inherited, ...nodes[u].ownBlockers] : inherited
    const canonicalDeadNode = hasOwn ? u : inheritedDeadNode
    nodes[u].matchedBlockers = combined
    nodes[u].canonicalDeadNode = canonicalDeadNode
    for (const child of nodes[u].children.values()) {
      stack.push([child, combined, canonicalDeadNode])
    }
  }
  return nodes
}

function advancePrefixTrieState(pTrie, pState, str) {
  if ((pState & 1) === 1) return pState
  let node = pState >> 1
  for (let i = 0; i < str.length; i++) {
    const next = pTrie[node].children.get(str[i])
    if (next === undefined) return (pTrie[node].canonicalDeadNode << 1) | 1
    node = next
  }
  return node << 1
}

function buildAhoCorasickSuffix(patternBlockers) {
  const nodes = [{ children: new Map(), fail: 0, matchedSuffixes: new Set() }]
  let maxSuffixLen = 0
  for (const b of patternBlockers) {
    if (!b.reqSuffix) continue
    if (b.reqSuffix.length > maxSuffixLen) maxSuffixLen = b.reqSuffix.length
    let cur = 0
    for (let i = 0; i < b.reqSuffix.length; i++) {
      const ch = b.reqSuffix[i]
      let next = nodes[cur].children.get(ch)
      if (next === undefined) {
        next = nodes.length
        nodes.push({ children: new Map(), fail: 0, matchedSuffixes: new Set() })
        nodes[cur].children.set(ch, next)
      }
      cur = next
    }
    nodes[cur].matchedSuffixes.add(b.reqSuffix)
  }
  const queue = []
  for (const child of nodes[0].children.values()) {
    nodes[child].fail = 0
    queue.push(child)
  }
  for (let qi = 0; qi < queue.length; qi++) {
    const u = queue[qi]
    for (const [ch, v] of nodes[u].children.entries()) {
      let f = nodes[u].fail
      while (f !== 0 && !nodes[f].children.has(ch)) {
        f = nodes[f].fail
      }
      nodes[v].fail = nodes[f].children.get(ch) ?? 0
      for (const suf of nodes[nodes[v].fail].matchedSuffixes) {
        nodes[v].matchedSuffixes.add(suf)
      }
      queue.push(v)
    }
  }
  return { nodes, maxSuffixLen }
}

function advanceAhoCorasickState(acNodes, acState, str) {
  let s = acState
  for (let i = 0; i < str.length; i++) {
    const ch = str[i]
    while (s !== 0 && !acNodes[s].children.has(ch)) {
      s = acNodes[s].fail
    }
    s = acNodes[s].children.get(ch) ?? 0
  }
  return s
}

function isStringBlockedByPatterns(str, patternBlockers) {
  for (const b of patternBlockers) {
    if (
      str.length >= b.minLen &&
      (b.reqPrefix.length === 0 || str.startsWith(b.reqPrefix)) &&
      (b.reqSuffix.length === 0 || str.endsWith(b.reqSuffix))
    ) {
      return true
    }
  }
  return false
}

function isStringInDag(dag, str) {
  const N = dag.nodes.length - 1
  let u = 0
  let pos = 0
  while (u < N) {
    let matched = null
    for (const edge of dag.nodes[u]) {
      if (str.startsWith(edge.label, pos)) {
        matched = edge
        break
      }
    }
    if (matched === null) return false
    pos += matched.label.length
    u = matched.to
  }
  return pos === str.length
}

const SAFE_TAG_ALPHABET = '1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_~!$&\'()+,;='

function pickSafeTagChar(forbiddenChars) {
  for (let i = 0; i < SAFE_TAG_ALPHABET.length; i++) {
    const ch = SAFE_TAG_ALPHABET[i]
    if (!forbiddenChars.has(ch)) return ch
  }
  for (let cp = 0x0100; ; cp++) {
    const ch = String.fromCodePoint(cp)
    if (!forbiddenChars.has(ch)) return ch
  }
}

// Exact unbounded polynomial-time finite-DAG witness solver (ZERO visit cap):
// Counts pattern-unblocked paths in the product DAG `(dagNode, prefixState,
// suffixAcState, clampedLen)` capped at `validExact.length + 1`, then extracts
// a concrete unblocked witness via deterministic pigeonhole descent and
// verifies it against `verifyMatch`.
function findUnblockedWitnessInDag(dag, blockers, verifyMatch) {
  const N = dag.nodes.length - 1
  if (N <= 0) return null
  const { exactBlockers, patternBlockers } = blockers

  const minRemLen = new Array(N + 1).fill(Infinity)
  minRemLen[N] = 0
  for (let u = N - 1; u >= 0; u--) {
    let best = Infinity
    for (const edge of dag.nodes[u]) {
      const cand = edge.label.length + minRemLen[edge.to]
      if (cand < best) best = cand
    }
    minRemLen[u] = best
  }
  if (!Number.isFinite(minRemLen[0]) || minRemLen[0] === 0) return null
  const minPathLen = minRemLen[0]

  let lengthCap = 0
  for (const b of patternBlockers) {
    if (b.minLen > minPathLen && b.minLen > lengthCap) {
      lengthCap = b.minLen
    }
  }

  const pTrie = buildPrefixTrie(patternBlockers)
  const { nodes: acNodes, maxSuffixLen } = buildAhoCorasickSuffix(patternBlockers)

  const validExact = []
  for (const x of exactBlockers) {
    if (!isStringBlockedByPatterns(x, patternBlockers) && isStringInDag(dag, x)) {
      validExact.push(x)
    }
  }
  const countCap = validExact.length + 1

  const isPrunedByPurePrefix = (dagNode, pState, clampedLen) => {
    const matched = pTrie[pState >> 1].matchedBlockers
    if (matched.length === 0) return false
    const guaranteedLen = (lengthCap > 0 ? clampedLen : minPathLen) + minRemLen[dagNode]
    for (let i = 0; i < matched.length; i++) {
      const b = patternBlockers[matched[i]]
      if (b.reqSuffix.length === 0 && guaranteedLen >= b.minLen) {
        return true
      }
    }
    return false
  }

  const isAcceptBlocked = (pState, acState, clampedLen) => {
    const matched = pTrie[pState >> 1].matchedBlockers
    if (matched.length === 0) return false
    const matchedSuf = acNodes[acState].matchedSuffixes
    for (let i = 0; i < matched.length; i++) {
      const b = patternBlockers[matched[i]]
      if (lengthCap > 0 && clampedLen < b.minLen) continue
      if (b.reqSuffix.length === 0 || matchedSuf.has(b.reqSuffix)) {
        return true
      }
    }
    return false
  }

  const layers = Array.from({ length: N + 1 }, () => new Map())
  if (isPrunedByPurePrefix(0, 0, 0)) return null
  const startState = { dagNode: 0, pState: 0, acState: 0, clampedLen: 0, edges: [], count: 0 }
  layers[0].set('0:0:0', startState)

  for (let u = 0; u < N; u++) {
    const layer = layers[u]
    if (layer.size === 0) continue
    const dagEdges = dag.nodes[u]
    for (const state of layer.values()) {
      for (let ei = 0; ei < dagEdges.length; ei++) {
        const { to, label } = dagEdges[ei]
        const nextP = advancePrefixTrieState(pTrie, state.pState, label)
        const nextLen = lengthCap > 0 ? Math.min(lengthCap, state.clampedLen + label.length) : 0
        if (isPrunedByPurePrefix(to, nextP, nextLen)) continue
        const nextAc =
          maxSuffixLen > 0 && minRemLen[to] < maxSuffixLen
            ? advanceAhoCorasickState(acNodes, state.acState, label)
            : 0
        const key = `${nextP}:${nextAc}:${nextLen}`
        let nextState = layers[to].get(key)
        if (!nextState) {
          nextState = { dagNode: to, pState: nextP, acState: nextAc, clampedLen: nextLen, edges: [], count: 0 }
          layers[to].set(key, nextState)
        }
        state.edges.push({ toState: nextState, label })
      }
    }
  }

  for (const state of layers[N].values()) {
    state.count = isAcceptBlocked(state.pState, state.acState, state.clampedLen) ? 0 : 1
  }
  for (let u = N - 1; u >= 0; u--) {
    for (const state of layers[u].values()) {
      let total = 0
      for (let ei = 0; ei < state.edges.length; ei++) {
        total += state.edges[ei].toState.count
        if (total >= countCap) {
          total = countCap
          break
        }
      }
      state.count = total
    }
  }

  if (startState.count <= validExact.length) return null

  let cur = startState
  let activeExact = validExact
  let pos = 0
  let out = ''
  while (cur.dagNode < N) {
    let advanced = false
    for (let ei = 0; ei < cur.edges.length; ei++) {
      const { toState, label } = cur.edges[ei]
      if (toState.count === 0) continue
      let subExact
      if (activeExact.length === 0) {
        subExact = activeExact
      } else {
        subExact = []
        for (let xi = 0; xi < activeExact.length; xi++) {
          const x = activeExact[xi]
          if (x.startsWith(label, pos)) subExact.push(x)
        }
      }
      if (toState.count > subExact.length) {
        out += label
        pos += label.length
        cur = toState
        activeExact = subExact
        advanced = true
        break
      }
    }
    if (!advanced) return null
  }
  return verifyMatch(out) ? out : null
}

const ANYWHERE_IGNORABLE_CHARS = ['\t', '\n', '\r']
const TRAILING_STRIP_ORDER = [
  ' ',
  '\t',
  '\n',
  '\r',
  ...Array.from({ length: 32 }, (_, i) => String.fromCharCode(i)).filter(
    ch => ch !== '\t' && ch !== '\n' && ch !== '\r' && ch !== '\0',
  ),
  '\0',
]

function buildCharDag(dag) {
  const N = dag.nodes.length - 1
  if (N <= 0) {
    return {
      nodes: [[]],
      segIdx: [0],
      isBadSegment: [false],
      minRemLen: [0],
      hasAnyBadSegment: false,
    }
  }
  const sample = sampleFirstPathFromDag(dag)
  const rawSegs = sample !== null ? sample.split('/') : ['']
  const isBadSegment = rawSegs.map(seg => INVALID_EXPORT_SEGMENT_RE.test(seg))
  const hasAnyBadSegment = isBadSegment.some(Boolean)

  const perNodeTries = Array.from({ length: N }, () => ({
    directEdges: [],
    interNodes: [],
    rootToInter: new Map(),
  }))

  for (let u = 0; u < N; u++) {
    const byTarget = new Map()
    for (const edge of dag.nodes[u]) {
      const chars = Array.from(edge.label)
      if (chars.length === 0) continue
      let list = byTarget.get(edge.to)
      if (!list) {
        list = []
        byTarget.set(edge.to, list)
      }
      list.push(chars)
    }
    const info = perNodeTries[u]
    const seenDirect = new Set()
    for (const [toOrig, charsList] of byTarget.entries()) {
      const localRoot = new Map()
      for (const chars of charsList) {
        if (chars.length === 1) {
          const key = `${toOrig}:${chars[0]}`
          if (!seenDirect.has(key)) {
            seenDirect.add(key)
            info.directEdges.push({ toOrig, label: chars[0] })
          }
          continue
        }
        let curInter = -1
        for (let i = 0; i < chars.length - 1; i++) {
          const ch = chars[i]
          let nextInter
          if (curInter === -1) {
            nextInter = localRoot.get(ch)
            if (nextInter === undefined) {
              nextInter = info.interNodes.length
              info.interNodes.push({ edges: new Map() })
              localRoot.set(ch, nextInter)
              info.rootToInter.set(`${toOrig}:${ch}`, { label: ch, interIdx: nextInter })
            }
          } else {
            const existing = info.interNodes[curInter].edges.get(ch)
            if (existing && existing.interIdx !== undefined) {
              nextInter = existing.interIdx
            } else {
              nextInter = info.interNodes.length
              info.interNodes.push({ edges: new Map() })
              info.interNodes[curInter].edges.set(ch, { interIdx: nextInter })
            }
          }
          curInter = nextInter
        }
        const lastCh = chars[chars.length - 1]
        const leafKey = `T:${toOrig}:${lastCh}`
        if (!info.interNodes[curInter].edges.has(leafKey)) {
          info.interNodes[curInter].edges.set(leafKey, { label: lastCh, toOrig })
        }
      }
    }
  }

  const origId = new Array(N + 1)
  origId[0] = 0
  for (let u = 0; u < N; u++) {
    origId[u + 1] = origId[u] + 1 + perNodeTries[u].interNodes.length
  }
  const M = origId[N]
  const nodes = Array.from({ length: M + 1 }, () => [])

  for (let u = 0; u < N; u++) {
    const base = origId[u]
    const info = perNodeTries[u]
    for (const { toOrig, label } of info.directEdges) {
      nodes[base].push({ to: origId[toOrig], label })
    }
    for (const { label, interIdx } of info.rootToInter.values()) {
      nodes[base].push({ to: base + 1 + interIdx, label })
    }
    for (let ii = 0; ii < info.interNodes.length; ii++) {
      const fromId = base + 1 + ii
      for (const [k, edge] of info.interNodes[ii].edges.entries()) {
        if (edge.toOrig !== undefined) {
          nodes[fromId].push({ to: origId[edge.toOrig], label: edge.label })
        } else {
          nodes[fromId].push({ to: base + 1 + edge.interIdx, label: k })
        }
      }
    }
  }

  const minRemLen = new Array(M + 1).fill(Infinity)
  minRemLen[M] = 0
  for (let u = M - 1; u >= 0; u--) {
    let best = Infinity
    for (const edge of nodes[u]) {
      const cand = edge.label.length + minRemLen[edge.to]
      if (cand < best) best = cand
    }
    minRemLen[u] = best
  }

  const segIdx = new Array(M + 1).fill(0)
  for (let u = 0; u < M; u++) {
    for (const edge of nodes[u]) {
      segIdx[edge.to] = segIdx[u] + (edge.label === '/' ? 1 : 0)
    }
  }

  return { nodes, segIdx, isBadSegment, minRemLen, hasAnyBadSegment }
}

function selectTrailingStripAlphabet(pTrie, acNodes, exactBlockers) {
  const used = new Set(ANYWHERE_IGNORABLE_CHARS)
  const recordIfStrip = ch => {
    const code = ch.charCodeAt(0)
    if (code <= 0x20) used.add(ch)
  }
  for (let i = 0; i < pTrie.length; i++) {
    for (const ch of pTrie[i].children.keys()) recordIfStrip(ch)
  }
  for (let i = 0; i < acNodes.length; i++) {
    for (const ch of acNodes[i].children.keys()) recordIfStrip(ch)
  }
  for (const x of exactBlockers) {
    for (let i = 0; i < x.length; i++) recordIfStrip(x[i])
  }
  const chosen = []
  let addedFresh = false
  for (const ch of TRAILING_STRIP_ORDER) {
    if (used.has(ch)) {
      chosen.push(ch)
    } else if (!addedFresh) {
      chosen.push(ch)
      addedFresh = true
    }
  }
  return chosen
}

// Exact, complete, unbounded cyclic product-automaton witness solver for WHATWG URL
// ignorable characters matching Node 24.22.2 (OC R14 #8):
//   - ASCII tab/LF/CR (\t, \n, \r) stripped from ANY position in the URL (self-loops
//     at every character-level DAG node 0..M);
//   - All 33 trailing C0 controls + U+0020 space (0x00..0x20) stripped at the end of
//     the URL when allowTrailingStrip is true (equivalence-reduced self-loops at M);
//   - 1-bit segOk tracking exact Node 24 invalidSegmentRegEx vs new URL() ordering.
function findUnblockedIgnorableWitnessInDag(
  dag,
  blockers,
  verifyMatch,
  { allowTrailingStrip = false } = {},
) {
  const charDag = buildCharDag(dag)
  const M = charDag.nodes.length - 1
  if (!Number.isFinite(charDag.minRemLen[0])) return null
  const minPathLen = charDag.minRemLen[0]
  const { exactBlockers, patternBlockers } = blockers

  let lengthCap = minPathLen >= 1 ? 0 : 1
  for (const b of patternBlockers) {
    if (b.minLen > minPathLen && b.minLen > lengthCap) {
      lengthCap = b.minLen
    }
  }

  const pTrie = buildPrefixTrie(patternBlockers)
  const { nodes: acNodes, maxSuffixLen } = buildAhoCorasickSuffix(patternBlockers)

  const nodeMLoopChars = allowTrailingStrip
    ? selectTrailingStripAlphabet(pTrie, acNodes, exactBlockers)
    : ANYWHERE_IGNORABLE_CHARS

  const isPrunedByPurePrefix = (u, pState, clampedLen) => {
    const matched = pTrie[pState >> 1].matchedBlockers
    if (matched.length === 0) return false
    const guaranteedLen = (lengthCap > 0 ? clampedLen : minPathLen) + charDag.minRemLen[u]
    for (let i = 0; i < matched.length; i++) {
      const b = patternBlockers[matched[i]]
      if (b.reqSuffix.length === 0 && guaranteedLen >= b.minLen) {
        return true
      }
    }
    return false
  }

  const isAcceptBlocked = (pState, acState, clampedLen) => {
    if (lengthCap > 0 && clampedLen === 0) return true
    const matched = pTrie[pState >> 1].matchedBlockers
    if (matched.length === 0) return false
    const matchedSuf = acNodes[acState].matchedSuffixes
    for (let i = 0; i < matched.length; i++) {
      const b = patternBlockers[matched[i]]
      if (lengthCap > 0 && clampedLen < b.minLen) continue
      if (b.reqSuffix.length === 0 || matchedSuf.has(b.reqSuffix)) {
        return true
      }
    }
    return false
  }

  const startSegOk = charDag.isBadSegment[0] ? 0 : 1
  if (isPrunedByPurePrefix(0, 0, 0)) return null

  const stateMap = new Map()
  const allStates = []
  const getOrCreateState = (u, pState, acState, clampedLen, segOk, parentFrom, parentLabel, dist) => {
    const key = `${u}:${pState}:${acState}:${clampedLen}:${segOk}`
    let st = stateMap.get(key)
    if (!st) {
      st = {
        id: allStates.length,
        u,
        pState,
        acState,
        clampedLen,
        segOk,
        edges: [],
        revEdges: [],
        isAccept: false,
        distFromStart: dist,
        parentFromStart: parentFrom ? { from: parentFrom, label: parentLabel } : null,
        distToAccept: Infinity,
        nextToAccept: null,
        inTrim: false,
        count: 0,
      }
      stateMap.set(key, st)
      allStates.push(st)
      return { state: st, created: true }
    }
    return { state: st, created: false }
  }

  const startState = getOrCreateState(0, 0, 0, 0, startSegOk, null, '', 0).state
  const bfsQueue = [startState]

  for (let qi = 0; qi < bfsQueue.length; qi++) {
    const state = bfsQueue[qi]
    const tryTransition = (nextU, label, nextSegOk) => {
      const nextP = advancePrefixTrieState(pTrie, state.pState, label)
      const nextLen = lengthCap > 0 ? Math.min(lengthCap, state.clampedLen + label.length) : 0
      if (isPrunedByPurePrefix(nextU, nextP, nextLen)) return
      const nextAc =
        maxSuffixLen > 0 && charDag.minRemLen[nextU] < maxSuffixLen
          ? advanceAhoCorasickState(acNodes, state.acState, label)
          : 0
      const { state: nextState, created } = getOrCreateState(
        nextU,
        nextP,
        nextAc,
        nextLen,
        nextSegOk,
        state,
        label,
        state.distFromStart + 1,
      )
      state.edges.push({ toState: nextState, label })
      nextState.revEdges.push({ fromState: state, label })
      if (created) bfsQueue.push(nextState)
    }

    const forwardEdges = charDag.nodes[state.u]
    for (let ei = 0; ei < forwardEdges.length; ei++) {
      const { to, label } = forwardEdges[ei]
      let nextSegOk = state.segOk
      if (label === '/') {
        if (state.segOk === 0) continue
        nextSegOk = charDag.isBadSegment[charDag.segIdx[to]] ? 0 : 1
      }
      tryTransition(to, label, nextSegOk)
    }

    const loops = state.u === M ? nodeMLoopChars : ANYWHERE_IGNORABLE_CHARS
    for (let li = 0; li < loops.length; li++) {
      tryTransition(state.u, loops[li], 1)
    }
  }

  const revQueue = []
  for (let i = 0; i < allStates.length; i++) {
    const st = allStates[i]
    if (st.u === M && st.segOk === 1 && !isAcceptBlocked(st.pState, st.acState, st.clampedLen)) {
      st.isAccept = true
      st.distToAccept = 0
      revQueue.push(st)
    }
  }
  for (let qi = 0; qi < revQueue.length; qi++) {
    const st = revQueue[qi]
    for (let ei = 0; ei < st.revEdges.length; ei++) {
      const { fromState, label } = st.revEdges[ei]
      if (fromState.distToAccept === Infinity) {
        fromState.distToAccept = st.distToAccept + 1
        fromState.nextToAccept = { to: st, label }
        revQueue.push(fromState)
      }
    }
  }
  if (startState.distToAccept === Infinity) return null

  const trimStates = []
  for (let i = 0; i < allStates.length; i++) {
    if (allStates[i].distToAccept < Infinity) {
      allStates[i].inTrim = true
      trimStates.push(allStates[i])
    }
  }

  const buildSuffixToAccept = st => {
    const parts = []
    let cur = st
    while (!cur.isAccept && cur.nextToAccept) {
      parts.push(cur.nextToAccept.label)
      cur = cur.nextToAccept.to
    }
    return parts.join('')
  }
  const buildPrefixFromStart = st => {
    const parts = []
    let cur = st
    while (cur.parentFromStart) {
      parts.push(cur.parentFromStart.label)
      cur = cur.parentFromStart.from
    }
    parts.reverse()
    return parts.join('')
  }

  const shortest = buildSuffixToAccept(startState)
  if (!exactBlockers.has(shortest) && verifyMatch(shortest)) {
    return shortest
  }

  const inDeg = new Map()
  for (let i = 0; i < trimStates.length; i++) {
    inDeg.set(trimStates[i], 0)
  }
  for (let i = 0; i < trimStates.length; i++) {
    const st = trimStates[i]
    for (let ei = 0; ei < st.edges.length; ei++) {
      const to = st.edges[ei].toState
      if (to.inTrim) inDeg.set(to, inDeg.get(to) + 1)
    }
  }
  const topoOrder = []
  for (const [st, deg] of inDeg.entries()) {
    if (deg === 0) topoOrder.push(st)
  }
  for (let qi = 0; qi < topoOrder.length; qi++) {
    const st = topoOrder[qi]
    for (let ei = 0; ei < st.edges.length; ei++) {
      const to = st.edges[ei].toState
      if (!to.inTrim) continue
      const nd = inDeg.get(to) - 1
      inDeg.set(to, nd)
      if (nd === 0) topoOrder.push(to)
    }
  }

  // Directed cycle in P_trim => infinite language => extract cycle v, return first
  // unblocked u + v^k + w (k <= |exactBlockers|) by pigeonhole principle.
  if (topoOrder.length < trimStates.length) {
    const inTopo = new Set(topoOrder)
    const inRemaining = new Set()
    let bestSeed = null
    let bestScore = Infinity
    for (let i = 0; i < trimStates.length; i++) {
      const st = trimStates[i]
      if (!inTopo.has(st)) {
        inRemaining.add(st)
        const score = st.distFromStart + st.distToAccept
        if (score < bestScore) {
          bestScore = score
          bestSeed = st
        }
      }
    }
    const seenAt = new Map()
    const backLabels = []
    let cur = bestSeed
    while (!seenAt.has(cur)) {
      seenAt.set(cur, backLabels.length)
      let prevEdge = null
      for (let ei = 0; ei < cur.revEdges.length; ei++) {
        if (inRemaining.has(cur.revEdges[ei].fromState)) {
          prevEdge = cur.revEdges[ei]
          break
        }
      }
      if (prevEdge === null) break
      backLabels.push(prevEdge.label)
      cur = prevEdge.fromState
    }
    const cycleStartIdx = seenAt.get(cur)
    if (cycleStartIdx !== undefined && backLabels.length > cycleStartIdx) {
      const cycleParts = backLabels.slice(cycleStartIdx).reverse()
      const cycleStr = cycleParts.join('')
      const prefixStr = buildPrefixFromStart(cur)
      const suffixStr = buildSuffixToAccept(cur)
      for (let k = 0; k <= exactBlockers.size; k++) {
        const cand = prefixStr + cycleStr.repeat(k) + suffixStr
        if (!exactBlockers.has(cand) && verifyMatch(cand)) {
          return cand
        }
      }
    }
    return null
  }

  // Acyclic P_trim => finite language => exact bottom-up DP + pigeonhole descent.
  let isDeterministic = true
  for (let i = 0; i < trimStates.length; i++) {
    const st = trimStates[i]
    const seenLabels = new Set()
    for (let ei = 0; ei < st.edges.length; ei++) {
      const e = st.edges[ei]
      if (!e.toState.inTrim) continue
      if (seenLabels.has(e.label)) {
        isDeterministic = false
        break
      }
      seenLabels.add(e.label)
    }
    if (!isDeterministic) break
  }

  if (isDeterministic) {
    const validExact = []
    for (const x of exactBlockers) {
      let cur = startState
      let pos = 0
      let ok = true
      while (pos < x.length) {
        let next = null
        for (let ei = 0; ei < cur.edges.length; ei++) {
          const e = cur.edges[ei]
          if (e.toState.inTrim && x.startsWith(e.label, pos)) {
            next = e
            break
          }
        }
        if (next === null) {
          ok = false
          break
        }
        pos += next.label.length
        cur = next.toState
      }
      if (ok && cur.isAccept) validExact.push(x)
    }
    const countCap = validExact.length + 1
    for (let i = topoOrder.length - 1; i >= 0; i--) {
      const st = topoOrder[i]
      let total = st.isAccept ? 1 : 0
      for (let ei = 0; ei < st.edges.length; ei++) {
        const to = st.edges[ei].toState
        if (!to.inTrim) continue
        total += to.count
        if (total >= countCap) {
          total = countCap
          break
        }
      }
      st.count = total
    }
    if (startState.count <= validExact.length) return null

    let cur = startState
    let activeExact = validExact
    let pos = 0
    let out = ''
    while (true) {
      if (cur.isAccept) {
        let exactHit = false
        for (let xi = 0; xi < activeExact.length; xi++) {
          if (activeExact[xi].length === pos) {
            exactHit = true
            break
          }
        }
        if (!exactHit) {
          return verifyMatch(out) ? out : null
        }
      }
      const remExact = activeExact.length === 0 ? activeExact : activeExact.filter(x => x.length > pos)
      let advanced = false
      for (let ei = 0; ei < cur.edges.length; ei++) {
        const { toState, label } = cur.edges[ei]
        if (!toState.inTrim || toState.count === 0) continue
        const subExact =
          remExact.length === 0 ? remExact : remExact.filter(x => x.startsWith(label, pos))
        if (toState.count > subExact.length) {
          out += label
          pos += label.length
          cur = toState
          activeExact = subExact
          advanced = true
          break
        }
      }
      if (!advanced) return null
    }
  }

  const seenAccepted = new Set()
  const stack = [{ state: startState, str: '' }]
  while (stack.length > 0) {
    const { state, str } = stack.pop()
    if (state.isAccept && !seenAccepted.has(str)) {
      seenAccepted.add(str)
      if (!exactBlockers.has(str) && verifyMatch(str)) {
        return str
      }
      if (seenAccepted.size > exactBlockers.size) return null
    }
    for (let ei = state.edges.length - 1; ei >= 0; ei--) {
      const e = state.edges[ei]
      if (e.toState.inTrim) {
        stack.push({ state: e.toState, str: str + e.label })
      }
    }
  }
  return null
}

function constructSafeQueryTail(body, sep, exactBlockers, patternBlockers, purePrefixBlockers, verifyMatch) {
  const prefix = body + sep
  for (const quickTail of ['1', '2', '3']) {
    const quick = prefix + quickTail
    if (!exactBlockers.has(quick) && !isStringBlockedByPatterns(quick, patternBlockers) && verifyMatch(quick)) {
      return quick
    }
  }
  const forbiddenFirst = new Set()
  for (const b of purePrefixBlockers) {
    if (b.reqPrefix.length > prefix.length && b.reqPrefix.startsWith(prefix)) {
      forbiddenFirst.add(b.reqPrefix[prefix.length])
    }
  }
  const cStart = pickSafeTagChar(forbiddenFirst)
  const forbiddenLast = new Set()
  for (const b of patternBlockers) {
    if (b.reqSuffix.length > 0) {
      forbiddenLast.add(b.reqSuffix[b.reqSuffix.length - 1])
    }
  }
  const cEnd = pickSafeTagChar(forbiddenLast)
  for (let k = 0; k <= exactBlockers.size + 2; k++) {
    const mid = k === 0 ? '' : String(k - 1)
    const cand = prefix + cStart + mid + cEnd
    if (!exactBlockers.has(cand) && !isStringBlockedByPatterns(cand, patternBlockers) && verifyMatch(cand)) {
      return cand
    }
  }
  return null
}

// Exact unbounded Mode-2 query/fragment witness solver (DSH R16 #9/#11 + Pi R18).
function findUnblockedQueryWitness(dag, blockers, verifyMatch) {
  const N = dag.nodes.length - 1
  const { exactBlockers, patternBlockers } = blockers
  const purePrefixBlockers = patternBlockers.filter(b => b.reqSuffix.length === 0)
  const pureTrie = buildPrefixTrie(purePrefixBlockers)
  const isPureBlocked = pState => pureTrie[pState >> 1].matchedBlockers.length > 0
  const constructWithTail = (body, sep) =>
    constructSafeQueryTail(body, sep, exactBlockers, patternBlockers, purePrefixBlockers, verifyMatch)

  const failedStates = new Set()
  const parts = []

  const finishFromSafe = (startNode, pState) => {
    const startLen = parts.length
    let u = startNode
    while (u < N) {
      const edges = dag.nodes[u]
      if (edges.length === 0) {
        parts.length = startLen
        return null
      }
      parts.push(edges[0].label)
      u = edges[0].to
    }
    const body = parts.join('')
    parts.length = startLen
    for (const sep of ['?', '#']) {
      const afterSep = advancePrefixTrieState(pureTrie, pState, sep)
      if (isPureBlocked(afterSep)) continue
      const witness = constructWithTail(body, sep)
      if (witness !== null) return witness
    }
    return null
  }

  const dfs = (u, pState) => {
    if (isPureBlocked(pState)) return null
    if (u === N) {
      const body = parts.join('')
      for (const sep of ['?', '#']) {
        const afterSep = advancePrefixTrieState(pureTrie, pState, sep)
        if (isPureBlocked(afterSep)) continue
        const witness = constructWithTail(body, sep)
        if (witness !== null) return witness
      }
      return null
    }
    if ((pState & 1) === 1) {
      return finishFromSafe(u, pState)
    }
    const key = `${u}:${pState}`
    if (failedStates.has(key)) return null
    const edges = dag.nodes[u]
    for (let ei = 0; ei < edges.length; ei++) {
      const { to, label } = edges[ei]
      const nextP = advancePrefixTrieState(pureTrie, pState, label)
      if (isPureBlocked(nextP)) continue
      parts.push(label)
      const found = dfs(to, nextP)
      parts.pop()
      if (found !== null) return found
    }
    failedStates.add(key)
    return null
  }

  const infiniteWitness = dfs(0, 0)
  if (infiniteWitness !== null) return infiniteWitness

  const bareDag = {
    nodes: [
      ...dag.nodes.slice(0, N),
      [
        { to: N + 1, label: '?' },
        { to: N + 1, label: '#' },
      ],
      [],
    ],
  }
  return findUnblockedWitnessInDag(bareDag, blockers, verifyMatch)
}

// Mode-2 slow path with WHATWG URL \t/\n/\r stripping anywhere inside `body`
// (including breaking invalid segments like `node_modules` and bypassing
// pure-prefix blockers before `?`/`#`), plus bare `?`/`#` fallback.
function findUnblockedIgnorableQueryWitness(dag, blockers, verifyMatch) {
  const charDag = buildCharDag(dag)
  const M = charDag.nodes.length - 1
  const { exactBlockers, patternBlockers } = blockers
  const purePrefixBlockers = patternBlockers.filter(b => b.reqSuffix.length === 0)
  const pureTrie = buildPrefixTrie(purePrefixBlockers)
  const isPureBlocked = pState => pureTrie[pState >> 1].matchedBlockers.length > 0

  const startSegOk = charDag.isBadSegment[0] ? 0 : 1
  if (!isPureBlocked(0)) {
    const visited = new Set([`0:0:${startSegOk}`])
    const queue = [{ u: 0, pState: 0, segOk: startSegOk, parent: null, label: '' }]

    const reconstruct = node => {
      const out = []
      let cur = node
      while (cur.parent !== null) {
        out.push(cur.label)
        cur = cur.parent
      }
      out.reverse()
      return out.join('')
    }

    for (let qi = 0; qi < queue.length; qi++) {
      const cur = queue[qi]
      if (cur.u === M && cur.segOk === 1) {
        const body = reconstruct(cur)
        for (const sep of ['?', '#']) {
          const afterSep = advancePrefixTrieState(pureTrie, cur.pState, sep)
          if (isPureBlocked(afterSep)) continue
          const witness = constructSafeQueryTail(
            body,
            sep,
            exactBlockers,
            patternBlockers,
            purePrefixBlockers,
            verifyMatch,
          )
          if (witness !== null) return witness
        }
      }

      const enqueue = (nextU, label, nextSegOk) => {
        const nextP = advancePrefixTrieState(pureTrie, cur.pState, label)
        if (isPureBlocked(nextP)) return
        const key = `${nextU}:${nextP}:${nextSegOk}`
        if (visited.has(key)) return
        visited.add(key)
        queue.push({ u: nextU, pState: nextP, segOk: nextSegOk, parent: cur, label })
      }

      const forwardEdges = charDag.nodes[cur.u]
      for (let ei = 0; ei < forwardEdges.length; ei++) {
        const { to, label } = forwardEdges[ei]
        let nextSegOk = cur.segOk
        if (label === '/') {
          if (cur.segOk === 0) continue
          nextSegOk = charDag.isBadSegment[charDag.segIdx[to]] ? 0 : 1
        }
        enqueue(to, label, nextSegOk)
      }
      for (let li = 0; li < ANYWHERE_IGNORABLE_CHARS.length; li++) {
        enqueue(cur.u, ANYWHERE_IGNORABLE_CHARS[li], 1)
      }
    }
  }

  const N = dag.nodes.length - 1
  const bareDag = {
    nodes: [
      ...dag.nodes.slice(0, N),
      [
        { to: N + 1, label: '?' },
        { to: N + 1, label: '#' },
      ],
      [],
    ],
  }
  return findUnblockedIgnorableWitnessInDag(bareDag, blockers, verifyMatch, { allowTrailingStrip: false })
}

function hasReachablePatternMember(resolved, regularFiles, isJsonSubpath, subpathLabel, exportsMap, sortedPatternKeys) {
  const blockers = extractExportBlockers(exportsMap, sortedPatternKeys, subpathLabel)
  const { keyPrefix, keySuffix } = blockers
  const { stage1Template, rawParts, starCount, hasQueryOrHash } = resolved

  const canTrailingStripNonEmpty =
    !hasQueryOrHash &&
    starCount === 1 &&
    rawParts[rawParts.length - 1] === ''
  const canTrailingStripEmptyBase =
    !hasQueryOrHash &&
    rawParts.slice(1).every(p => p === '')

  const skipDirect =
    resolved.hasMalformedPostStarPercent ||
    resolved.hasPostStarEmptyOrTrailingSlash ||
    resolved.hasPostStarBackslash

  // Precompute zero-payload member and single-character hex/'%' seam map ONCE
  // per pattern target (O(1) lookup per file).
  const zeroPayloadMember = skipDirect
    ? null
    : decodeSubstitutedUrlToMember(stage1Template.replaceAll('*', () => ''))
  const singleCharSeamMatches = new Map()
  if (!skipDirect) {
    for (let i = 0; i < SINGLE_CHAR_SEAM_CANDIDATES.length; i++) {
      const ch = SINGLE_CHAR_SEAM_CANDIDATES[i]
      const decodedMember = decodeSubstitutedUrlToMember(stage1Template.replaceAll('*', () => ch))
      if (!decodedMember) continue
      let list = singleCharSeamMatches.get(decodedMember)
      if (!list) {
        list = []
        singleCharSeamMatches.set(decodedMember, list)
      }
      list.push(ch)
    }
  }

  const loadableFiles = []
  for (const file of regularFiles) {
    if (!file.startsWith('package/')) continue
    const isLoadableMember = isJsonSubpath
      ? file.endsWith('.json')
      : hasExactJsModuleExtension(file)
    if (!isLoadableMember) continue
    const relPath = file.slice('package/'.length)
    if (!relPath || relPath.split('/').some(seg => seg === '' || seg === '.' || seg === '..')) continue
    loadableFiles.push({ file, relPath })
  }

  // Pass 1A (Mode 1 Fast Path): Direct printable regular-file matches.
  const cachedDirect = []
  for (const { file, relPath } of loadableFiles) {
    const dags = buildDirectMatchDagsForFile(resolved, file, relPath, zeroPayloadMember, singleCharSeamMatches)
    if (dags.length === 0) continue
    cachedDirect.push({ file, dags })
    const verifyDirect = candidateMatch =>
      verifySubstitutedPatternTarget(
        stage1Template,
        candidateMatch,
        file,
        subpathLabel,
        keyPrefix,
        keySuffix,
        exportsMap,
        sortedPatternKeys,
        { allowQuery: false },
      )
    for (const dag of dags) {
      if (findUnblockedWitnessInDag(dag, blockers, verifyDirect) !== null) {
        return true
      }
    }
  }

  // Pass 1B (Mode 2 Fast Path): Printable query/fragment-truncated matches
  // (including post-star malformed '%', trailing '/', '//', and '\\').
  const cachedQuery = []
  for (const { file, relPath } of loadableFiles) {
    const dag = buildQueryTruncatedDagForFile(resolved, file, relPath)
    if (dag === null) continue
    cachedQuery.push({ file, dag })
    const verifyQuery = candidateMatch =>
      verifySubstitutedPatternTarget(
        stage1Template,
        candidateMatch,
        file,
        subpathLabel,
        keyPrefix,
        keySuffix,
        exportsMap,
        sortedPatternKeys,
        { allowQuery: true },
      )
    if (findUnblockedQueryWitness(dag, blockers, verifyQuery) !== null) {
      return true
    }
  }

  // Pass 2A (Mode 1 WHATWG Ignorable Automaton): \t/\n/\r stripping anywhere
  // and unbounded trailing 0x00..0x20 stripping when target permits.
  for (const { file, dags } of cachedDirect) {
    const verifyDirect = candidateMatch =>
      verifySubstitutedPatternTarget(
        stage1Template,
        candidateMatch,
        file,
        subpathLabel,
        keyPrefix,
        keySuffix,
        exportsMap,
        sortedPatternKeys,
        { allowQuery: false },
      )
    for (const dag of dags) {
      const allowTrailingStrip =
        dag.nodes.length <= 1 ? canTrailingStripEmptyBase : canTrailingStripNonEmpty
      if (
        findUnblockedIgnorableWitnessInDag(dag, blockers, verifyDirect, { allowTrailingStrip }) !== null
      ) {
        return true
      }
    }
  }

  // Pass 2B (Mode 2 WHATWG Ignorable Automaton): \t/\n/\r stripping inside
  // query/fragment-truncated body before '?' / '#'.
  for (const { file, dag } of cachedQuery) {
    const verifyQuery = candidateMatch =>
      verifySubstitutedPatternTarget(
        stage1Template,
        candidateMatch,
        file,
        subpathLabel,
        keyPrefix,
        keySuffix,
        exportsMap,
        sortedPatternKeys,
        { allowQuery: true },
      )
    if (findUnblockedIgnorableQueryWitness(dag, blockers, verifyQuery) !== null) {
      return true
    }
  }

  return false
}

function validateWildcardExportTarget(target, label, inPatternKey) {
  if (!inPatternKey) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares wildcard exports target outside a pattern key: ${target}`)
  }
  return decodeExportTargetPath(target, 'exports', label, { allowWildcard: true })
}

// Mirrors Node 24 isArrayIndex(key) in lib/internal/modules/esm/resolve.js:
// rejects ALL canonical non-negative numeric keys < 0xFFFFFFFF (including
// floats like "0.5", "1.5", "1e-7", "4294967294.9" as well as integers 0..2^32-2)
// that Node rejects with ERR_INVALID_PACKAGE_CONFIG.
function isArrayIndexKey(key) {
  if (typeof key !== 'string' || key.length === 0) return false
  const keyNum = +key
  if (`${keyNum}` !== key) return false
  return keyNum >= 0 && keyNum < 0xFFFFFFFF
}

function collectExportsEntryPoints(node, label, out, inPatternKey = false) {
  if (node === null || node === undefined) return
  if (typeof node === 'string') {
    if (!node.startsWith('./')) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares non-relative exports target: ${node}`)
    }
    const parsed = parseExportTargetPath(node, 'exports', label, { allowWildcard: inPatternKey })
    if (!parsed.isPattern) {
      out.push({ field: 'exports', member: parsed.member, raw: node })
    }
    return
  }
  if (Array.isArray(node)) {
    for (const item of node) collectExportsEntryPoints(item, label, out, inPatternKey)
    return
  }
  if (typeof node === 'object') {
    for (const [key, value] of Object.entries(node)) {
      if (isArrayIndexKey(key)) {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} exports cannot contain numeric array-index key: ${key}`)
      }
      if (key.includes('*') && key.split('*').length - 1 > 1) {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares exports key with multiple wildcards: ${key}`)
      }
      collectExportsEntryPoints(value, label, out, inPatternKey || key.includes('*'))
    }
    return
  }
  throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares invalid exports target type: ${typeof node}`)
}

const RUNTIME_ESM_CONDITIONS = new Set(['node', 'import', 'module-sync', 'node-addons', 'default'])
const EXPORT_TARGET_PATTERN = Symbol('EXPORT_TARGET_PATTERN')

// Mirrors Node.js PACKAGE_TARGET_RESOLVE semantics:
// - `undefined` means a condition object (or fallback array of unmatched objects)
//   matched NO active condition key -> parent condition object may continue to
//   later sibling keys, and enclosing fallback arrays continue to next element.
// - `null` means an explicit `null` mapping, an empty fallback array `[]`, or a
//   fallback array that encountered `null` without resolving -> STOP checking
//   later sibling keys in the SAME condition object, while an enclosing fallback
//   array (e.g. `[null, "./index.mjs"]`) still continues to the next element!
function resolveRuntimeExportTarget(node, conditions, label, allowPattern = false) {
  if (node === null) return null
  if (node === undefined) return undefined
  if (typeof node === 'string') {
    if (!node.startsWith('./')) return undefined
    const parsed = parseExportTargetPath(node, 'exports', label, { allowWildcard: allowPattern })
    if (parsed.isPattern) {
      if (!allowPattern) return undefined
      return {
        kind: EXPORT_TARGET_PATTERN,
        target: parsed.templateParts ? parsed.templateParts.join('*') : `package/${parsed.rawParts.join('*')}`,
        templateParts: parsed.templateParts,
        rawParts: parsed.rawParts,
        parsedParts: parsed.parsedParts,
        hasBoundarySplitPercent: parsed.hasBoundarySplitPercent,
        hasMalformedPostStarPercent: parsed.hasMalformedPostStarPercent,
        hasPostStarEmptyOrTrailingSlash: parsed.hasPostStarEmptyOrTrailingSlash,
        hasPostStarBackslash: parsed.hasPostStarBackslash,
        hasQueryOrHash: parsed.hasQueryOrHash,
        query: parsed.query,
        fragment: parsed.fragment,
        starCount: parsed.starCount,
        rawSpec: parsed.rawSpec,
        trimmedSpec: parsed.trimmedSpec,
        stage1Template: parsed.stage1Template,
      }
    }
    return parsed.member
  }
  if (Array.isArray(node)) {
    if (node.length === 0) return null
    let sawNull = false
    for (const item of node) {
      const resolved = resolveRuntimeExportTarget(item, conditions, label, allowPattern)
      if (resolved === undefined) continue
      if (resolved === null) {
        sawNull = true
        continue
      }
      return resolved
    }
    return sawNull ? null : undefined
  }
  if (typeof node === 'object') {
    const entries = Object.entries(node)
    for (const [cond] of entries) {
      if (isArrayIndexKey(cond)) {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} exports condition object cannot contain numeric array-index key: ${cond}`)
      }
    }
    for (const [cond, value] of entries) {
      if (conditions.has(cond)) {
        const resolved = resolveRuntimeExportTarget(value, conditions, label, allowPattern)
        if (resolved !== undefined) return resolved
      }
    }
    return undefined
  }
  return undefined
}

function assertExportsRuntimeLoadable(exportsField, regularFiles, label) {
  const verifyTarget = (subpathLabel, node, allowPattern, exportsMap = null, sortedPatternKeys = null) => {
    const isJsonSubpath = subpathLabel !== '.' && subpathLabel.endsWith('.json')
    const resolved = resolveRuntimeExportTarget(node, RUNTIME_ESM_CONDITIONS, label, allowPattern)
    if (resolved && typeof resolved === 'object' && resolved.kind === EXPORT_TARGET_PATTERN) {
      const hasImportableMember = hasReachablePatternMember(
        resolved,
        regularFiles,
        isJsonSubpath,
        subpathLabel,
        exportsMap,
        sortedPatternKeys,
      )
      if (!hasImportableMember) {
        throw fail(
          'PACK_INTEGRITY_MISMATCH',
          `${label} exports[${JSON.stringify(subpathLabel)}] pattern target ${resolved.rawSpec} matches zero actually-importable loadable ${isJsonSubpath ? '.json' : 'JS module (.mjs, .js, .cjs)'} files inside package/`,
        )
      }
      return
    }
    if (typeof resolved !== 'string' || !regularFiles.has(resolved)) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} exports[${JSON.stringify(subpathLabel)}] does not resolve to a loadable Node ESM runtime target inside package/`,
      )
    }
    if (isJsonSubpath) {
      if (!resolved.endsWith('.json')) {
        throw fail(
          'PACK_INTEGRITY_MISMATCH',
          `${label} exports[${JSON.stringify(subpathLabel)}] JSON subpath must resolve to a lowercase .json member, got ${resolved}`,
        )
      }
    } else {
      assertLoadableJsModuleMember(resolved, `exports[${JSON.stringify(subpathLabel)}]`, label)
    }
  }
  if (exportsField === null || typeof exportsField === 'string' || Array.isArray(exportsField)) {
    verifyTarget('.', exportsField, false)
    return
  }
  if (typeof exportsField !== 'object') {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares invalid exports field`)
  }
  const keys = Object.keys(exportsField)
  if (keys.length === 0) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} exports declares no loadable root export`)
  }
  const hasSubpathKey = keys.some(k => k.startsWith('.'))
  const hasConditionKey = keys.some(k => !k.startsWith('.'))
  if (hasSubpathKey && hasConditionKey) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} exports mixes subpath and condition keys at top level`)
  }
  if (!hasSubpathKey) {
    verifyTarget('.', exportsField, false)
    return
  }
  if (!Object.hasOwn(exportsField, '.')) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} exports is missing loadable root "." entry point`)
  }
  const sortedPatternKeys = keys.filter(k => k.includes('*')).sort(compareExportPatternKeys)
  for (const [subpath, target] of Object.entries(exportsField)) {
    if (target === null) {
      if (subpath === '.') {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} exports["."] is explicitly blocked (null)`)
      }
      continue
    }
    if (subpath !== '.' && !subpath.startsWith('./')) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} exports declares unimportable subpath key ${JSON.stringify(subpath)} (rejected by Node 24 with ERR_PACKAGE_PATH_NOT_EXPORTED)`,
      )
    }
    if (!subpath.includes('*') && subpath.endsWith('/')) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} exports[${JSON.stringify(subpath)}] declares an unimportable trailing-slash subpath key (rejected by Node 24 with ERR_PACKAGE_PATH_NOT_EXPORTED)`,
      )
    }
    verifyTarget(subpath, target, subpath.includes('*'), exportsField, sortedPatternKeys)
  }
}

function assertDeclaredEntryPointsPresent(embeddedPkg, row, regularFiles, label) {
  const declared = []
  if (embeddedPkg.main !== undefined) {
    const mainMember = resolveDeclaredArchiveMember(embeddedPkg.main, 'main', label)
    assertLoadableJsModuleMember(mainMember, 'main', label)
    declared.push({
      field: 'main',
      member: mainMember,
      raw: embeddedPkg.main,
    })
  }
  if (embeddedPkg.exports !== undefined) {
    collectExportsEntryPoints(embeddedPkg.exports, label, declared)
  }
  if (embeddedPkg.bin !== undefined) {
    if (typeof embeddedPkg.bin === 'string') {
      declared.push({
        field: 'bin',
        member: resolveDeclaredArchiveMember(embeddedPkg.bin, 'bin', label),
        raw: embeddedPkg.bin,
      })
    } else if (embeddedPkg.bin && typeof embeddedPkg.bin === 'object' && !Array.isArray(embeddedPkg.bin)) {
      for (const [binName, target] of Object.entries(embeddedPkg.bin)) {
        if (!binName || binName.includes('/') || binName.includes('\\') || binName.includes('\0')) {
          throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares invalid bin name: ${String(binName)}`)
        }
        declared.push({
          field: `bin.${binName}`,
          member: resolveDeclaredArchiveMember(target, `bin.${binName}`, label),
          raw: target,
        })
      }
    } else {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} declares invalid bin field`)
    }
  }
  if (embeddedPkg.dsh?.bundle?.patch !== undefined && embeddedPkg.dsh.bundle.patch !== null) {
    declared.push({
      field: 'dsh.bundle.patch',
      member: resolveDeclaredArchiveMember(embeddedPkg.dsh.bundle.patch, 'dsh.bundle.patch', label),
      raw: embeddedPkg.dsh.bundle.patch,
    })
  }
  if (row?.hostPreparation?.script !== undefined && row.hostPreparation.script !== null) {
    declared.push({
      field: 'hostPreparation.script',
      member: resolveDeclaredArchiveMember(row.hostPreparation.script, 'hostPreparation.script', label),
      raw: row.hostPreparation.script,
    })
  }
  for (const item of declared) {
    if (!regularFiles.has(item.member)) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} archive is missing declared ${item.field} entry point: ${item.member}`,
      )
    }
  }
  if (embeddedPkg.exports !== undefined) {
    assertExportsRuntimeLoadable(embeddedPkg.exports, regularFiles, label)
  }
}

function foldTarMemberPath(canonicalPath) {
  return canonicalPath.normalize('NFC').toLowerCase()
}

function createTarCollisionTracker(scopeLabel) {
  const seenMembers = new Set()
  const seenFoldedMembers = new Map()
  const nonDirMembers = new Set()
  const foldedNonDirMembers = new Map()
  const ancestorDirs = new Set()
  const foldedAncestorDirs = new Map()
  const explicitDirs = new Set()
  const foldedExplicitDirs = new Map()
  return {
    seenMembers,
    record(memberPath, isDir, displayPath) {
      const foldedPath = foldTarMemberPath(memberPath)
      if (seenMembers.has(memberPath)) {
        throw fail('PACK_INTEGRITY_MISMATCH', `Duplicate ${scopeLabel} archive member ${displayPath}`)
      }
      if (seenFoldedMembers.has(foldedPath)) {
        throw fail(
          'PACK_INTEGRITY_MISMATCH',
          `Case-insensitive or Unicode-equivalent duplicate ${scopeLabel} archive member ${displayPath} collides with ${seenFoldedMembers.get(foldedPath)}`,
        )
      }
      seenMembers.add(memberPath)
      seenFoldedMembers.set(foldedPath, displayPath)
      const pathParts = memberPath.split('/')
      for (let i = 1; i < pathParts.length; i++) {
        const ancestor = pathParts.slice(0, i).join('/')
        const foldedAncestor = foldTarMemberPath(ancestor)
        if (nonDirMembers.has(ancestor)) {
          throw fail('PACK_INTEGRITY_MISMATCH', `Archive ${scopeLabel} member ${displayPath} uses non-directory member ${ancestor} as an ancestor directory`)
        }
        if (foldedNonDirMembers.has(foldedAncestor)) {
          throw fail(
            'PACK_INTEGRITY_MISMATCH',
            `Archive ${scopeLabel} member ${displayPath} uses case-insensitive or Unicode-equivalent non-directory member ${foldedNonDirMembers.get(foldedAncestor)} as an ancestor directory`,
          )
        }
        ancestorDirs.add(ancestor)
        if (!foldedAncestorDirs.has(foldedAncestor)) foldedAncestorDirs.set(foldedAncestor, displayPath)
      }
      if (isDir) {
        if (nonDirMembers.has(memberPath)) {
          throw fail('PACK_INTEGRITY_MISMATCH', `Archive ${scopeLabel} directory member ${displayPath} collides with a non-directory member`)
        }
        if (foldedNonDirMembers.has(foldedPath)) {
          throw fail(
            'PACK_INTEGRITY_MISMATCH',
            `Archive ${scopeLabel} directory member ${displayPath} collides case-insensitively with non-directory member ${foldedNonDirMembers.get(foldedPath)}`,
          )
        }
        explicitDirs.add(memberPath)
        foldedExplicitDirs.set(foldedPath, displayPath)
      } else {
        if (ancestorDirs.has(memberPath) || explicitDirs.has(memberPath)) {
          throw fail('PACK_INTEGRITY_MISMATCH', `Archive ${scopeLabel} non-directory member ${displayPath} collides with a directory path`)
        }
        if (foldedAncestorDirs.has(foldedPath) || foldedExplicitDirs.has(foldedPath)) {
          const existing = foldedExplicitDirs.get(foldedPath) ?? foldedAncestorDirs.get(foldedPath)
          throw fail(
            'PACK_INTEGRITY_MISMATCH',
            `Archive ${scopeLabel} non-directory member ${displayPath} collides case-insensitively with directory path ${existing}`,
          )
        }
        nonDirMembers.add(memberPath)
        foldedNonDirMembers.set(foldedPath, displayPath)
      }
    },
  }
}

function readTarArchiveEntries(tgzBytes, wantedNames) {
  if (!Buffer.isBuffer(tgzBytes) || tgzBytes.length < 2 || tgzBytes[0] !== 0x1f || tgzBytes[1] !== 0x8b) {
    throw fail('PACK_INTEGRITY_MISMATCH', 'Published archive is not a valid gzip (.tgz) stream')
  }
  let tar
  try {
    tar = gunzipSync(tgzBytes)
  } catch (err) {
    throw fail('PACK_INTEGRITY_MISMATCH', `Corrupt gzip archive: ${err?.message ?? err}`)
  }
  if (tar.length < 1024 || (tar.length % 512) !== 0) {
    throw fail('PACK_INTEGRITY_MISMATCH', `Truncated or misaligned tar archive (${tar.length} bytes)`)
  }
  const wanted = new Set(wantedNames)
  const found = new Map()
  const fullTracker = createTarCollisionTracker('full')
  const strippedTracker = createTarCollisionTracker('strip:1')
  const regularFiles = new Set()
  let offset = 0
  let headerCount = 0
  let nextLongName = null
  let paxPath = null
  let sawEofZeroBlocks = false
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512)
    let allZero = true
    for (let i = 0; i < 512; i++) {
      if (header[i] !== 0) {
        allZero = false
        break
      }
    }
    if (allZero) {
      if (offset + 1024 > tar.length) {
        throw fail('PACK_INTEGRITY_MISMATCH', 'Truncated tar EOF zero blocks inside published archive')
      }
      for (let i = offset; i < tar.length; i++) {
        if (tar[i] !== 0) {
          throw fail('PACK_INTEGRITY_MISMATCH', 'Corrupt non-zero data after tar EOF zero block inside published archive')
        }
      }
      sawEofZeroBlocks = true
      break
    }
    if (!verifyTarHeaderChecksum(header)) {
      throw fail('PACK_INTEGRITY_MISMATCH', 'Malformed tar header checksum inside published archive')
    }
    headerCount++
    const rawName = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '')
    const rawPrefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '')
    const rawSize = header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim()
    if (!rawSize || !/^[0-7]+$/.test(rawSize)) {
      throw fail('PACK_INTEGRITY_MISMATCH', 'Malformed octal tar header size inside published archive')
    }
    const typeFlag = String.fromCharCode(header[156])
    const size = Number.parseInt(rawSize, 8)
    const paddedSize = Math.ceil(size / 512) * 512
    if (
      !Number.isSafeInteger(size) ||
      size < 0 ||
      !Number.isSafeInteger(paddedSize) ||
      offset + 512 + paddedSize > tar.length
    ) {
      throw fail('PACK_INTEGRITY_MISMATCH', 'Malformed tar header size inside published archive')
    }
    const content = tar.subarray(offset + 512, offset + 512 + size)
    const entryName = paxPath ?? nextLongName ?? (rawPrefix ? `${rawPrefix}/${rawName}` : rawName)
    paxPath = null
    nextLongName = null
    if (typeFlag === 'L') {
      nextLongName = content.toString('utf8').replace(/\0.*$/, '')
    } else if (typeFlag === 'x') {
      const paxText = content.toString('utf8')
      for (const line of paxText.split('\n')) {
        const idx = line.indexOf(' path=')
        if (idx !== -1) paxPath = line.slice(idx + 6)
      }
    } else if (typeFlag !== 'g') {
      const isDir = typeFlag === '5'
      const canonicalPath = canonicalizeTarMemberPath(entryName, { isDir })
      const isPackageRootDir = isDir && canonicalPath === 'package'
      if (!isPackageRootDir && !canonicalPath.startsWith('package/')) {
        throw fail(
          'PACK_INTEGRITY_MISMATCH',
          `Archive member ${canonicalPath} must reside strictly under package/ (or be the explicit package/ root directory)`,
        )
      }
      fullTracker.record(canonicalPath, isDir, canonicalPath)
      if (canonicalPath.startsWith('package/')) {
        const strippedPath = canonicalPath.slice('package/'.length)
        if (!strippedPath) {
          throw fail('PACK_INTEGRITY_MISMATCH', `Invalid empty strip:1 tar member path for ${canonicalPath}`)
        }
        strippedTracker.record(strippedPath, isDir, `${strippedPath} (from ${canonicalPath})`)
      }
      if (typeFlag === '0' || typeFlag === '\0') {
        regularFiles.add(canonicalPath)
        if (wanted.has(canonicalPath)) {
          try {
            found.set(canonicalPath, JSON.parse(content.toString('utf8')))
          } catch (err) {
            throw fail('PACK_INTEGRITY_MISMATCH', `Invalid JSON in archive member ${canonicalPath}: ${err?.message ?? err}`)
          }
        }
      }
    }
    offset += 512 + paddedSize
  }
  if (headerCount === 0) {
    throw fail('PACK_INTEGRITY_MISMATCH', 'Empty tar archive contains no entries')
  }
  if (!sawEofZeroBlocks) {
    throw fail('PACK_INTEGRITY_MISMATCH', 'Tar archive is missing terminating 512-byte EOF zero blocks')
  }
  if (nextLongName !== null || paxPath !== null) {
    throw fail('PACK_INTEGRITY_MISMATCH', 'Dangling tar extended header before EOF inside published archive')
  }
  return { entries: found, regularFiles, seenMembers: fullTracker.seenMembers }
}

let cachedDefaultLinesBySlot = null
function getLinesBySlot(lines, linesPath) {
  if (Array.isArray(lines)) {
    const bySlot = new Map()
    for (const line of lines) {
      if (Number.isInteger(line?.slot)) bySlot.set(line.slot, line)
    }
    return bySlot
  }
  if (typeof linesPath === 'string' && linesPath) {
    const loaded = loadLines(linesPath)
    return new Map(loaded.map(line => [line.slot, line]))
  }
  if (!cachedDefaultLinesBySlot) {
    const loaded = loadLines(DEFAULT_LINES_PATH)
    cachedDefaultLinesBySlot = new Map(loaded.map(line => [line.slot, line]))
  }
  return cachedDefaultLinesBySlot
}

const OUTER_COMPAT_ONLY_FIELDS = new Set(['bytes', 'size', 'sha256', 'sha512', 'tarball', 'archive', 'tag', 'line'])
const EXPECTED_COMPAT_OS = Object.freeze(['linux', 'win32', 'darwin'])
const EXPECTED_COMPAT_PLATFORM = Object.freeze({
  sandboxOrder: structuredClone(sandboxTiers),
  inspectHostFirst: true,
  failClosed: true,
  lease: { linux: 'flock/wx', darwin: 'flock/wx', win32: 'LockFileEx/wx' },
  storageKeys: 'posix',
})
const LINE_REQUIRED_COMPAT_FIELDS = [
  ['slot', 'slot'],
  ['branch', 'branch'],
  ['host', 'host'],
  ['hosts', 'hosts'],
  ['dshRange', 'dshRange'],
  ['nodeRange', 'nodeRange'],
  ['channel', 'tag'],
  ['cordisVersion', 'cordisVersion'],
  ['schemasteryVersion', 'schemasteryVersion'],
  ['toolEra', 'toolEra'],
  ['rpcMode', 'rpcMode'],
  ['accountPackage', 'accountPackage'],
  ['clientInject', 'clientInject'],
  ['hostPatches', 'hostPatches'],
]
const LINE_OPTIONAL_COMPAT_FIELDS = [
  ['hostToolEras', 'hostToolEras'],
  ['hostToolAliases', 'hostToolAliases'],
  ['hostSpecificPeers', 'hostSpecificPeers'],
  ['sessionStorePackage', 'sessionStorePackage'],
  ['hostPreparation', 'hostPreparation'],
]

function canonicalDeepEqual(a, b) {
  if (Object.is(a, b)) return true
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false
  const aIsArr = Array.isArray(a)
  const bIsArr = Array.isArray(b)
  if (aIsArr !== bIsArr) return false
  if (aIsArr) {
    if (a.length !== b.length) return false
    for (let i = 0; i < a.length; i++) {
      if (!canonicalDeepEqual(a[i], b[i])) return false
    }
    return true
  }
  const aKeys = Object.keys(a)
  const bKeys = Object.keys(b)
  if (aKeys.length !== bKeys.length) return false
  for (const key of aKeys) {
    if (!Object.hasOwn(b, key)) return false
    if (!canonicalDeepEqual(a[key], b[key])) return false
  }
  return true
}

function stringArrayEqual(a, b) {
  return Array.isArray(a) && Array.isArray(b) &&
    a.length === b.length &&
    a.every((item, idx) => typeof item === 'string' && item.length > 0 && item === b[idx])
}

function isValidLineIdentifier(value, expectedLine) {
  if (value === expectedLine.branch || value === expectedLine.tag || value === expectedLine.slot) return true
  if (typeof value === 'string' && value === String(expectedLine.slot)) return true
  return false
}

function isPlainObject(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value))
}

function assertEmbeddedPackageRuntimeMetadata(embeddedPkg, expectedLine, regularFiles, label) {
  if (!Array.isArray(embeddedPkg.os) || !canonicalDeepEqual(embeddedPkg.os, EXPECTED_COMPAT_OS)) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json is missing or has invalid os metadata`)
  }
  if (!isPlainObject(embeddedPkg.engines)) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json is missing engines object`)
  }
  if (
    typeof embeddedPkg.engines.dsh !== 'string' ||
    !embeddedPkg.engines.dsh ||
    embeddedPkg.engines.dsh !== expectedLine.dshRange ||
    !semver.validRange(embeddedPkg.engines.dsh)
  ) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} embedded package.json engines.dsh (${String(embeddedPkg.engines.dsh)}) is missing, invalid, or contradicts slot ${expectedLine.slot}`,
    )
  }
  if (
    typeof embeddedPkg.engines.node !== 'string' ||
    !embeddedPkg.engines.node ||
    embeddedPkg.engines.node !== expectedLine.nodeRange ||
    !semver.validRange(embeddedPkg.engines.node)
  ) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} embedded package.json engines.node (${String(embeddedPkg.engines.node)}) is missing, invalid, or contradicts slot ${expectedLine.slot}`,
    )
  }

  const isFullDshRuntimeArchive = Boolean(
    (isPlainObject(embeddedPkg.dependencies) && Object.hasOwn(embeddedPkg.dependencies, 'unitflow-core')) ||
    regularFiles.has('package/cordis.patch.yml'),
  )

  if (embeddedPkg.dsh !== undefined || isFullDshRuntimeArchive) {
    if (!isPlainObject(embeddedPkg.dsh)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json is missing or has invalid dsh metadata`)
    }
    if (
      !isPlainObject(embeddedPkg.dsh.bundle) ||
      typeof embeddedPkg.dsh.bundle.patch !== 'string' ||
      !embeddedPkg.dsh.bundle.patch
    ) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json is missing valid dsh.bundle.patch`)
    }
    const patchMember = resolveDeclaredArchiveMember(embeddedPkg.dsh.bundle.patch, 'dsh.bundle.patch', label)
    if (!regularFiles.has(patchMember)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} archive is missing declared dsh.bundle.patch: ${patchMember}`)
    }
    if (
      !isPlainObject(embeddedPkg.dsh.client) ||
      embeddedPkg.dsh.client.platform !== 'web' ||
      !canonicalDeepEqual(embeddedPkg.dsh.client.inject, expectedLine.clientInject)
    ) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json is missing or has invalid dsh.client metadata`)
    }
  }

  if (embeddedPkg.peerDependencies !== undefined || isFullDshRuntimeArchive) {
    if (!isPlainObject(embeddedPkg.peerDependencies)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json is missing or has invalid peerDependencies`)
    }
    const peers = embeddedPkg.peerDependencies
    if (peers['@deepseek-ai/cordis'] !== expectedLine.cordisVersion) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json peerDependencies["@deepseek-ai/cordis"] contradicts slot ${expectedLine.slot}`)
    }
    if (peers['@deepseek-ai/schemastery'] !== expectedLine.schemasteryVersion) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json peerDependencies["@deepseek-ai/schemastery"] contradicts slot ${expectedLine.slot}`)
    }
    if (
      !Object.hasOwn(peers, expectedLine.accountPackage) ||
      typeof peers[expectedLine.accountPackage] !== 'string' ||
      !peers[expectedLine.accountPackage] ||
      !semver.validRange(peers[expectedLine.accountPackage])
    ) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json is missing valid peerDependency ${expectedLine.accountPackage}`)
    }
    for (const removedName of expectedLine.removedPeers ?? []) {
      if (Object.hasOwn(peers, removedName)) {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json contains forbidden removed peer ${removedName}`)
      }
    }
    if (Object.hasOwn(peers, 'dsh-better-task-grapth')) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json contains legacy peer dsh-better-task-grapth`)
    }
    const customPeers = { ...(expectedLine.addedPeers ?? {}), ...(expectedLine.peerOverrides ?? {}) }
    for (const [peerName, expectedRange] of Object.entries(customPeers)) {
      if (peers[peerName] !== expectedRange) {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json peerDependencies[${JSON.stringify(peerName)}] contradicts slot ${expectedLine.slot}`)
      }
    }
    for (const [peerName, actualRange] of Object.entries(peers)) {
      if (typeof actualRange !== 'string' || !actualRange || !semver.validRange(actualRange)) {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json has invalid peerDependency range for ${peerName}`)
      }
      if (
        (peerName === '@deepseek-ai/dsh' || peerName.startsWith('@deepseek-ai/dsh-')) &&
        !Object.hasOwn(customPeers, peerName) &&
        actualRange !== expectedLine.dshRange
      ) {
        throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json peerDependencies[${JSON.stringify(peerName)}] (${actualRange}) contradicts slot dshRange (${expectedLine.dshRange})`)
      }
    }
  }

  if (embeddedPkg.publishConfig !== undefined || isFullDshRuntimeArchive) {
    if (!isPlainObject(embeddedPkg.publishConfig) || embeddedPkg.publishConfig.tag !== expectedLine.tag) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} embedded package.json publishConfig.tag contradicts slot ${expectedLine.slot} (${expectedLine.tag})`)
    }
  }
}

function assertCompatibilityMetadataConsistent(row, manifestEntry, archiveData, expectedLine, { enforceExpectedLine = false, manifest = null } = {}) {
  const label = `DSH-COMPATIBILITY.json slot ${row.slot}`
  if (row.tarball !== undefined && row.archive !== undefined && row.tarball !== row.archive) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} tarball (${String(row.tarball)}) contradicts archive (${String(row.archive)})`,
    )
  }
  const rowTarball = compatibilityTarballName(row)
  if (!rowTarball || !isSafeTargetName(rowTarball) || rowTarball !== manifestEntry.tarball) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} tarball (${String(rowTarball)}) contradicts SHA256SUMS.json (${manifestEntry.tarball})`,
    )
  }

  // Bind each slot to its exact slot-specific archive name (`<pkg>-<base>-rc.<round*10+slot>.tgz`).
  const manifestPkgName = typeof manifest?.package === 'string' && manifest.package ? manifest.package : null
  const rowPkgName = typeof row.package === 'string' && row.package ? row.package : null
  if (manifestPkgName && rowPkgName && manifestPkgName !== rowPkgName) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} package (${rowPkgName}) contradicts SHA256SUMS.json (${manifestPkgName})`,
    )
  }
  const resolvedPkgName = rowPkgName ?? manifestPkgName
  if (typeof row.version !== 'string' || !row.version) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} is missing or has invalid version: ${String(row.version)}`)
  }
  if (manifestEntry.version !== undefined && row.version !== manifestEntry.version) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} version (${row.version}) contradicts SHA256SUMS.json (${String(manifestEntry.version)})`,
    )
  }
  const rcMatch = /-(rc|release)\.?(\d+)$/.exec(row.version)
  if (!rcMatch) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} version (${row.version}) does not carry a slot-bound -(rc|release)<rev><slot> suffix`,
    )
  }
  const rcNum = Number.parseInt(rcMatch[2], 10)
  if (!Number.isSafeInteger(rcNum) || rcNum < 0 || (rcNum % EXPECTED_RELEASE_SLOTS.length) !== row.slot) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} version (${row.version}) does not match slot ${row.slot}`,
    )
  }
  // Validate each row against THAT row's own round (Math.floor(rcNum / 10)),
  // allowing partial round upgrades where retained slots remain at an earlier
  // round while strictly binding each row's version, updateRound, filename, and
  // embedded manifests to its own slot and round!
  const derivedRowRound = Math.floor(rcNum / EXPECTED_RELEASE_SLOTS.length)
  if (row.updateRound !== undefined) {
    if (!Number.isInteger(row.updateRound) || row.updateRound < 0 || row.updateRound !== derivedRowRound) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} version (${row.version}) contradicts updateRound ${String(row.updateRound)}`,
      )
    }
  }
  if (manifestEntry.updateRound !== undefined) {
    if (!Number.isInteger(manifestEntry.updateRound) || manifestEntry.updateRound < 0 ||
        manifestEntry.updateRound !== derivedRowRound) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `SHA256SUMS.json slot ${row.slot} version (${row.version}) contradicts entry updateRound ${String(manifestEntry.updateRound)}`,
      )
    }
    if (row.updateRound !== undefined && row.updateRound !== manifestEntry.updateRound) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} updateRound (${row.updateRound}) contradicts SHA256SUMS.json entry (${manifestEntry.updateRound})`,
      )
    }
  }
  if (manifest?.updateRound !== undefined && (!Number.isInteger(manifest.updateRound) || manifest.updateRound < 0)) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `SHA256SUMS.json has invalid updateRound: ${String(manifest.updateRound)}`,
    )
  }
  if (resolvedPkgName) {
    const expectedArchiveName = `${resolvedPkgName.replace(/^@/, '').replace('/', '-')}-${row.version}.tgz`
    if (manifestEntry.tarball !== expectedArchiveName) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} archive name (${manifestEntry.tarball}) does not match slot-bound expected name (${expectedArchiveName})`,
      )
    }
  } else if (!manifestEntry.tarball.endsWith(`-${row.version}.tgz`)) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} version (${row.version}) does not match tarball filename (${manifestEntry.tarball})`,
    )
  }

  // Cross-check host, dshRange, branch, hosts, channel/tag, and line against SHA256SUMS.json.
  if (row.host !== undefined) {
    if (typeof row.host !== 'string' || !row.host) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} has invalid host: ${String(row.host)}`)
    }
    if (manifestEntry.host !== undefined && row.host !== manifestEntry.host) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} host (${row.host}) contradicts SHA256SUMS.json (${String(manifestEntry.host)})`,
      )
    }
  } else if (manifestEntry.host !== undefined) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} is missing host declared in SHA256SUMS.json`)
  }

  if (row.dshRange !== undefined) {
    if (typeof row.dshRange !== 'string' || !row.dshRange) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} has invalid dshRange: ${String(row.dshRange)}`)
    }
    if (manifestEntry.dshRange !== undefined && row.dshRange !== manifestEntry.dshRange) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} dshRange (${row.dshRange}) contradicts SHA256SUMS.json (${String(manifestEntry.dshRange)})`,
      )
    }
  }

  if (row.branch !== undefined) {
    if (typeof row.branch !== 'string' || !row.branch) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} has invalid branch: ${String(row.branch)}`)
    }
    if (manifestEntry.branch !== undefined && row.branch !== manifestEntry.branch) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} branch (${row.branch}) contradicts SHA256SUMS.json (${String(manifestEntry.branch)})`,
      )
    }
  }

  if (row.hosts !== undefined) {
    if (!Array.isArray(row.hosts) || row.hosts.length === 0 || !row.hosts.every(h => typeof h === 'string' && h.length > 0)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} has invalid hosts array`)
    }
    if (manifestEntry.hosts !== undefined && !stringArrayEqual(row.hosts, manifestEntry.hosts)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} hosts contradicts SHA256SUMS.json`)
    }
    if (row.host !== undefined && !row.hosts.includes(row.host)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} host (${row.host}) is not in hosts`)
    }
    if (row.dshRange !== undefined && row.dshRange !== row.hosts.join(' || ')) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} dshRange (${row.dshRange}) contradicts hosts`)
    }
  }

  if (row.channel !== undefined && manifestEntry.tag !== undefined && row.channel !== manifestEntry.tag) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} channel (${String(row.channel)}) contradicts SHA256SUMS.json tag (${String(manifestEntry.tag)})`)
  }
  if (row.tag !== undefined && manifestEntry.tag !== undefined && row.tag !== manifestEntry.tag) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} tag (${String(row.tag)}) contradicts SHA256SUMS.json tag (${String(manifestEntry.tag)})`)
  }
  if (row.line !== undefined) {
    if (manifestEntry.line !== undefined && row.line !== manifestEntry.line) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} line (${String(row.line)}) contradicts SHA256SUMS.json (${String(manifestEntry.line)})`)
    }
    if (manifestEntry.line === undefined && expectedLine && !isValidLineIdentifier(row.line, expectedLine)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} line (${String(row.line)}) contradicts compat/lines.json slot ${row.slot}`)
    }
  }

  if (manifestEntry.hosts !== undefined) {
    if (!Array.isArray(manifestEntry.hosts) || manifestEntry.hosts.length === 0 ||
        !manifestEntry.hosts.every(h => typeof h === 'string' && h.length > 0)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `SHA256SUMS.json slot ${row.slot} has invalid hosts array`)
    }
    if (manifestEntry.host !== undefined && !manifestEntry.hosts.includes(manifestEntry.host)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `SHA256SUMS.json slot ${row.slot} host (${manifestEntry.host}) is not in hosts`)
    }
    if (manifestEntry.dshRange !== undefined && manifestEntry.dshRange !== manifestEntry.hosts.join(' || ')) {
      throw fail('PACK_INTEGRITY_MISMATCH', `SHA256SUMS.json slot ${row.slot} dshRange (${manifestEntry.dshRange}) contradicts hosts`)
    }
  }

  // ALWAYS require a valid gzipped .tgz archive and cross-check against embedded
  // package/package.json and package/DSH-COMPATIBILITY.json inside the archive,
  // verifying EVERY declared entry point exists as a regular file member!
  const { entries: embedded, regularFiles } = readTarArchiveEntries(
    archiveData,
    ['package/package.json', 'package/DSH-COMPATIBILITY.json'],
  )
  const embeddedPkg = embedded.get('package/package.json')
  const embeddedCompat = embedded.get('package/DSH-COMPATIBILITY.json')
  if (
    !embeddedPkg || typeof embeddedPkg !== 'object' || Array.isArray(embeddedPkg) ||
    !embeddedCompat || typeof embeddedCompat !== 'object' || Array.isArray(embeddedCompat)
  ) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} tarball is missing embedded package.json or DSH-COMPATIBILITY.json`)
  }
  assertDeclaredEntryPointsPresent(embeddedPkg, row, regularFiles, label)
  if (embeddedCompat.slot !== row.slot || embeddedPkg.version !== row.version || embeddedCompat.version !== row.version) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} metadata contradicts embedded archive package/DSH-COMPATIBILITY.json`)
  }
  if (embeddedCompat.updateRound !== undefined) {
    if (!Number.isInteger(embeddedCompat.updateRound) || embeddedCompat.updateRound < 0 ||
        embeddedCompat.updateRound !== derivedRowRound) {
      throw fail('PACK_INTEGRITY_MISMATCH', `${label} updateRound contradicts embedded archive metadata`)
    }
  }
  if (resolvedPkgName && embeddedPkg.name !== undefined && embeddedPkg.name !== resolvedPkgName) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} package name (${resolvedPkgName}) contradicts embedded archive package.json (${String(embeddedPkg.name)})`)
  }
  if (resolvedPkgName && embeddedCompat.package !== undefined && embeddedCompat.package !== resolvedPkgName) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} package name (${resolvedPkgName}) contradicts embedded archive DSH-COMPATIBILITY.json (${String(embeddedCompat.package)})`)
  }
  const effectiveDshRange = row.dshRange ?? manifestEntry.dshRange
  if (
    embeddedCompat.host !== row.host ||
    typeof effectiveDshRange !== 'string' || !effectiveDshRange ||
    embeddedCompat.dshRange !== effectiveDshRange ||
    embeddedPkg.engines?.dsh !== effectiveDshRange
  ) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} host/dshRange contradicts embedded archive metadata`)
  }
  if (row.branch !== undefined && embeddedCompat.branch !== row.branch) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} branch contradicts embedded archive metadata`)
  }
  if (row.hosts !== undefined && !stringArrayEqual(row.hosts, embeddedCompat.hosts)) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} hosts contradicts embedded archive metadata`)
  }
  if (row.channel !== undefined && embeddedCompat.channel !== row.channel) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} channel contradicts embedded archive metadata`)
  }
  if (row.nodeRange !== undefined && (embeddedCompat.nodeRange !== row.nodeRange || embeddedPkg.engines?.node !== row.nodeRange)) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} nodeRange contradicts embedded archive metadata`)
  }
  if (row.cordisVersion !== undefined && embeddedCompat.cordisVersion !== row.cordisVersion) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} cordisVersion contradicts embedded archive metadata`)
  }
  if (row.schemasteryVersion !== undefined && embeddedCompat.schemasteryVersion !== row.schemasteryVersion) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} schemasteryVersion contradicts embedded archive metadata`)
  }
  if (row.toolEra !== undefined && embeddedCompat.toolEra !== row.toolEra) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} toolEra contradicts embedded archive metadata`)
  }
  if (row.rpcMode !== undefined && embeddedCompat.rpcMode !== row.rpcMode) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} rpcMode contradicts embedded archive metadata`)
  }
  if (row.accountPackage !== undefined && embeddedCompat.accountPackage !== row.accountPackage) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} accountPackage contradicts embedded archive metadata`)
  }

  // Deep-compare EVERY field of the external DSH-COMPATIBILITY.json row against
  // the embedded package/DSH-COMPATIBILITY.json (excluding only outer-manifest
  // receipt/locator fields when absent from the embedded manifest).
  for (const key of Object.keys(embeddedCompat)) {
    if (!Object.hasOwn(row, key) || !canonicalDeepEqual(row[key], embeddedCompat[key])) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} field "${key}" contradicts embedded archive package/DSH-COMPATIBILITY.json`,
      )
    }
  }
  for (const key of Object.keys(row)) {
    if (Object.hasOwn(embeddedCompat, key)) continue
    if (OUTER_COMPAT_ONLY_FIELDS.has(key)) continue
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} contains unexpected field "${key}" absent from embedded archive package/DSH-COMPATIBILITY.json`,
    )
  }
  if (
    Object.hasOwn(row, 'clientInject') &&
    embeddedPkg.dsh?.client?.inject !== undefined &&
    !canonicalDeepEqual(row.clientInject, embeddedPkg.dsh.client.inject)
  ) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} clientInject contradicts embedded archive package.json`)
  }
  if (
    Object.hasOwn(row, 'os') &&
    embeddedPkg.os !== undefined &&
    !canonicalDeepEqual(row.os, embeddedPkg.os)
  ) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} os contradicts embedded archive package.json`)
  }
  if (
    Object.hasOwn(row, 'unitflowCore') &&
    embeddedPkg.dependencies !== undefined &&
    row.unitflowCore !== (embeddedPkg.dependencies['unitflow-core'] ?? null)
  ) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} unitflowCore contradicts embedded archive package.json`)
  }

  // ALWAYS require complete compatibility schema & receipt metadata on BOTH
  // embedded package/DSH-COMPATIBILITY.json AND published outer DSH-COMPATIBILITY.json
  // (never accepting receipts stripped on both sides!).
  if (embeddedCompat.schema !== 1 || row.schema !== 1) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} is missing or has invalid schema (expected 1)`)
  }
  if (typeof embeddedCompat.package !== 'string' || !embeddedCompat.package || row.package !== embeddedCompat.package) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} is missing or has mismatched package field`)
  }
  if (embeddedPkg.name !== embeddedCompat.package) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} package name contradicts embedded archive package.json`)
  }
  if (embeddedCompat.updateRound !== derivedRowRound || row.updateRound !== derivedRowRound) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} is missing or has mismatched updateRound`)
  }
  if (!Object.hasOwn(row, 'os') || !Object.hasOwn(embeddedCompat, 'os') || !canonicalDeepEqual(row.os, EXPECTED_COMPAT_OS)) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} is missing or has invalid os metadata`)
  }
  if (!Object.hasOwn(row, 'platform') || !Object.hasOwn(embeddedCompat, 'platform') || !canonicalDeepEqual(row.platform, EXPECTED_COMPAT_PLATFORM)) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} is missing or has invalid platform metadata`)
  }
  if (!Object.hasOwn(row, 'unitflowCore') || !Object.hasOwn(embeddedCompat, 'unitflowCore')) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} is missing unitflowCore metadata`)
  }
  if (row.unitflowCore !== (embeddedPkg.dependencies?.['unitflow-core'] ?? null)) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} unitflowCore contradicts embedded archive package.json`)
  }

  // Always validate unconditionally against expected line definition from compat/lines.json (or caller-provided lines).
  if (!expectedLine) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} has no expected line definition for slot ${row.slot}`)
  }
  if (row.host !== expectedLine.host || (manifestEntry.host !== undefined && manifestEntry.host !== expectedLine.host)) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} host (${String(row.host)}) contradicts expected line host (${expectedLine.host})`,
    )
  }
  if (row.dshRange !== expectedLine.dshRange || embeddedPkg.engines?.dsh !== expectedLine.dshRange) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} dshRange (${String(row.dshRange)}) contradicts expected line dshRange (${expectedLine.dshRange})`,
    )
  }
  if (row.nodeRange !== expectedLine.nodeRange || embeddedPkg.engines?.node !== expectedLine.nodeRange) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `${label} nodeRange (${String(row.nodeRange)}) contradicts expected line nodeRange (${expectedLine.nodeRange})`,
    )
  }
  if (manifestEntry.dshRange !== undefined && manifestEntry.dshRange !== expectedLine.dshRange) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `SHA256SUMS.json slot ${row.slot} dshRange (${String(manifestEntry.dshRange)}) contradicts expected line dshRange (${expectedLine.dshRange})`,
    )
  }
  if (manifestEntry.branch !== undefined && manifestEntry.branch !== expectedLine.branch) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `SHA256SUMS.json slot ${row.slot} branch (${String(manifestEntry.branch)}) contradicts expected line branch (${expectedLine.branch})`,
    )
  }
  if (manifestEntry.hosts !== undefined && !canonicalDeepEqual(manifestEntry.hosts, expectedLine.hosts)) {
    throw fail('PACK_INTEGRITY_MISMATCH', `SHA256SUMS.json slot ${row.slot} hosts contradicts expected line hosts`)
  }
  if (manifestEntry.tag !== undefined && manifestEntry.tag !== expectedLine.tag) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `SHA256SUMS.json slot ${row.slot} tag (${String(manifestEntry.tag)}) contradicts expected line tag (${expectedLine.tag})`,
    )
  }
  if (row.tag !== undefined && row.tag !== expectedLine.tag) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} tag (${String(row.tag)}) contradicts expected line tag (${expectedLine.tag})`)
  }
  if (row.line !== undefined && !isValidLineIdentifier(row.line, expectedLine)) {
    throw fail('PACK_INTEGRITY_MISMATCH', `${label} line (${String(row.line)}) contradicts expected line definition`)
  }
  assertEmbeddedPackageRuntimeMetadata(embeddedPkg, expectedLine, regularFiles, label)
  for (const [compatKey, lineKey] of LINE_REQUIRED_COMPAT_FIELDS) {
    if (
      !Object.hasOwn(row, compatKey) ||
      !Object.hasOwn(embeddedCompat, compatKey) ||
      !canonicalDeepEqual(row[compatKey], expectedLine[lineKey])
    ) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} ${compatKey} is missing or contradicts expected line definition`,
      )
    }
  }
  for (const [compatKey, lineKey] of LINE_OPTIONAL_COMPAT_FIELDS) {
    if (expectedLine[lineKey] !== undefined) {
      if (
        !Object.hasOwn(row, compatKey) ||
        !Object.hasOwn(embeddedCompat, compatKey) ||
        !canonicalDeepEqual(row[compatKey], expectedLine[lineKey])
      ) {
        throw fail(
          'PACK_INTEGRITY_MISMATCH',
          `${label} ${compatKey} is missing or contradicts expected line definition`,
        )
      }
    } else if (Object.hasOwn(row, compatKey) || Object.hasOwn(embeddedCompat, compatKey)) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `${label} unexpected ${compatKey} contradicts expected line definition`,
      )
    }
  }
}

function validatePackCatalog({ manifest, compatibility, archivesByTarball, caseInsensitive = false, lines, linesPath }) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest) || !Array.isArray(manifest.packages)) {
    throw fail('PACK_INTEGRITY_MISMATCH', 'SHA256SUMS.json must be an object with a packages array')
  }
  if (manifest.packages.length === 0) {
    throw fail('PACK_INTEGRITY_MISMATCH', 'SHA256SUMS.json declares 0 archives')
  }
  if (!Array.isArray(compatibility) || compatibility.length === 0) {
    throw fail('PACK_INTEGRITY_MISMATCH', 'DSH-COMPATIBILITY.json must be a non-empty array')
  }
  const normalizeArchiveKey = name => (caseInsensitive ? name.toLowerCase() : name)
  const manifestBySlot = new Map()
  const seenManifestSlots = new Set()
  const seenTarballs = new Set()
  for (const entry of manifest.packages) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw fail('PACK_INTEGRITY_MISMATCH', 'Invalid package entry in SHA256SUMS.json')
    }
    if (
      !Number.isInteger(entry.slot) ||
      entry.slot < 0 ||
      entry.slot >= EXPECTED_RELEASE_SLOTS.length ||
      seenManifestSlots.has(entry.slot)
    ) {
      throw fail('PACK_INTEGRITY_MISMATCH', `Invalid, out-of-range, or duplicate slot in SHA256SUMS.json: ${String(entry.slot)}`)
    }
    seenManifestSlots.add(entry.slot)
    const tarballKey = typeof entry.tarball === 'string' ? normalizeArchiveKey(entry.tarball) : ''
    if (!isSafeTargetName(entry.tarball) || seenTarballs.has(tarballKey)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `Invalid or duplicate tarball name in SHA256SUMS.json: ${String(entry.tarball)}`)
    }
    seenTarballs.add(tarballKey)
    const expectedSize = entry.bytes !== undefined ? entry.bytes : entry.size
    if (!Number.isSafeInteger(expectedSize) || expectedSize < 0) {
      throw fail('PACK_INTEGRITY_MISMATCH', `Invalid archive size in SHA256SUMS.json for ${entry.tarball}`)
    }
    if (entry.bytes !== undefined && entry.size !== undefined && entry.bytes !== entry.size) {
      throw fail('PACK_INTEGRITY_MISMATCH', `Contradictory bytes/size in SHA256SUMS.json for ${entry.tarball}`)
    }
    if (typeof entry.sha256 !== 'string' || !SHA256_RE.test(entry.sha256)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `Invalid sha256 in SHA256SUMS.json for ${entry.tarball}`)
    }
    if (entry.sha512 !== undefined && (typeof entry.sha512 !== 'string' || !SHA512_RE.test(entry.sha512))) {
      throw fail('PACK_INTEGRITY_MISMATCH', `Invalid sha512 in SHA256SUMS.json for ${entry.tarball}`)
    }
    const archive = archivesByTarball.get(entry.tarball)
    if (!archive || !Buffer.isBuffer(archive.data)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `Published archive missing: ${entry.tarball}`)
    }
    if (
      archive.bytes !== expectedSize ||
      archive.sha256 !== entry.sha256 ||
      (typeof entry.sha512 === 'string' && archive.sha512 !== entry.sha512)
    ) {
      throw fail(
        'PACK_INTEGRITY_MISMATCH',
        `Published archive ${entry.tarball} (slot ${entry.slot}) does not match SHA256SUMS.json (expected ${expectedSize}B ${entry.sha256}, actual ${archive.bytes}B ${archive.sha256})`,
      )
    }
    manifestBySlot.set(entry.slot, {
      entry: { ...entry, bytes: expectedSize },
      archive,
    })
  }
  if (manifestBySlot.size === 0) {
    throw fail('PACK_INTEGRITY_MISMATCH', '0 published archives were verified')
  }
  const enforceExpectedLine = lines !== undefined || linesPath !== undefined
  const expectedLinesBySlot = getLinesBySlot(lines, linesPath)
  const compatSlots = new Set()
  const seenCompatTarballs = new Set()
  for (const row of compatibility) {
    if (
      !row ||
      typeof row !== 'object' ||
      Array.isArray(row) ||
      !Number.isInteger(row.slot) ||
      row.slot < 0 ||
      row.slot >= EXPECTED_RELEASE_SLOTS.length
    ) {
      throw fail('PACK_INTEGRITY_MISMATCH', `Invalid or out-of-range slot entry in DSH-COMPATIBILITY.json: ${String(row?.slot)}`)
    }
    if (compatSlots.has(row.slot)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `Duplicate slot ${row.slot} in DSH-COMPATIBILITY.json`)
    }
    compatSlots.add(row.slot)
    const matched = manifestBySlot.get(row.slot)
    if (!matched) {
      throw fail('PACK_INTEGRITY_MISMATCH', `DSH-COMPATIBILITY.json slot ${row.slot} is missing from SHA256SUMS.json`)
    }
    const rowTarball = compatibilityTarballName(row)
    const rowTarballKey = typeof rowTarball === 'string' ? normalizeArchiveKey(rowTarball) : ''
    if (!rowTarball || !isSafeTargetName(rowTarball) || seenCompatTarballs.has(rowTarballKey)) {
      throw fail('PACK_INTEGRITY_MISMATCH', `Invalid or duplicate archive filename in DSH-COMPATIBILITY.json: ${String(rowTarball)}`)
    }
    seenCompatTarballs.add(rowTarballKey)
    assertCompatibilityMetadataConsistent(
      row,
      matched.entry,
      matched.archive.data,
      expectedLinesBySlot.get(row.slot) ?? null,
      { enforceExpectedLine, manifest },
    )
    assertCompatibilityReceiptConsistent(row, matched.archive, matched.entry)
  }
  if (compatSlots.size !== manifestBySlot.size) {
    throw fail(
      'PACK_INTEGRITY_MISMATCH',
      `SHA256SUMS.json (${manifestBySlot.size} slots) and DSH-COMPATIBILITY.json (${compatSlots.size} slots) slot sets differ`,
    )
  }
}

export function readPublishedPack(outDir, { lockTimeoutMs = 30000, verify, verifyDigests, lines, linesPath, readOnlyRetries = READ_ONLY_SEQLOCK_MAX_RETRIES } = {}) {
  if (typeof outDir === 'string' && outDir) {
    drainPendingPackLeaseReleases(path.join(outDir, PACK_LOCK_PREFIX))
  }
  const shouldVerify = verify !== undefined ? verify !== false : verifyDigests !== false
  const dirStat = lstatOrNull(outDir)
  if (!dirStat) {
    if (shouldVerify) {
      throw fail('PACK_MANIFEST_MISSING', `Published pack directory does not exist: ${outDir}`)
    }
    return {
      manifestPath: path.join(outDir, 'SHA256SUMS.json'),
      compatibilityPath: path.join(outDir, 'DSH-COMPATIBILITY.json'),
      manifest: null,
      compatibility: null,
      archives: {},
      verified: false,
      recovery: { recovered: false, txId: null, action: 'none' },
    }
  }
  return withPackManifestLockReadOnly(outDir, lockTimeoutMs, ({ readOnly }) => {
    const recovery = recoverPackPublicationLocked(outDir, { readOnly })
    const compatPath = path.join(outDir, 'DSH-COMPATIBILITY.json')
    const sumsPath = path.join(outDir, 'SHA256SUMS.json')
    const compatStat = statRegularArchiveOrNull(compatPath)
    const sumsStat = statRegularArchiveOrNull(sumsPath)
    if (shouldVerify) {
      if (!sumsStat) {
        throw fail('PACK_MANIFEST_MISSING', `Missing SHA256SUMS.json in ${outDir}`)
      }
      if (!compatStat) {
        throw fail('PACK_MANIFEST_MISSING', `Missing DSH-COMPATIBILITY.json in ${outDir}`)
      }
    }
    let compatibility = null
    let manifest = null
    if (compatStat) {
      try {
        compatibility = JSON.parse(fs.readFileSync(compatPath, 'utf8'))
      } catch (err) {
        if (shouldVerify) {
          throw fail('PACK_INTEGRITY_MISMATCH', `Invalid JSON in DSH-COMPATIBILITY.json: ${err?.message ?? err}`)
        }
        throw err
      }
    }
    if (sumsStat) {
      try {
        manifest = JSON.parse(fs.readFileSync(sumsPath, 'utf8'))
      } catch (err) {
        if (shouldVerify) {
          throw fail('PACK_INTEGRITY_MISMATCH', `Invalid JSON in SHA256SUMS.json: ${err?.message ?? err}`)
        }
        throw err
      }
    }
    if (shouldVerify) {
      if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest) || !Array.isArray(manifest.packages)) {
        throw fail('PACK_INTEGRITY_MISMATCH', 'SHA256SUMS.json must be an object with a packages array')
      }
      if (manifest.packages.length === 0) {
        throw fail('PACK_INTEGRITY_MISMATCH', 'SHA256SUMS.json declares 0 archives')
      }
      if (!Array.isArray(compatibility) || compatibility.length === 0) {
        throw fail('PACK_INTEGRITY_MISMATCH', 'DSH-COMPATIBILITY.json must be a non-empty array')
      }
    }

    const caseInsensitive = isDirectoryCaseInsensitive(outDir, [
      'SHA256SUMS.json',
      'DSH-COMPATIBILITY.json',
      ...(Array.isArray(manifest?.packages) ? manifest.packages.map(p => p?.tarball).filter(Boolean) : []),
    ])
    const normalizeArchiveKey = name => (caseInsensitive ? name.toLowerCase() : name)

    const archives = {}
    const archivesByTarball = new Map()
    const seenManifestSlots = new Set()
    const seenTarballs = new Set()
    const seenArchiveInodes = new Map()
    if (manifest && Array.isArray(manifest.packages)) {
      for (const entry of manifest.packages) {
        if (shouldVerify) {
          if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
            throw fail('PACK_INTEGRITY_MISMATCH', 'Invalid package entry in SHA256SUMS.json')
          }
          if (
            !Number.isInteger(entry.slot) ||
            entry.slot < 0 ||
            entry.slot >= EXPECTED_RELEASE_SLOTS.length ||
            seenManifestSlots.has(entry.slot)
          ) {
            throw fail('PACK_INTEGRITY_MISMATCH', `Invalid, out-of-range, or duplicate slot in SHA256SUMS.json: ${String(entry.slot)}`)
          }
          seenManifestSlots.add(entry.slot)
          const tarballKey = typeof entry.tarball === 'string' ? normalizeArchiveKey(entry.tarball) : ''
          if (!isSafeTargetName(entry.tarball) || seenTarballs.has(tarballKey)) {
            throw fail('PACK_INTEGRITY_MISMATCH', `Invalid or duplicate tarball name in SHA256SUMS.json: ${String(entry.tarball)}`)
          }
          seenTarballs.add(tarballKey)
        } else if (typeof entry?.tarball !== 'string' || !isSafeTargetName(entry.tarball)) {
          continue
        }
        const tgzPath = path.join(outDir, entry.tarball)
        const st = statRegularArchiveOrNull(tgzPath)
        if (!st) {
          if (shouldVerify) {
            throw fail('PACK_INTEGRITY_MISMATCH', `Published archive missing: ${entry.tarball}`)
          }
          continue
        }
        if (shouldVerify) {
          const inodeKey = `${st.dev}:${st.ino}`
          if (seenArchiveInodes.has(inodeKey)) {
            throw fail(
              'PACK_INTEGRITY_MISMATCH',
              `Duplicate archive alias in SHA256SUMS.json: ${entry.tarball} shares inode with ${seenArchiveInodes.get(inodeKey)}`,
            )
          }
          seenArchiveInodes.set(inodeKey, entry.tarball)
        }
        const data = fs.readFileSync(tgzPath)
        const sha256 = createHash('sha256').update(data).digest('hex')
        const sha512 = createHash('sha512').update(data).digest('hex')
        const archive = {
          slot: entry.slot,
          tarball: entry.tarball,
          bytes: data.length,
          sha256,
          sha512,
          data,
        }
        archives[entry.tarball] = archive
        archivesByTarball.set(entry.tarball, archive)
      }
    }

    if (shouldVerify) {
      if (Object.keys(archives).length === 0) {
        throw fail('PACK_INTEGRITY_MISMATCH', '0 published archives were verified')
      }
      validatePackCatalog({
        manifest,
        compatibility,
        archivesByTarball,
        caseInsensitive,
        lines,
        linesPath,
      })
    }

    const verified = Boolean(
      shouldVerify &&
      manifest &&
      compatibility &&
      Object.keys(archives).length > 0,
    )
    return {
      manifestPath: sumsPath,
      compatibilityPath: compatPath,
      manifest,
      compatibility,
      archives,
      verified,
      recovery,
    }
  }, { allowSeqlockRetry: true, maxRetries: readOnlyRetries })
}

export function publishPackArtifacts(outDir, { packageName, updateRound = 0, stagedItems, lockTimeoutMs = 30000, lines, linesPath }) {
  if (typeof outDir === 'string' && outDir) {
    drainPendingPackLeaseReleases(path.join(outDir, PACK_LOCK_PREFIX))
  }
  if (!Number.isInteger(updateRound) || updateRound < 0) {
    throw fail('INVALID_UPDATE_ROUND', String(updateRound))
  }
  if (!Array.isArray(stagedItems)) {
    throw fail('PACK_INTEGRITY_MISMATCH', 'stagedItems must be an array')
  }
  return withPackManifestLock(outDir, lockTimeoutMs, lease => {
    // Recover any interrupted prior transaction before inspecting or mutating outDir.
    recoverPackPublicationLocked(outDir)

    const compatPath = path.join(outDir, 'DSH-COMPATIBILITY.json')
    const sumsPath = path.join(outDir, 'SHA256SUMS.json')

    // Read ACTUAL bytes of every incoming staged archive and compute fresh
    // size, sha256, and sha512 directly from those bytes — NEVER trust
    // caller-supplied staging metadata digests!
    const incomingSlots = new Set()
    const stagedPayloads = stagedItems.map(item => {
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        throw fail('PACK_INTEGRITY_MISMATCH', 'Invalid staged item entry')
      }
      if (!Number.isInteger(item.slot) || item.slot < 0 || item.slot >= EXPECTED_RELEASE_SLOTS.length) {
        throw fail('PACK_INTEGRITY_MISMATCH', `Invalid or out-of-range incoming slot: ${String(item.slot)}`)
      }
      if (incomingSlots.has(item.slot)) {
        throw fail('PACK_INTEGRITY_MISMATCH', `Duplicate incoming slot: ${item.slot}`)
      }
      incomingSlots.add(item.slot)
      assertSafeChildName(item.tarball, 'tarball')
      const bytes = fs.readFileSync(item.stagedTarballPath)
      const actualSha256 = createHash('sha256').update(bytes).digest('hex')
      const actualSha512 = createHash('sha512').update(bytes).digest('hex')
      return {
        item,
        bytes,
        actualBytes: bytes.length,
        actualSha256,
        actualSha512,
      }
    })

    // Snapshot pre-existing regular files (including full POSIX 0o7777 mode
    // bits), symlinks, or absence of every target tarball and both aggregate
    // manifests using lstatOrNull (never swallowing EIO / EACCES / ELOOP!).
    const snapshots = new Map()
    const snapshotTarget = name => {
      if (snapshots.has(name)) return
      const targetPath = path.join(outDir, name)
      const lst = lstatOrNull(targetPath)
      if (!lst) {
        snapshots.set(name, { kind: 'absent', bytes: null, target: null, sha256: null, size: 0, mode: null, dev: null, ino: null })
      } else if (lst.isSymbolicLink()) {
        const linkTarget = fs.readlinkSync(targetPath)
        let contentBytes = null
        if (name === 'DSH-COMPATIBILITY.json' || name === 'SHA256SUMS.json') {
          contentBytes = fs.readFileSync(targetPath)
        }
        let targetDev = null
        let targetIno = null
        try {
          const resolvedSt = fs.statSync(targetPath, { bigint: true })
          targetDev = resolvedSt.dev
          targetIno = resolvedSt.ino
        } catch (err) {
          if (err?.code !== 'ENOENT') throw err
        }
        snapshots.set(name, {
          kind: 'symlink',
          bytes: contentBytes,
          target: linkTarget,
          sha256: null,
          size: 0,
          mode: null,
          dev: lst.dev,
          ino: lst.ino,
          targetDev,
          targetIno,
        })
      } else if (lst.isFile()) {
        const fileBytes = fs.readFileSync(targetPath)
        const fileSha256 = createHash('sha256').update(fileBytes).digest('hex')
        snapshots.set(name, {
          kind: 'file',
          bytes: fileBytes,
          target: null,
          sha256: fileSha256,
          size: fileBytes.length,
          mode: process.platform !== 'win32' ? Number(lst.mode & 0o7777n) : null,
          dev: lst.dev,
          ino: lst.ino,
        })
      } else {
        throw fail('PACK_TARGET_UNSUPPORTED_TYPE', `Unsupported existing entry type for ${name}`)
      }
    }
    for (const { item } of stagedPayloads) snapshotTarget(item.tarball)
    snapshotTarget('DSH-COMPATIBILITY.json')
    snapshotTarget('SHA256SUMS.json')

    // Detect case-insensitive volumes and build canonical (name + inode) sets
    // for all targets mutated by this publication so retained slots can never
    // alias an incoming target (via case difference, symlink, or hardlink).
    const caseInsensitive = isDirectoryCaseInsensitive(outDir, [
      'SHA256SUMS.json',
      'DSH-COMPATIBILITY.json',
      ...stagedPayloads.map(p => p.item.tarball),
    ])
    const normalizeNameKey = name => (caseInsensitive ? name.toLowerCase() : name)
    const incomingTarballKeys = new Set()
    for (const { item } of stagedPayloads) {
      const key = normalizeNameKey(item.tarball)
      if (incomingTarballKeys.has(key)) {
        throw fail('PACK_ALIAS_CONFLICT', `Duplicate or case-colliding incoming tarball name: ${item.tarball}`)
      }
      incomingTarballKeys.add(key)
    }
    const mutatedNameKeys = new Set([
      ...incomingTarballKeys,
      normalizeNameKey('DSH-COMPATIBILITY.json'),
      normalizeNameKey('SHA256SUMS.json'),
      normalizeNameKey(PACK_TX_FILE),
      normalizeNameKey(PACK_EPOCH_FILE),
    ])
    const mutatedInodes = new Set()
    for (const snap of snapshots.values()) {
      if (snap.dev !== null && snap.ino !== null) mutatedInodes.add(`${snap.dev}:${snap.ino}`)
      if (snap.targetDev !== null && snap.targetDev !== undefined && snap.targetIno !== null && snap.targetIno !== undefined) {
        mutatedInodes.add(`${snap.targetDev}:${snap.targetIno}`)
      }
    }

    const retainedNameKeyToSlot = new Map()
    const retainedInodeToSlot = new Map()
    const assertSafeRetainedArchive = (slot, archiveName) => {
      if (!isSafeTargetName(archiveName)) {
        throw fail('PACK_TX_INVALID_PATH', `Invalid retained archive name for slot ${slot}: ${String(archiveName)}`)
      }
      const key = normalizeNameKey(archiveName)
      if (mutatedNameKeys.has(key)) {
        throw fail('PACK_ALIAS_CONFLICT', `Retained slot ${slot} archive (${archiveName}) aliases an incoming publication target`)
      }
      const prevNameSlot = retainedNameKeyToSlot.get(key)
      if (prevNameSlot !== undefined && prevNameSlot !== slot) {
        throw fail('PACK_ALIAS_CONFLICT', `Retained slots ${prevNameSlot} and ${slot} alias the same archive name (${archiveName})`)
      }
      // Never swallow non-ENOENT stat errors (EIO, EACCES, ELOOP), and reject
      // symlinked retained-slot archives to prevent aliasing external files.
      const existingStat = statRetainedRegularArchiveOrNull(path.join(outDir, archiveName))
      if (!existingStat) return null
      const inodeKey = `${existingStat.dev}:${existingStat.ino}`
      if (mutatedInodes.has(inodeKey)) {
        throw fail('PACK_ALIAS_CONFLICT', `Retained slot ${slot} archive (${archiveName}) aliases an incoming target inode (${inodeKey})`)
      }
      const prevInodeSlot = retainedInodeToSlot.get(inodeKey)
      if (prevInodeSlot !== undefined && prevInodeSlot !== slot) {
        throw fail('PACK_ALIAS_CONFLICT', `Retained slots ${prevInodeSlot} and ${slot} share the same archive inode (${inodeKey})`)
      }
      retainedNameKeyToSlot.set(key, slot)
      retainedInodeToSlot.set(inodeKey, slot)
      return existingStat
    }

    const mergedCompat = new Map()
    const compatSnap = snapshots.get('DSH-COMPATIBILITY.json')
    if (compatSnap.kind !== 'absent') {
      const prior = JSON.parse(compatSnap.bytes.toString('utf8'))
      if (!Array.isArray(prior)) {
        throw fail('INVALID_COMPATIBILITY_MANIFEST', 'Existing DSH-COMPATIBILITY.json must be an array')
      }
      for (const row of prior) {
        if (!row || typeof row !== 'object' || Array.isArray(row) ||
            !Number.isInteger(row.slot) || row.slot < 0 || row.slot >= EXPECTED_RELEASE_SLOTS.length) {
          throw fail('PACK_INTEGRITY_MISMATCH', `Invalid or out-of-range retained slot in DSH-COMPATIBILITY.json: ${String(row?.slot)}`)
        }
        if (incomingSlots.has(row.slot)) continue
        if (mergedCompat.has(row.slot)) {
          throw fail('PACK_INTEGRITY_MISMATCH', `Duplicate retained slot ${row.slot} in DSH-COMPATIBILITY.json`)
        }
        const tgz = compatibilityTarballName(row)
        if (!tgz) {
          throw fail('PACK_INTEGRITY_MISMATCH', `Retained DSH-COMPATIBILITY.json slot ${row.slot} is missing archive name`)
        }
        const existingStat = assertSafeRetainedArchive(row.slot, tgz)
        if (!existingStat) {
          throw fail(
            'PACK_ARCHIVE_MISSING',
            `Retained archive ${tgz} (slot ${row.slot}) listed in DSH-COMPATIBILITY.json is missing from ${outDir}`,
          )
        }
        mergedCompat.set(row.slot, row)
      }
    }

    const mergedPackages = new Map()
    const archivesByTarball = new Map()
    const sumsSnap = snapshots.get('SHA256SUMS.json')
    if (sumsSnap.kind !== 'absent') {
      const prior = JSON.parse(sumsSnap.bytes.toString('utf8'))
      if (!prior || typeof prior !== 'object' || !Array.isArray(prior.packages)) {
        throw fail('INVALID_CHECKSUM_MANIFEST', 'Existing SHA256SUMS.json must contain a packages array')
      }
      for (const entry of prior.packages) {
        if (!entry || typeof entry !== 'object' || Array.isArray(entry) ||
            !Number.isInteger(entry.slot) || entry.slot < 0 || entry.slot >= EXPECTED_RELEASE_SLOTS.length ||
            typeof entry.tarball !== 'string') {
          throw fail('PACK_INTEGRITY_MISMATCH', `Invalid or out-of-range retained entry in SHA256SUMS.json: ${String(entry?.slot)}`)
        }
        if (incomingSlots.has(entry.slot)) continue
        if (mergedPackages.has(entry.slot)) {
          throw fail('PACK_INTEGRITY_MISMATCH', `Duplicate retained slot ${entry.slot} in SHA256SUMS.json`)
        }
        const existingTarballPath = path.join(outDir, entry.tarball)
        const existingStat = assertSafeRetainedArchive(entry.slot, entry.tarball)
        if (!existingStat) {
          throw fail(
            'PACK_ARCHIVE_MISSING',
            `Retained archive ${entry.tarball} (slot ${entry.slot}) listed in SHA256SUMS.json is missing from ${outDir}`,
          )
        }
        // Recompute and verify actual on-disk digests for preserved slots
        // against pre-existing SHA256SUMS.json & DSH-COMPATIBILITY.json BEFORE
        // accepting them — NEVER silently re-hash damaged retained archives!
        const expectedSize = entry.bytes !== undefined ? entry.bytes : entry.size
        const existingBytes = fs.readFileSync(existingTarballPath)
        const actualSha256 = createHash('sha256').update(existingBytes).digest('hex')
        const actualSha512 = createHash('sha512').update(existingBytes).digest('hex')
        if (
          !Number.isSafeInteger(expectedSize) ||
          existingBytes.length !== expectedSize ||
          typeof entry.sha256 !== 'string' ||
          !SHA256_RE.test(entry.sha256) ||
          actualSha256 !== entry.sha256 ||
          (entry.sha512 !== undefined && (typeof entry.sha512 !== 'string' || !SHA512_RE.test(entry.sha512) || actualSha512 !== entry.sha512))
        ) {
          throw fail(
            'PACK_EXISTING_ARCHIVE_DIGEST_MISMATCH',
            `Existing archive ${entry.tarball} (slot ${entry.slot}) does not match SHA256SUMS.json (expected ${entry.sha256}, actual ${actualSha256})`,
          )
        }
        const verifiedEntry = {
          ...entry,
          bytes: existingBytes.length,
          sha256: actualSha256,
          sha512: actualSha512,
        }
        const preservedCompat = mergedCompat.get(entry.slot)
        if (preservedCompat) {
          const compatTarball = compatibilityTarballName(preservedCompat)
          if (compatTarball !== entry.tarball) {
            throw fail(
              'PACK_INTEGRITY_MISMATCH',
              `Retained DSH-COMPATIBILITY.json slot ${entry.slot} archive (${String(compatTarball)}) contradicts SHA256SUMS.json (${entry.tarball})`,
            )
          }
          assertCompatibilityReceiptConsistent(
            preservedCompat,
            { bytes: existingBytes.length, sha256: actualSha256, sha512: actualSha512 },
            verifiedEntry,
          )
        }
        mergedPackages.set(entry.slot, verifiedEntry)
        archivesByTarball.set(entry.tarball, {
          slot: entry.slot,
          tarball: entry.tarball,
          bytes: existingBytes.length,
          sha256: actualSha256,
          sha512: actualSha512,
          data: existingBytes,
        })
      }
    }

    // Partial-repack manifest parity guard: fail closed with PACK_MANIFEST_MISSING
    // if either aggregate manifest is missing or incomplete relative to preserved
    // unselected slots (in the other manifest OR on disk), guaranteeing
    // DSH-COMPATIBILITY.json and SHA256SUMS.json ALWAYS contain the EXACT SAME slot set!
    for (const slot of mergedPackages.keys()) {
      if (!mergedCompat.has(slot)) {
        throw fail(
          'PACK_MANIFEST_MISSING',
          compatSnap.kind === 'absent'
            ? `Cannot perform partial repack: DSH-COMPATIBILITY.json is missing while preserved slot ${slot} exists in SHA256SUMS.json`
            : `Cannot perform partial repack: DSH-COMPATIBILITY.json is missing preserved slot ${slot} present in SHA256SUMS.json`,
        )
      }
    }
    for (const slot of mergedCompat.keys()) {
      if (!mergedPackages.has(slot)) {
        throw fail(
          'PACK_MANIFEST_MISSING',
          sumsSnap.kind === 'absent'
            ? `Cannot perform partial repack: SHA256SUMS.json is missing while preserved slot ${slot} exists in DSH-COMPATIBILITY.json`
            : `Cannot perform partial repack: SHA256SUMS.json is missing preserved slot ${slot} present in DSH-COMPATIBILITY.json`,
        )
      }
    }
    if (compatSnap.kind === 'absent' || sumsSnap.kind === 'absent') {
      const tarballPrefix = typeof packageName === 'string' && packageName
        ? `${packageName.replace(/^@/, '').replace('/', '-')}-`
        : ''
      for (const entryName of fs.readdirSync(outDir)) {
        if (!entryName.endsWith('.tgz')) continue
        if (tarballPrefix && !normalizeNameKey(entryName).startsWith(normalizeNameKey(tarballPrefix))) continue
        if (!incomingTarballKeys.has(normalizeNameKey(entryName))) {
          throw fail(
            'PACK_MANIFEST_MISSING',
            `Cannot perform partial repack while ${compatSnap.kind === 'absent' ? 'DSH-COMPATIBILITY.json' : 'SHA256SUMS.json'} is missing and unselected archive ${entryName} exists in ${outDir}`,
          )
        }
      }
    }

    for (const { item, bytes, actualBytes, actualSha256, actualSha512 } of stagedPayloads) {
      mergedCompat.set(
        item.slot,
        stampCompatibilityReceipt(item.compatibility, {
          bytes: actualBytes,
          sha256: actualSha256,
          sha512: actualSha512,
        }),
      )
      mergedPackages.set(item.slot, {
        slot: item.slot,
        branch: item.branch,
        host: item.host,
        hosts: item.hosts,
        tag: item.tag,
        version: item.version,
        dshRange: item.dshRange,
        tarball: item.tarball,
        bytes: actualBytes,
        sha256: actualSha256,
        sha512: actualSha512,
      })
      archivesByTarball.set(item.tarball, {
        slot: item.slot,
        tarball: item.tarball,
        bytes: actualBytes,
        sha256: actualSha256,
        sha512: actualSha512,
        data: bytes,
      })
    }

    const finalCompat = [...mergedCompat.values()].sort((a, b) => a.slot - b.slot)
    const finalPackages = [...mergedPackages.values()].sort((a, b) => a.slot - b.slot)
    if (
      finalCompat.length !== finalPackages.length ||
      finalCompat.some((row, idx) => row.slot !== finalPackages[idx].slot)
    ) {
      throw fail('PACK_INTEGRITY_MISMATCH', 'Final DSH-COMPATIBILITY.json and SHA256SUMS.json slot sets differ')
    }
    const finalManifest = {
      schema: 1,
      package: packageName,
      generatedAt: new Date().toISOString(),
      updateRound,
      packages: finalPackages,
    }

    // Pre-commit validation: run the EXACT same full catalog & embedded .tgz
    // validation as readPublishedPack({ verify: true }) on BOTH incoming and
    // retained rows BEFORE creating any WAL/stage/backup or mutating outDir,
    // so publishPackArtifacts() can NEVER commit a pack its own reader rejects!
    validatePackCatalog({
      manifest: finalManifest,
      compatibility: finalCompat,
      archivesByTarball,
      caseInsensitive,
      lines,
      linesPath,
    })

    const compatBytes = Buffer.from(JSON.stringify(finalCompat, null, 2) + '\n', 'utf8')
    const sumsBytes = Buffer.from(JSON.stringify(finalManifest, null, 2) + '\n', 'utf8')

    // WAL Prepare Phase: stage ALL new artifacts & back up ALL pre-existing
    // regular files into durable fsynced directories, then atomically publish
    // .pack-tx.json (state: 'prepared') BEFORE modifying any published file.
    const txId = randomUUID()
    const stageDirName = PACK_STAGE_PREFIX + txId
    const backupDirName = PACK_BACKUP_PREFIX + txId
    const stageDirPath = path.join(outDir, stageDirName)
    const backupDirPath = path.join(outDir, backupDirName)
    const txPath = path.join(outDir, PACK_TX_FILE)

    const targetList = [
      ...stagedPayloads.map(({ item, bytes, actualBytes, actualSha256 }) => ({
        name: item.tarball,
        bytes,
        stagedBytes: actualBytes,
        stagedSha256: actualSha256,
      })),
      {
        name: 'DSH-COMPATIBILITY.json',
        bytes: compatBytes,
        stagedBytes: compatBytes.length,
        stagedSha256: createHash('sha256').update(compatBytes).digest('hex'),
      },
      {
        name: 'SHA256SUMS.json',
        bytes: sumsBytes,
        stagedBytes: sumsBytes.length,
        stagedSha256: createHash('sha256').update(sumsBytes).digest('hex'),
      },
    ]

    const stagingTxRecord = {
      schema: 1,
      txId,
      state: 'STAGING',
      stageDir: stageDirName,
      backupDir: backupDirName,
      targets: [],
    }
    let txRecord = null
    let stagingWalWritten = false
    try {
      // Publish initial STAGING WAL BEFORE creating stageDir/backupDir so a
      // crash at any point during directory creation/population is deterministically
      // tracked and cleaned up by recoverPackPublication().
      lease.check()
      writeTxJournal(outDir, stagingTxRecord)
      stagingWalWritten = true
      fs.mkdirSync(stageDirPath, { mode: 0o755 })
      if (process.platform !== 'win32') fs.chmodSync(stageDirPath, 0o755)
      fs.mkdirSync(backupDirPath, { mode: 0o755 })
      if (process.platform !== 'win32') fs.chmodSync(backupDirPath, 0o755)

      for (const target of targetList) {
        writeExclusiveFsynced(path.join(stageDirPath, target.name), target.bytes)
      }
      syncDirectory(stageDirPath)

      const backedUp = new Set()
      const txTargets = []
      for (const target of targetList) {
        const snap = snapshots.get(target.name)
        let prior
        if (snap.kind === 'absent') {
          prior = { kind: 'absent' }
        } else if (snap.kind === 'symlink') {
          prior = { kind: 'symlink', target: snap.target }
        } else {
          if (!backedUp.has(target.name)) {
            backupRegularFile(path.join(outDir, target.name), path.join(backupDirPath, target.name), snap.bytes, snap.mode)
            backedUp.add(target.name)
          }
          prior = {
            kind: 'file',
            sha256: snap.sha256,
            size: snap.size,
            bytes: snap.size,
            ...(typeof snap.mode === 'number' ? { mode: snap.mode } : {}),
          }
        }
        txTargets.push({
          name: target.name,
          stagedSha256: target.stagedSha256,
          stagedBytes: target.stagedBytes,
          prior,
        })
      }
      syncDirectory(backupDirPath)

      txRecord = {
        schema: 1,
        txId,
        state: 'prepared',
        stageDir: stageDirName,
        backupDir: backupDirName,
        targets: txTargets,
      }
      lease.check()
      writeTxJournal(outDir, txRecord)
    } catch (prepareErr) {
      // Nothing in outDir's published targets was modified; remove stageDir &
      // backupDir + syncDirectory(outDir) FIRST, and ONLY unlink .pack-tx.json
      // after both directories are gone so interrupted cleanup stays tracked.
      let dirsCleared = true
      try { fs.rmSync(stageDirPath, { recursive: true, force: true }) } catch { dirsCleared = false }
      try { fs.rmSync(backupDirPath, { recursive: true, force: true }) } catch { dirsCleared = false }
      if (dirsCleared && stagingWalWritten) {
        try {
          syncDirectory(outDir)
          fs.rmSync(txPath, { force: true })
          syncDirectory(outDir)
        } catch {}
      }
      throw prepareErr
    }

    // WAL Apply Phase:
    //   0. Atomically open an ODD seqlock epoch in .pack-tx.epoch BEFORE any
    //      target rename so lock-free read-only readers detect concurrent ABA
    //      publications deterministically.
    //   1. Pure atomic renames from .pack-stage-<txId>/ into outDir.
    //   2. Persist state: 'COMMITTED' WAL via writeTxJournal + syncDirectory(outDir).
    //      If writing COMMITTED WAL fails (EIO/ENOSPC), DO NOT remove backupDir/stageDir
    //      and DO NOT swallow the error — fail closed.
    //   3. ONLY AFTER COMMITTED WAL is durably persisted: remove backupDir and stageDir
    //      + syncDirectory(outDir), then unlink .pack-tx.json + syncDirectory(outDir).
    //   4. Atomically close the seqlock epoch to EVEN (odd + 1) BEFORE releasing lock.
    const prevEpoch = readPackEpoch(outDir)
    const prevEven = prevEpoch.exists
      ? (prevEpoch.seq % 2 === 0 ? prevEpoch.seq : prevEpoch.seq + 1)
      : 0
    const oddEpochSeq = prevEven + 1
    let epochOpened = false
    let commitFinalized = false
    lease.check()
    try {
      writePackEpoch(outDir, {
        seq: oddEpochSeq,
        txId,
        onRenamed: () => { epochOpened = true },
      })
      for (const target of targetList) {
        if (target.name === 'DSH-COMPATIBILITY.json') lease.check()
        atomicRename(path.join(stageDirPath, target.name), path.join(outDir, target.name))
      }
      commitFinalized = true
      const committedRecord = { ...txRecord, state: 'COMMITTED' }
      writeTxJournal(outDir, committedRecord)
      cleanupFinalizedWal(outDir, committedRecord)
      writePackEpoch(outDir, { seq: oddEpochSeq + 1, txId })
    } catch (err) {
      if (commitFinalized) {
        throw err
      }
      const rollbackErrors = rollbackPreparedTransaction(outDir, txRecord)
      if (epochOpened && rollbackErrors.length === 0) {
        try {
          advancePackEpochToEven(outDir, txId)
        } catch (epochErr) {
          rollbackErrors.push(epochErr)
        }
      }
      if (rollbackErrors.length && err && typeof err === 'object') {
        err.rollbackErrors = rollbackErrors
      }
      throw err
    }

    return {
      manifestPath: sumsPath,
      compatibilityPath: compatPath,
      manifest: finalManifest,
      compatibility: finalCompat,
    }
  })
}

export function readUnitFlowCoreNodeRange(packageRoot = PACKAGE_ROOT) {
  const localCorePkg = path.join(packageRoot, 'node_modules', 'unitflow-core', 'package.json')
  const corePkgPath = fs.existsSync(localCorePkg)
    ? localCorePkg
    : fileURLToPath(import.meta.resolve('unitflow-core/package.json'))
  const corePkg = JSON.parse(fs.readFileSync(corePkgPath, 'utf8'))
  const range = corePkg.engines?.node
  if (!range || typeof range !== 'string') {
    throw fail('CORE_NODE_ENGINE_MISSING', `${corePkgPath} is missing engines.node`)
  }
  return range
}

export function assertNodeRangeCompatibleWithCore(lineNodeRange, coreNodeRange, slotLabel = '') {
  if (!coreNodeRange || typeof coreNodeRange !== 'string') {
    throw fail('CORE_NODE_ENGINE_MISSING', 'unitflow-core/package.json is missing engines.node')
  }
  if (!semver.validRange(lineNodeRange)) {
    throw fail('INVALID_LINE_NODE_RANGE', `${slotLabel ? `${slotLabel}: ` : ''}invalid semver range "${lineNodeRange}"`)
  }
  if (!semver.validRange(coreNodeRange)) {
    throw fail('INVALID_CORE_NODE_RANGE', `unitflow-core engines.node "${coreNodeRange}" is not a valid semver range`)
  }
  if (!semver.subset(lineNodeRange, coreNodeRange)) {
    throw fail(
      'CORE_NODE_ENGINE_INCOMPATIBLE',
      `${slotLabel ? `${slotLabel}: ` : ''}slot nodeRange "${lineNodeRange}" is not satisfied by unitflow-core engines.node "${coreNodeRange}"`,
    )
  }
}

function hashFile(file, algorithm = 'sha256') {
  const hash = createHash(algorithm)
  hash.update(fs.readFileSync(file))
  return hash.digest('hex')
}

function assertCompleteReleaseMatrix(lines, context = 'compat/lines.json') {
  if (!Array.isArray(lines)) {
    throw fail('INVALID_LINES_MANIFEST', `${context} must be an array`)
  }
  const seen = new Set()
  for (const line of lines) {
    if (!Number.isInteger(line?.slot) || line.slot < 0 || line.slot >= EXPECTED_RELEASE_SLOTS.length) {
      throw fail('INVALID_LINE_SLOT', String(line?.slot))
    }
    if (seen.has(line.slot)) throw fail('DUPLICATE_LINE_SLOT', String(line.slot))
    seen.add(line.slot)
  }
  const missing = EXPECTED_RELEASE_SLOTS.filter(slot => !seen.has(slot))
  if (lines.length !== EXPECTED_RELEASE_SLOTS.length || missing.length > 0) {
    throw fail(
      'INCOMPLETE_LINES_MATRIX',
      `${context} must declare all ${EXPECTED_RELEASE_SLOTS.length} release slots (0..9); missing: ${missing.join(', ') || 'none'} (found ${lines.length})`,
    )
  }
}

export function loadLines(linesPath = DEFAULT_LINES_PATH) {
  const raw = JSON.parse(fs.readFileSync(linesPath, 'utf8'))
  if (!Array.isArray(raw) || raw.length === 0) {
    throw fail('INVALID_LINES_MANIFEST', 'compat/lines.json must be a non-empty array')
  }
  const seenSlots = new Set()
  const seenHosts = new Set()
  for (const line of raw) {
    if (!Number.isInteger(line.slot) || line.slot < 0 || line.slot >= EXPECTED_RELEASE_SLOTS.length) {
      throw fail('INVALID_LINE_SLOT', String(line.slot))
    }
    if (seenSlots.has(line.slot)) throw fail('DUPLICATE_LINE_SLOT', String(line.slot))
    seenSlots.add(line.slot)
    if (!line.branch || !line.host || !line.tag || !Array.isArray(line.hosts) || !line.hosts.length) {
      throw fail('INVALID_LINE_METADATA', `slot ${line.slot}`)
    }
    const expectedRange = line.hosts.join(' || ')
    if (line.dshRange !== expectedRange) {
      throw fail('INVALID_LINE_DSH_RANGE', `slot ${line.slot}: expected "${expectedRange}", got "${line.dshRange}"`)
    }
    if (!line.nodeRange || typeof line.nodeRange !== 'string') {
      throw fail('INVALID_LINE_NODE_RANGE', `slot ${line.slot}`)
    }
    if (!line.cordisVersion || !line.schemasteryVersion || !line.accountPackage) {
      throw fail('INVALID_LINE_PEERS', `slot ${line.slot}`)
    }
    if (![1, 2, 3].includes(line.toolEra)) throw fail('INVALID_LINE_TOOL_ERA', `slot ${line.slot}`)
    if (!['resource', 'lookup'].includes(line.rpcMode)) throw fail('INVALID_LINE_RPC_MODE', `slot ${line.slot}`)
    if (!Array.isArray(line.clientInject) || !line.clientInject.length) {
      throw fail('INVALID_LINE_CLIENT_INJECT', `slot ${line.slot}`)
    }
    if (!line.hostPatches || typeof line.hostPatches !== 'object') {
      throw fail('INVALID_LINE_HOST_PATCHES', `slot ${line.slot}`)
    }
    for (const host of line.hosts) {
      if (seenHosts.has(host)) throw fail('DUPLICATE_LINE_HOST', host)
      seenHosts.add(host)
      if (!Array.isArray(line.hostPatches[host]) || !line.hostPatches[host].length) {
        throw fail('MISSING_HOST_PATCH_ENTRY', `slot ${line.slot}: ${host}`)
      }
    }
  }
  assertCompleteReleaseMatrix(raw, linesPath)
  return raw
}

export function resolveSelectedLines(lines, { slots = [], hosts = [], all = false } = {}) {
  if (all) {
    assertCompleteReleaseMatrix(lines, '--all release matrix')
    return [...lines].sort((a, b) => a.slot - b.slot)
  }
  const selected = new Map()
  for (const slot of slots) {
    const match = lines.find(line => line.slot === slot)
    if (!match) throw fail('UNKNOWN_LINE_SLOT', String(slot))
    selected.set(match.slot, match)
  }
  for (const host of hosts) {
    const match = lines.find(line => line.host === host || line.hosts.includes(host))
    if (!match) throw fail('UNKNOWN_LINE_HOST', host)
    selected.set(match.slot, match)
  }
  if (selected.size === 0) {
    throw fail('NO_LINE_SELECTED', 'Specify --slot <0..9>, --host <dshVersion>, or --all')
  }
  return [...selected.values()].sort((a, b) => a.slot - b.slot)
}

export function deriveSlotVersion(basePackageVersion, slot, { baseVersion, updateRound = 1, channel = 'rc' } = {}) {
  if (!Number.isInteger(updateRound) || updateRound < 0) {
    throw fail('INVALID_UPDATE_ROUND', String(updateRound))
  }
  if (channel !== 'rc' && channel !== 'release') {
    throw fail('INVALID_CHANNEL', String(channel))
  }
  const base = (baseVersion ?? String(basePackageVersion)).replace(/-(?:rc|release)\.?\d+$/, '')
  return `${base}-${channel}${updateRound * 10 + slot}`
}

export function stampPackageManifest(basePkg, line, { baseVersion, updateRound = 1, channel = 'rc', coreNodeRange = readUnitFlowCoreNodeRange() } = {}) {
  const pkg = structuredClone(basePkg)
  pkg.version = deriveSlotVersion(basePkg.version, line.slot, { baseVersion, updateRound, channel })
  assertNodeRangeCompatibleWithCore(line.nodeRange, coreNodeRange, `slot ${line.slot}`)
  pkg.engines = { ...(pkg.engines ?? {}), node: line.nodeRange, dsh: line.dshRange }
  pkg.publishConfig = { ...(pkg.publishConfig ?? {}), tag: line.tag }

  const removed = new Set(line.removedPeers ?? [])
  const peers = {}
  for (const [name, value] of Object.entries(basePkg.peerDependencies ?? {})) {
    if (removed.has(name)) continue
    if (name === '@deepseek-ai/cordis') peers[name] = line.cordisVersion
    else if (name === '@deepseek-ai/schemastery') peers[name] = line.schemasteryVersion
    else if (name === '@deepseek-ai/dsh' || name.startsWith('@deepseek-ai/dsh-')) peers[name] = line.dshRange
    else peers[name] = value
  }
  for (const [name, value] of Object.entries(line.addedPeers ?? {})) {
    peers[name] = value
  }
  for (const [name, value] of Object.entries(line.peerOverrides ?? {})) {
    peers[name] = value
  }
  pkg.peerDependencies = peers

  const optionalPeers = { ...pkg.peerDependenciesMeta, ...line.peerDependenciesMeta }
  if (Object.keys(optionalPeers).length > 0) {
    pkg.peerDependenciesMeta = Object.fromEntries(Object.entries(optionalPeers).filter(([name]) => name in peers))
  } else {
    delete pkg.peerDependenciesMeta
  }

  if (pkg.devDependencies && typeof pkg.devDependencies === 'object') {
    for (const name of Object.keys(pkg.devDependencies)) {
      if (name === '@deepseek-ai/dsh' || name.startsWith('@deepseek-ai/dsh-')) {
        pkg.devDependencies[name] = line.host
      }
    }
  }

  pkg.dsh = {
    ...(pkg.dsh ?? {}),
    client: {
      ...(pkg.dsh?.client ?? { platform: 'web' }),
      inject: [...line.clientInject],
    },
  }

  // Verify stamped invariants immediately.
  if (pkg.engines.node !== line.nodeRange) throw fail('STAMP_NODE_ENGINE_MISMATCH', `slot ${line.slot}`)
  if (pkg.engines.dsh !== line.dshRange) throw fail('STAMP_ENGINES_MISMATCH', `slot ${line.slot}`)
  if (pkg.peerDependencies['@deepseek-ai/cordis'] !== line.cordisVersion) throw fail('STAMP_CORDIS_MISMATCH', `slot ${line.slot}`)
  if (pkg.peerDependencies['@deepseek-ai/schemastery'] !== line.schemasteryVersion) throw fail('STAMP_SCHEMASTERY_MISMATCH', `slot ${line.slot}`)
  if (!Object.hasOwn(pkg.peerDependencies, line.accountPackage)) throw fail('STAMP_ACCOUNT_PEER_MISSING', `slot ${line.slot}`)
  for (const removedName of removed) {
    if (Object.hasOwn(pkg.peerDependencies, removedName)) throw fail('STAMP_REMOVED_PEER_PRESENT', `${removedName} in slot ${line.slot}`)
  }
  if (Object.hasOwn(pkg.peerDependencies, 'dsh-better-task-grapth')) {
    throw fail('STAMP_LEGACY_PEER_PRESENT', `dsh-better-task-grapth in slot ${line.slot}`)
  }
  return pkg
}

export function buildCompatibilityManifest(stampedPkg, line, { updateRound = 0 } = {}) {
  return {
    schema: 1,
    os: [...stampedPkg.os],
    platform: { sandboxOrder: structuredClone(sandboxTiers), inspectHostFirst: true, failClosed: true,
      lease: { linux: 'flock/wx', darwin: 'flock/wx', win32: 'LockFileEx/wx' }, storageKeys: 'posix' },
    package: stampedPkg.name,
    version: stampedPkg.version,
    unitflowCore: stampedPkg.dependencies?.['unitflow-core'] ?? null,
    slot: line.slot,
    branch: line.branch,
    host: line.host,
    hosts: [...line.hosts],
    dshRange: line.dshRange,
    nodeRange: line.nodeRange,
    channel: line.tag,
    updateRound,
    cordisVersion: line.cordisVersion,
    schemasteryVersion: line.schemasteryVersion,
    toolEra: line.toolEra,
    rpcMode: line.rpcMode,
    accountPackage: line.accountPackage,
    clientInject: [...line.clientInject],
    hostPatches: structuredClone(line.hostPatches),
    ...(line.hostToolEras ? { hostToolEras: structuredClone(line.hostToolEras) } : {}),
    ...(line.hostToolAliases ? { hostToolAliases: structuredClone(line.hostToolAliases) } : {}),
    ...(line.hostSpecificPeers ? { hostSpecificPeers: structuredClone(line.hostSpecificPeers) } : {}),
    ...(line.sessionStorePackage ? { sessionStorePackage: line.sessionStorePackage } : {}),
    ...(line.hostPreparation ? { hostPreparation: structuredClone(line.hostPreparation) } : {}),
  }
}

function findProjectRun(startDir = PACKAGE_ROOT) {
  let current = path.resolve(startDir)
  for (let depth = 0; depth < 6; depth++) {
    const candidate = path.join(current, 'project-run')
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return candidate
    const parent = path.dirname(current)
    if (parent === current) break
    current = parent
  }
  return null
}

function runTool(tool, args, { cwd, packageRoot = PACKAGE_ROOT } = {}) {
  const projectRun = findProjectRun(packageRoot)
  const useBash = projectRun && process.platform === 'win32'
  const command = useBash ? 'bash' : projectRun ?? tool
  const fullArgs = useBash ? [projectRun, tool, ...args] : projectRun ? [tool, ...args] : args
  if (process.platform !== 'win32') {
    // Run external tools (npm pack, build-client.mjs) under child umask 022
    // without mutating this Node process's process.umask(), so restrictive
    // caller umasks like 0400 or 0577 never break npm temp/tarball creation.
    return execFileSync('/bin/sh', ['-c', 'umask 022 && exec "$@"', '_', command, ...fullArgs], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
  }
  if (process.platform === 'win32' && !projectRun && tool === 'npm') {
    const npmCli = process.env.npm_execpath ?? path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js')
    return execFileSync(process.execPath, [npmCli, ...args], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
  }
  return execFileSync(command, fullArgs, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
}

function copyFileReadable(src, dest) {
  fs.copyFileSync(src, dest)
  if (process.platform !== 'win32') {
    fs.chmodSync(dest, 0o644)
  }
}

function writeReadableUtf8(filePath, text) {
  writeFileAtomic(path.dirname(filePath), path.basename(filePath), Buffer.from(text, 'utf8'))
}

function copyFilteredDir(src, dest) {
  ensureDirWithMode(dest, 0o755)
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (['node_modules', '.git', 'dist'].includes(entry.name)) continue
    const from = path.join(src, entry.name)
    const to = path.join(dest, entry.name)
    if (entry.isDirectory()) copyFilteredDir(from, to)
    else if (entry.isFile()) copyFileReadable(from, to)
  }
}

function stagePackageFiles(packageRoot, stageDir, basePkg) {
  const rootEntries = fs.readdirSync(packageRoot, { withFileTypes: true })
  const patterns = new Set([...(basePkg.files ?? []), 'package.json', 'LICENSE', 'README.md'])
  for (const pattern of patterns) {
    if (pattern.startsWith('*.')) {
      const ext = pattern.slice(1)
      for (const entry of rootEntries) {
        if (entry.isFile() && entry.name.endsWith(ext)) {
          copyFileReadable(path.join(packageRoot, entry.name), path.join(stageDir, entry.name))
        }
      }
      continue
    }
    const full = path.join(packageRoot, pattern)
    if (!fs.existsSync(full)) continue
    const stat = fs.lstatSync(full)
    if (stat.isDirectory()) copyFilteredDir(full, path.join(stageDir, pattern))
    else if (stat.isFile()) {
      ensureDirWithMode(path.dirname(path.join(stageDir, pattern)), 0o755)
      copyFileReadable(full, path.join(stageDir, pattern))
    }
  }
}

export function readClientRpcMode(clientSource) {
  if (typeof clientSource !== 'string') return null
  const match = /^\s*const\s+__UNITFLOW_RPC_MODE__\s*=\s*("(?:resource|lookup)")\s*;/m.exec(clientSource)
  return match ? JSON.parse(match[1]) : null
}

export function assertClientRpcMode(clientPath, expectedRpcMode, slotLabel = '') {
  if (!fs.existsSync(clientPath)) {
    throw fail('CLIENT_BUNDLE_MISSING', `${slotLabel ? `${slotLabel}: ` : ''}${clientPath}`)
  }
  const source = fs.readFileSync(clientPath, 'utf8')
  const actualRpcMode = readClientRpcMode(source)
  if (actualRpcMode !== expectedRpcMode) {
    throw fail(
      'CLIENT_RPC_MODE_MISMATCH',
      `${slotLabel ? `${slotLabel}: ` : ''}client.js has __UNITFLOW_RPC_MODE__=${JSON.stringify(actualRpcMode)}, expected ${JSON.stringify(expectedRpcMode)} (omit --skip-client-build or prebuild client.js with --rpc-mode ${expectedRpcMode})`,
    )
  }
}

function hasShebangHeader(filePath) {
  const fd = fs.openSync(filePath, 'r')
  try {
    const buf = Buffer.alloc(2)
    const n = fs.readSync(fd, buf, 0, 2, 0)
    return n === 2 && buf[0] === 0x23 && buf[1] === 0x21
  } finally {
    fs.closeSync(fd)
  }
}

function collectDeclaredBinPaths(stampedPkg) {
  const bins = new Set()
  const addBin = raw => {
    if (typeof raw !== 'string' || !raw) return
    const rel = path.posix.normalize(raw.replace(/^\.\//, ''))
    if (rel && rel !== '.' && !rel.startsWith('../')) bins.add(rel)
  }
  if (typeof stampedPkg?.bin === 'string') {
    addBin(stampedPkg.bin)
  } else if (stampedPkg?.bin && typeof stampedPkg.bin === 'object') {
    for (const target of Object.values(stampedPkg.bin)) addBin(target)
  }
  return bins
}

function normalizeStagedTreePermissions(stageDir, stampedPkg) {
  if (process.platform === 'win32') return
  const binPaths = collectDeclaredBinPaths(stampedPkg)
  const walk = (dir, relPrefix) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const fullPath = path.join(dir, entry.name)
      const relPosix = relPrefix ? `${relPrefix}/${entry.name}` : entry.name
      if (entry.isDirectory()) {
        fs.chmodSync(fullPath, 0o755)
        walk(fullPath, relPosix)
      } else if (entry.isFile()) {
        fs.chmodSync(fullPath, 0o644)
        const isGeneratedManifest = relPosix === 'client.js' || relPosix === 'package.json' || relPosix === 'DSH-COMPATIBILITY.json'
        const isExecutable = !isGeneratedManifest && (binPaths.has(relPosix) || hasShebangHeader(fullPath))
        fs.chmodSync(fullPath, isExecutable ? 0o755 : 0o644)
      }
    }
  }
  walk(stageDir, '')
}

function packSingleSlot({ packageRoot, basePkg, line, stampedPkg, compatManifest, expectedTarball, packTempDir, skipClientBuild }) {
  const stageDir = mkdtempWithMode(path.join(os.tmpdir(), `dsh-unitflow-pack-slot${line.slot}-`), 0o700)
  try {
    stagePackageFiles(packageRoot, stageDir, basePkg)
    const stagedClientPath = path.join(stageDir, 'client.js')
    if (!skipClientBuild) {
      runTool('node', ['scripts/build-client.mjs', '--rpc-mode', line.rpcMode, '--out', stagedClientPath], {
        cwd: packageRoot,
        packageRoot,
      })
      if (process.platform !== 'win32') fs.chmodSync(stagedClientPath, 0o644)
    }
    assertClientRpcMode(stagedClientPath, line.rpcMode, `slot ${line.slot}`)
    const stagedPkgPath = path.join(stageDir, 'package.json')
    const stagedCompatPath = path.join(stageDir, 'DSH-COMPATIBILITY.json')
    writeReadableUtf8(stagedPkgPath, JSON.stringify(stampedPkg, null, 2) + '\n')
    writeReadableUtf8(stagedCompatPath, JSON.stringify(compatManifest, null, 2) + '\n')
    // Deterministically normalize EVERY staged directory (0o755) and file
    // (0o755 for declared bin / shebang executables, 0o644 for all regular &
    // generated files) BEFORE running npm pack so archive SHA-256 is 100%
    // independent of caller umask (0o077 vs 0o022) and checkout file modes!
    normalizeStagedTreePermissions(stageDir, stampedPkg)
    const stdout = runTool('npm', ['pack', '--ignore-scripts', '--pack-destination', packTempDir], { cwd: stageDir, packageRoot })
    const tarballName = stdout.trim().split(/\r?\n/).filter(Boolean).at(-1) || expectedTarball
    const stagedTarballPath = path.join(packTempDir, tarballName)
    if (!fs.existsSync(stagedTarballPath)) {
      throw fail('PACK_TARBALL_MISSING', stagedTarballPath)
    }
    if (process.platform !== 'win32') fs.chmodSync(stagedTarballPath, 0o644)
    const stat = fs.statSync(stagedTarballPath)
    const sha256 = hashFile(stagedTarballPath, 'sha256')
    const sha512 = hashFile(stagedTarballPath, 'sha512')
    return {
      tarballName,
      stagedTarballPath,
      bytes: stat.size,
      sha256,
      sha512,
    }
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true })
  }
}

export function packLines({
  packageRoot = PACKAGE_ROOT,
  linesPath = path.join(packageRoot, 'compat', 'lines.json'),
  outDir,
  slots = [],
  hosts = [],
  all = false,
  dryRun = false,
  check = false,
  skipClientBuild = false,
  baseVersion,
  updateRound,
  round,
  channel = 'rc',
  coreNodeRange = null,
  lockTimeoutMs = 30000,
} = {}) {
  if (updateRound !== undefined && round !== undefined && updateRound !== round) {
    throw fail('INVALID_UPDATE_ROUND', `Conflicting updateRound (${updateRound}) and round (${round})`)
  }
  const resolvedUpdateRound = updateRound !== undefined ? updateRound : (round !== undefined ? round : 1)
  const resolvedOutDir = outDir ?? path.join(packageRoot, 'dist', 'lines')
  const lines = loadLines(linesPath)
  const selected = resolveSelectedLines(lines, { slots, hosts, all })
  const basePkg = JSON.parse(fs.readFileSync(path.join(packageRoot, 'package.json'), 'utf8'))
  if (JSON.stringify(basePkg.os) !== JSON.stringify(['linux', 'win32', 'darwin']) ||
      !basePkg.files?.includes('platform')) {
    throw fail('PLATFORM_PACKAGE_INCOMPLETE', 'Expected multi-OS manifest and platform barrel')
  }
  const resolvedCoreNodeRange = coreNodeRange ?? readUnitFlowCoreNodeRange(packageRoot)

  const clientPath = path.join(packageRoot, 'client.js')
  let clientBuildStatus = 'skipped'
  if (!dryRun && !check && !skipClientBuild) {
    const tmpClient = path.join(packageRoot, `.client.js.${randomUUID()}.tmp`)
    try {
      runTool('node', ['scripts/build-client.mjs', '--rpc-mode', 'resource', '--out', tmpClient], { cwd: packageRoot, packageRoot })
      if (process.platform !== 'win32') fs.chmodSync(tmpClient, 0o644)
      atomicRename(tmpClient, clientPath)
    } finally {
      fs.rmSync(tmpClient, { force: true })
    }
    clientBuildStatus = 'built'
  } else if (check && !skipClientBuild) {
    if (!fs.existsSync(clientPath)) {
      throw fail('CLIENT_BUNDLE_MISSING', clientPath)
    }
    runTool('node', ['scripts/build-client.mjs', '--check'], { cwd: packageRoot, packageRoot })
    clientBuildStatus = 'verified'
  } else if (skipClientBuild) {
    for (const line of selected) {
      assertClientRpcMode(clientPath, line.rpcMode, `slot ${line.slot}`)
    }
    clientBuildStatus = 'present'
  } else if (fs.existsSync(clientPath)) {
    clientBuildStatus = 'present'
  }

  const planned = selected.map(line => {
    const stampedPkg = stampPackageManifest(basePkg, line, { baseVersion, updateRound: resolvedUpdateRound, channel, coreNodeRange: resolvedCoreNodeRange })
    const compatManifest = buildCompatibilityManifest(stampedPkg, line, { updateRound: resolvedUpdateRound })
    const expectedTarball = `${stampedPkg.name}-${stampedPkg.version}.tgz`
    return { line, stampedPkg, compatManifest, expectedTarball }
  })

  const results = []
  const stagedItems = []
  const packTempDir = (!dryRun || check)
    ? mkdtempWithMode(path.join(os.tmpdir(), 'dsh-unitflow-pack-out-'), 0o700)
    : null

  let manifestPath = null
  let compatibilityPath = null
  try {
    if (dryRun && !check) {
      for (const { line, stampedPkg, compatManifest, expectedTarball } of planned) {
        results.push({
          slot: line.slot,
          branch: line.branch,
          host: line.host,
          hosts: [...line.hosts],
          tag: line.tag,
          version: stampedPkg.version,
          dshRange: stampedPkg.engines.dsh,
          nodeRange: stampedPkg.engines.node,
          cordisVersion: stampedPkg.peerDependencies['@deepseek-ai/cordis'],
          schemasteryVersion: stampedPkg.peerDependencies['@deepseek-ai/schemastery'],
          accountPackage: line.accountPackage,
          toolEra: line.toolEra,
          rpcMode: line.rpcMode,
          peerCount: Object.keys(stampedPkg.peerDependencies).length,
          clientInject: stampedPkg.dsh.client.inject,
          tarball: expectedTarball,
          compatibility: compatManifest,
          packed: false,
        })
      }
    } else if (check) {
      // Strictly verify the published pack directory unconditionally:
      // 1. Missing outDir or missing/tampered manifests fail closed (PACK_MANIFEST_MISSING / PACK_INTEGRITY_MISMATCH).
      // 2. EVERY requested slot (all 0..9 for --all, or exact --slots/--host) must be present in BOTH manifests.
      // 3. EVERY requested slot's published version & tarball must match the exact requested round.
      // 4. EVERY requested slot's published archive SHA-256/SHA-512/bytes must match a freshly built slot archive!
      const verified = readPublishedPack(resolvedOutDir, { lockTimeoutMs, verify: true, lines })
      manifestPath = verified.manifestPath
      compatibilityPath = verified.compatibilityPath

      const compatBySlot = new Map(verified.compatibility.map(row => [row.slot, row]))
      const manifestBySlot = new Map(verified.manifest.packages.map(entry => [entry.slot, entry]))
      for (const { line, stampedPkg, expectedTarball } of planned) {
        const pubCompat = compatBySlot.get(line.slot)
        const pubEntry = manifestBySlot.get(line.slot)
        if (!pubCompat || !pubEntry) {
          throw fail(
            'PACK_INTEGRITY_MISMATCH',
            `Published pack in ${resolvedOutDir} is missing requested slot ${line.slot}`,
          )
        }
        if (pubCompat.version !== stampedPkg.version || pubEntry.version !== stampedPkg.version) {
          throw fail(
            'PACK_INTEGRITY_MISMATCH',
            `Published slot ${line.slot} version (${String(pubCompat.version)}) does not match expected ${stampedPkg.version} (updateRound ${resolvedUpdateRound})`,
          )
        }
        if (pubEntry.tarball !== expectedTarball || !verified.archives[expectedTarball]) {
          throw fail(
            'PACK_INTEGRITY_MISMATCH',
            `Published slot ${line.slot} archive (${String(pubEntry.tarball)}) does not match expected ${expectedTarball}`,
          )
        }
      }

      for (const { line, stampedPkg, compatManifest, expectedTarball } of planned) {
        const fresh = packSingleSlot({
          packageRoot,
          basePkg,
          line,
          stampedPkg,
          compatManifest,
          expectedTarball,
          packTempDir,
          skipClientBuild,
        })
        const pubArchive = verified.archives[expectedTarball]
        if (
          fresh.tarballName !== expectedTarball ||
          pubArchive.bytes !== fresh.bytes ||
          pubArchive.sha256 !== fresh.sha256 ||
          pubArchive.sha512 !== fresh.sha512
        ) {
          throw fail(
            'PACK_INTEGRITY_MISMATCH',
            `Published archive ${expectedTarball} (slot ${line.slot}) digest (${pubArchive.sha256}, ${pubArchive.bytes}B) does not match freshly built slot archive (${fresh.sha256}, ${fresh.bytes}B)`,
          )
        }
        results.push({
          slot: line.slot,
          branch: line.branch,
          host: line.host,
          hosts: [...line.hosts],
          tag: line.tag,
          version: stampedPkg.version,
          dshRange: stampedPkg.engines.dsh,
          nodeRange: stampedPkg.engines.node,
          cordisVersion: stampedPkg.peerDependencies['@deepseek-ai/cordis'],
          schemasteryVersion: stampedPkg.peerDependencies['@deepseek-ai/schemastery'],
          accountPackage: line.accountPackage,
          toolEra: line.toolEra,
          rpcMode: line.rpcMode,
          peerCount: Object.keys(stampedPkg.peerDependencies).length,
          clientInject: stampedPkg.dsh.client.inject,
          tarball: expectedTarball,
          path: path.join(resolvedOutDir, expectedTarball),
          bytes: pubArchive.bytes,
          sha256: pubArchive.sha256,
          sha512: pubArchive.sha512,
          compatibility: compatManifest,
          packed: false,
          verified: true,
        })
      }
    } else {
      for (const { line, stampedPkg, compatManifest, expectedTarball } of planned) {
        const built = packSingleSlot({
          packageRoot,
          basePkg,
          line,
          stampedPkg,
          compatManifest,
          expectedTarball,
          packTempDir,
          skipClientBuild,
        })
        const publishedTarballPath = path.join(resolvedOutDir, built.tarballName)
        stagedItems.push({
          slot: line.slot,
          branch: line.branch,
          host: line.host,
          hosts: [...line.hosts],
          tag: line.tag,
          version: stampedPkg.version,
          dshRange: stampedPkg.engines.dsh,
          nodeRange: stampedPkg.engines.node,
          rpcMode: line.rpcMode,
          tarball: built.tarballName,
          stagedTarballPath: built.stagedTarballPath,
          bytes: built.bytes,
          sha256: built.sha256,
          sha512: built.sha512,
          compatibility: compatManifest,
        })
        results.push({
          slot: line.slot,
          branch: line.branch,
          host: line.host,
          hosts: [...line.hosts],
          tag: line.tag,
          version: stampedPkg.version,
          dshRange: stampedPkg.engines.dsh,
          nodeRange: stampedPkg.engines.node,
          rpcMode: line.rpcMode,
          tarball: built.tarballName,
          path: publishedTarballPath,
          bytes: built.bytes,
          sha256: built.sha256,
          sha512: built.sha512,
          packed: true,
        })
      }

      const published = publishPackArtifacts(resolvedOutDir, {
        packageName: basePkg.name,
        updateRound: resolvedUpdateRound,
        stagedItems,
        lockTimeoutMs,
        lines,
      })
      manifestPath = published.manifestPath
      compatibilityPath = published.compatibilityPath
    }
  } finally {
    if (packTempDir) fs.rmSync(packTempDir, { recursive: true, force: true })
  }

  return {
    ok: true,
    mode: check ? 'check' : dryRun ? 'dry-run' : 'pack',
    package: basePkg.name,
    outDir: resolvedOutDir,
    clientBuildStatus,
    manifestPath,
    compatibilityPath,
    count: results.length,
    lines: results,
  }
}

function usage() {
  return [
    'Usage: node scripts/pack-line.mjs [options]',
    '',
    'Pack dsh-unitflow across any or all of the 10 DSH compatibility lines.',
    '',
    'Options:',
    '  --slot, --slots <0..9> Pack specific slot(s); repeatable or comma-separated',
    '  --host <dshVersion>    Pack line covering the given DSH version; repeatable',
    '  --all                  Pack all 10 compatibility lines (slots 0..9)',
    '  --out <dir>            Output directory for tarballs, DSH-COMPATIBILITY.json & SHA256SUMS.json (default: dist/lines/)',
    '  --base-version <ver>   Override base semver before -(rc|release)<rev><slot> stamping',
    '  --update-round <n>     Hotfix revision number (default: 1 -> rc10..rc19)',
    '  --channel <rc|release> Release channel suffix (default: rc)',
    '  --skip-client-build    Skip running scripts/build-client.mjs',
    '  --dry-run              Validate lines and manifest stamping without running npm pack',
    '  --check                Verify lines, stamped manifests, and client bundle freshness',
    '  --json                 Emit JSON report',
    '  --help                 Show this help message',
  ].join('\n')
}

function parseArgs(argv) {
  const opts = {
    slots: [],
    hosts: [],
    all: false,
    outDir: DEFAULT_OUT_DIR,
    baseVersion: undefined,
    updateRound: 1,
    channel: 'rc',
    skipClientBuild: false,
    dryRun: false,
    check: false,
    json: false,
    help: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--help' || arg === '-h') opts.help = true
    else if (arg === '--all') opts.all = true
    else if (arg === '--dry-run') opts.dryRun = true
    else if (arg === '--check') opts.check = true
    else if (arg === '--skip-client-build') opts.skipClientBuild = true
    else if (arg === '--json') opts.json = true
    else if (arg === '--slot' || arg.startsWith('--slot=') || arg === '--slots' || arg.startsWith('--slots=')) {
      const raw = (arg === '--slot' || arg === '--slots') ? argv[++i] : arg.slice(arg.indexOf('=') + 1)
      const pieces = String(raw ?? '').split(',').filter(Boolean)
      if (!pieces.length) throw fail('INVALID_SLOT_ARGUMENT', String(raw ?? ''))
      for (const piece of pieces) {
        const parsed = Number(piece)
        if (!Number.isInteger(parsed)) throw fail('INVALID_SLOT_ARGUMENT', piece)
        opts.slots.push(parsed)
      }
    } else if (arg === '--host' || arg.startsWith('--host=')) {
      const raw = arg === '--host' ? argv[++i] : arg.slice('--host='.length)
      for (const piece of String(raw ?? '').split(',').filter(Boolean)) opts.hosts.push(piece)
    } else if (arg === '--out' || arg.startsWith('--out=')) {
      const raw = arg === '--out' ? argv[++i] : arg.slice('--out='.length)
      opts.outDir = path.resolve(raw)
    } else if (arg === '--base-version' || arg.startsWith('--base-version=')) {
      opts.baseVersion = arg === '--base-version' ? argv[++i] : arg.slice('--base-version='.length)
    } else if (arg === '--update-round' || arg.startsWith('--update-round=')) {
      const raw = arg === '--update-round' ? argv[++i] : arg.slice('--update-round='.length)
      opts.updateRound = Number(raw)
    } else if (arg === '--channel' || arg.startsWith('--channel=')) {
      opts.channel = arg === '--channel' ? argv[++i] : arg.slice('--channel='.length)
    } else {
      throw fail('INVALID_ARGUMENT', arg)
    }
  }
  return opts
}

function main(argv) {
  const opts = parseArgs(argv)
  if (opts.help || (!opts.all && opts.slots.length === 0 && opts.hosts.length === 0)) {
    process.stdout.write(usage() + '\n')
    return opts.help ? 0 : 1
  }
  const report = packLines(opts)
  if (opts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n')
  } else {
    process.stdout.write(`[pack-line] mode=${report.mode} count=${report.count} client=${report.clientBuildStatus}\n`)
    for (const row of report.lines) {
      const digestInfo = row.sha256 ? ` sha256=${row.sha256.slice(0, 16)}... (${row.bytes}B)` : ' [validated]'
      process.stdout.write(`  slot ${row.slot} (${row.tag.padEnd(16)}) -> ${row.tarball} [dsh: ${row.dshRange}]${digestInfo}\n`)
    }
    if (report.manifestPath) process.stdout.write(`  manifest: ${report.manifestPath}\n`)
  }
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (error) {
    process.stderr.write((error?.message ?? String(error)) + '\n')
    process.exitCode = 1
  }
}
