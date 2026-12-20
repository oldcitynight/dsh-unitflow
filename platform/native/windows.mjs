// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { terminalEnvironment, windowsCommandLine } from '../terminal.mjs'
import { assertDirectoryChain, assertNoReparse, openNoFollow, pathContains } from '../fs.mjs'
import { spawnProcess } from '../process.mjs'

export function validateWorkspaceLinks(workspace, denied) {
  const links = new Map()
  const pending = [workspace]
  while (pending.length) {
    const target = pending.pop()
    const stat = fs.lstatSync(target, { bigint: true })
    if (stat.isSymbolicLink()) {
      const real = fs.realpathSync(target)
      if (!pathContains(workspace, real) || denied.some(root => pathContains(root, real)))
        throw Error('Workspace link resolves outside the workspace or into a private path')
      continue // The normal directory walk visits the target without following cycles.
    }
    assertNoReparse(target)
    if (stat.isDirectory()) {
      for (const name of fs.readdirSync(target)) pending.push(path.join(target, name))
    } else if (!stat.isFile()) throw Error('Workspace contains a non-regular file')
    else if (stat.nlink > 1n) {
      const id = stat.dev + ':' + stat.ino
      const isPrivate = denied.some(root => pathContains(root, target))
      const record = links.get(id) ?? { count: 0n, total: stat.nlink, private: isPrivate }
      if (record.private !== isPrivate) throw Error('Workspace hardlink crosses a private path')
      record.count++
      links.set(id, record)
    }
  }
  for (const { count, total } of links.values()) {
    if (count !== total) throw Error('Workspace hardlink has an alias outside the workspace')
  }
}

export const LAUNCHER_PAYLOAD_MAGIC = Buffer.from('UFWL1BIN', 'ascii')
// Windows CreateProcessW lpCommandLine accepts at most 32,767 UTF-16 code units
// INCLUDING the terminating NUL ('\0'), so max command text length is 32,766.
export const MXC_MAX_COMMAND_LINE = 32766
export const WINDOWS_MAX_COMMAND_LINE = MXC_MAX_COMMAND_LINE

export function encodeLauncherPayloadBuffer({ policy, program, commandLine, cwd }) {
  const parts = [LAUNCHER_PAYLOAD_MAGIC]
  const writeInt = value => { const b = Buffer.allocUnsafe(4); b.writeInt32LE(value, 0); parts.push(b) }
  const writeUtf8 = value => { const raw = Buffer.from(String(value), 'utf8'); writeInt(raw.length); parts.push(raw) }
  const writeArray = values => { writeInt(values.length); for (const item of values) writeUtf8(item) }
  writeInt(1)
  writeUtf8(policy.tier)
  writeUtf8(policy.workspace)
  parts.push(Buffer.from([policy.readOnly ? 1 : 0]))
  writeArray(policy.privateRoots ?? [])
  writeUtf8(program)
  writeUtf8(commandLine)
  writeUtf8(cwd)
  writeUtf8(policy.stateDirectory)
  writeArray(policy.readPaths ?? [])
  return Buffer.concat(parts)
}

export function encodeLauncherPayload(spec) {
  return encodeLauncherPayloadBuffer(spec).toString('base64')
}

export function findDotNetCompiler(systemRoot, exists = file => Boolean(fs.statSync(file, { throwIfNoEntry: false })?.isFile())) {
  if (!systemRoot) return null
  const api = systemRoot.startsWith('/') ? path.posix : path.win32
  for (const dir of ['Framework64', 'Framework']) {
    const candidate = api.join(systemRoot, 'Microsoft.NET', dir, 'v4.0.30319', 'csc.exe')
    if (exists(candidate)) return candidate
  }
  return null
}

function ensureLauncherCache(stateDirectory) {
  const cache = path.join(stateDirectory, '.unitflow-launcher-cache')
  fs.mkdirSync(cache, { recursive: true })
  assertDirectoryChain(cache)
  assertNoReparse(cache)
  return cache
}

const OUTER_PAYLOAD_MARKER = 'v1'
const STRICT_UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
const STRICT_UUID_EXACT = new RegExp('^' + STRICT_UUID + '$')
const OUTER_PAYLOAD_BASENAME = new RegExp('^outer-payload-' + STRICT_UUID + '\\.json$')
const INNER_PAYLOAD_BASENAME = new RegExp('^payload-' + STRICT_UUID + '\\.(?:bin|json)$')
const CANCEL_SIGNAL_BASENAME = new RegExp('^cancel-' + STRICT_UUID + '\\.sig$')
const CANCEL_NONCE_HEX = /^[0-9a-f]{64}$/
const SHA256_HEX = /^[0-9a-f]{64}$/
const EMPTY_SHA256 = createHash('sha256').update(Buffer.alloc(0)).digest('hex')
export const MAX_STAGED_PAYLOAD_BYTES = 16 * 1024 * 1024
const MAX_STAGED_PAYLOAD_READ_BYTES = MAX_STAGED_PAYLOAD_BYTES
const DEFAULT_CLEANUP_RETRY_ATTEMPTS = 4
const DEFAULT_CLEANUP_RETRY_DELAY_MS = 25

function assertStagedPayloadSize(byteLength, kind) {
  if (!Number.isSafeInteger(byteLength) || byteLength < 0 || byteLength > MAX_STAGED_PAYLOAD_BYTES) {
    throw Object.assign(
      Error(`Staged ${kind} launcher payload exceeds maximum size (${byteLength} > ${MAX_STAGED_PAYLOAD_BYTES} bytes)`),
      { code: 'WINDOWS_PAYLOAD_TOO_LARGE', size: byteLength, limit: MAX_STAGED_PAYLOAD_BYTES },
    )
  }
}

const stagedPayloadIdentities = new Map()
const pendingCleanupPayloads = new Map()
let exitCleanupRegistered = false

function onProcessExitCleanup() {
  exitCleanupRegistered = false
  retryPendingStagedPayloadCleanups()
}

function ensureExitCleanupHook() {
  if (exitCleanupRegistered) return
  exitCleanupRegistered = true
  process.once('exit', onProcessExitCleanup)
}

function disarmExitCleanupHookIfIdle() {
  if (pendingCleanupPayloads.size === 0 && exitCleanupRegistered) {
    process.off('exit', onProcessExitCleanup)
    exitCleanupRegistered = false
  }
}

export function isStagedOuterPayloadPath(payloadFile) {
  if (typeof payloadFile !== 'string' || !payloadFile) return false
  const resolved = path.resolve(payloadFile)
  return path.basename(path.dirname(resolved)) === '.unitflow-launcher-cache' &&
    OUTER_PAYLOAD_BASENAME.test(path.basename(resolved))
}

export function isStagedInnerPayloadPath(payloadFile) {
  if (typeof payloadFile !== 'string' || !payloadFile) return false
  const resolved = path.resolve(payloadFile)
  return path.basename(path.dirname(resolved)) === '.unitflow-launcher-cache' &&
    INNER_PAYLOAD_BASENAME.test(path.basename(resolved))
}

export function isValidCancelNonce(nonce) {
  return typeof nonce === 'string' && CANCEL_NONCE_HEX.test(nonce)
}

export function isStagedCancelSignalPath(cancelFile, stateDirectory) {
  if (typeof cancelFile !== 'string' || !cancelFile) return false
  const resolved = path.resolve(cancelFile)
  const parent = path.dirname(resolved)
  if (path.basename(parent) !== '.unitflow-launcher-cache') return false
  if (!CANCEL_SIGNAL_BASENAME.test(path.basename(resolved))) return false
  if (typeof stateDirectory === 'string' && stateDirectory) {
    const expectedParent = path.resolve(stateDirectory, '.unitflow-launcher-cache')
    const equalPath = (a, b) => process.platform === 'win32'
      ? a.toLowerCase() === b.toLowerCase()
      : a === b
    if (!equalPath(parent, expectedParent)) {
      try {
        if (!equalPath(fs.realpathSync(parent), fs.realpathSync(expectedParent))) return false
      } catch {
        return false
      }
    }
  }
  return true
}

export function stageWindowsCancelSignal({ stateDirectory, cancelId, nonce, onStaged }) {
  if (typeof stateDirectory !== 'string' || !stateDirectory) {
    throw Error('Windows cancel signal requires a stateDirectory')
  }
  if (typeof cancelId !== 'string' || !STRICT_UUID_EXACT.test(cancelId)) {
    throw Error('Windows cancel signal requires a strict lowercase UUID')
  }
  if (!isValidCancelNonce(nonce)) {
    throw Error('Windows cancel signal requires a 64-char lowercase hex nonce')
  }
  retryPendingStagedPayloadCleanups()
  const cache = ensureLauncherCache(stateDirectory)
  const file = path.join(cache, 'cancel-' + cancelId + '.sig')
  return stageExclusivePayloadFile(file, Buffer.from(nonce, 'ascii'), 'cancel', onStaged).file
}

export function isWindowsCancelSignalPresent(cancelFile, expectedNonce, stateDirectory) {
  if (!isValidCancelNonce(expectedNonce) || !isStagedCancelSignalPath(cancelFile, stateDirectory)) {
    return false
  }
  let pre
  try {
    pre = fs.lstatSync(cancelFile, { throwIfNoEntry: false, bigint: true })
  } catch {
    return false
  }
  if (!pre || pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1n || pre.size !== 64n) {
    return false
  }
  let fd = null
  try {
    assertDirectoryChain(path.dirname(cancelFile))
    assertNoReparse(cancelFile)
    fd = openNoFollow(cancelFile, fs.constants.O_RDONLY)
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n || st.dev !== pre.dev || st.ino !== pre.ino || st.size !== 64n) {
      return false
    }
    const raw = Buffer.allocUnsafe(64)
    let offset = 0
    while (offset < 64) {
      const n = fs.readSync(fd, raw, offset, 64 - offset, null)
      if (n <= 0) return false
      offset += n
    }
    const expected = Buffer.from(expectedNonce, 'ascii')
    return timingSafeEqual(raw, expected)
  } catch {
    return false
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
    }
  }
}

function isValidStagedIdentity(identity) {
  return Boolean(
    identity &&
    typeof identity === 'object' &&
    typeof identity.dev === 'bigint' &&
    typeof identity.ino === 'bigint' &&
    typeof identity.size === 'bigint' &&
    identity.size >= 0n &&
    identity.size <= BigInt(MAX_STAGED_PAYLOAD_READ_BYTES) &&
    typeof identity.sha256 === 'string' &&
    SHA256_HEX.test(identity.sha256),
  )
}

function recordStagedPayloadIdentity(file, identity) {
  if (typeof file !== 'string' || !file || !isValidStagedIdentity(identity)) return null
  if (stagedPayloadIdentities.size > 256) {
    for (const key of stagedPayloadIdentities.keys()) {
      if (pendingCleanupPayloads.has(key)) continue
      try {
        if (!fs.lstatSync(key, { throwIfNoEntry: false })) stagedPayloadIdentities.delete(key)
      } catch {}
    }
    for (const key of stagedPayloadIdentities.keys()) {
      if (stagedPayloadIdentities.size <= 256) break
      if (pendingCleanupPayloads.has(key)) continue
      stagedPayloadIdentities.delete(key)
    }
  }
  const kind = identity.kind === 'inner' || identity.kind === 'outer' || identity.kind === 'cancel'
    ? identity.kind
    : (isStagedCancelSignalPath(file) ? 'cancel' : (isStagedInnerPayloadPath(file) ? 'inner' : 'outer'))
  const frozen = Object.freeze({
    kind,
    file,
    dev: identity.dev,
    ino: identity.ino,
    size: identity.size,
    sha256: identity.sha256,
  })
  stagedPayloadIdentities.set(path.resolve(file), frozen)
  return frozen
}

export function getStagedPayloadIdentity(payloadFile) {
  if (typeof payloadFile !== 'string' || !payloadFile) return null
  return stagedPayloadIdentities.get(path.resolve(payloadFile)) ?? null
}

export function forgetStagedPayloadIdentity(payloadFile) {
  if (typeof payloadFile !== 'string' || !payloadFile) return
  const resolved = path.resolve(payloadFile)
  stagedPayloadIdentities.delete(resolved)
  pendingCleanupPayloads.delete(resolved)
  disarmExitCleanupHookIfIdle()
}

export function retainPendingStagedPayloadCleanup(payloadFile, identity, kind = 'outer') {
  if (typeof payloadFile !== 'string' || !payloadFile) return false
  const resolvedKind = kind ?? identity?.kind ?? 'outer'
  const validPath = resolvedKind === 'outer'
    ? isStagedOuterPayloadPath(payloadFile)
    : resolvedKind === 'inner'
      ? isStagedInnerPayloadPath(payloadFile)
      : resolvedKind === 'cancel'
        ? isStagedCancelSignalPath(payloadFile)
        : (isStagedOuterPayloadPath(payloadFile) || isStagedInnerPayloadPath(payloadFile) || isStagedCancelSignalPath(payloadFile))
  if (!validPath) return false
  const frozen = recordStagedPayloadIdentity(payloadFile, { ...identity, kind: resolvedKind })
  if (!frozen) return false
  const resolved = path.resolve(payloadFile)
  if (pendingCleanupPayloads.size > 256 && !pendingCleanupPayloads.has(resolved)) {
    for (const key of pendingCleanupPayloads.keys()) {
      try {
        if (!fs.lstatSync(key, { throwIfNoEntry: false })) {
          pendingCleanupPayloads.delete(key)
          stagedPayloadIdentities.delete(key)
        }
      } catch {}
    }
  }
  pendingCleanupPayloads.set(resolved, { file: payloadFile, identity: frozen, kind: frozen.kind })
  ensureExitCleanupHook()
  return true
}

export function retryPendingStagedPayloadCleanups({ exclude } = {}) {
  const excluded = typeof exclude === 'string' && exclude ? path.resolve(exclude) : null
  let deleted = 0
  let missing = 0
  let mismatch = 0
  let remaining = 0
  for (const [resolved, entry] of [...pendingCleanupPayloads.entries()]) {
    if (excluded && resolved === excluded) {
      remaining++
      continue
    }
    const outcome = cleanupStagedPayloadFile(entry.file, entry.identity, { kind: entry.kind })
    if (outcome.status === 'retry') {
      remaining++
    } else {
      pendingCleanupPayloads.delete(resolved)
      forgetStagedPayloadIdentity(entry.file)
      if (outcome.status === 'deleted') deleted++
      else if (outcome.status === 'missing') missing++
      else mismatch++
    }
  }
  disarmExitCleanupHookIfIdle()
  return { deleted, missing, mismatch, remaining }
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

async function cleanupStagedPayloadWithRetry(payloadFile, expectedIdentity, {
  kind,
  retryAttempts = DEFAULT_CLEANUP_RETRY_ATTEMPTS,
  retryDelayMs = DEFAULT_CLEANUP_RETRY_DELAY_MS,
} = {}) {
  const maxRetries = Number.isInteger(retryAttempts) && retryAttempts >= 0
    ? Math.min(retryAttempts, 32)
    : DEFAULT_CLEANUP_RETRY_ATTEMPTS
  const delayMs = Number.isFinite(retryDelayMs) && retryDelayMs >= 0
    ? Math.min(retryDelayMs, 5000)
    : DEFAULT_CLEANUP_RETRY_DELAY_MS
  let outcome = cleanupStagedPayloadFile(payloadFile, expectedIdentity, { kind })
  for (let attempt = 0; outcome.status === 'retry' && attempt < maxRetries; attempt++) {
    if (delayMs > 0) await sleep(delayMs)
    outcome = cleanupStagedPayloadFile(payloadFile, expectedIdentity, { kind })
  }
  if (outcome.status === 'retry') {
    retainPendingStagedPayloadCleanup(payloadFile, expectedIdentity, kind)
  } else {
    forgetStagedPayloadIdentity(payloadFile)
  }
  return outcome
}

// Read strictly up to expectedSizeNum + 1 bytes via bounded fs.readSync loop
// (never unbounded fs.readFileSync). Returns null if the file grew or shrank
// during the read so callers treat oversized/mutated replacements as 'mismatch'.
function readBoundedExactBytes(fd, expectedSizeNum) {
  if (!Number.isSafeInteger(expectedSizeNum) || expectedSizeNum < 0 || expectedSizeNum > MAX_STAGED_PAYLOAD_READ_BYTES) {
    return null
  }
  const maxRead = expectedSizeNum + 1
  const buf = Buffer.allocUnsafe(maxRead)
  let total = 0
  while (total < maxRead) {
    const n = fs.readSync(fd, buf, total, maxRead - total, total)
    if (n === 0) break
    total += n
  }
  if (total !== expectedSizeNum) return null
  return buf.subarray(0, total)
}

// Verify exact (dev, ino, size, nlink === 1n) BEFORE reading any bytes, then
// read bounded to expectedIdentity.size + 1 bytes through an O_RDONLY|O_NOFOLLOW
// handle and verify exact cryptographic SHA-256 before unlinking.
// Returns { status: 'deleted' | 'missing' | 'mismatch' | 'retry', removed: boolean }.
export function cleanupStagedPayloadFile(payloadFile, expectedIdentity, { kind } = {}) {
  const effectiveKind = kind ?? (
    expectedIdentity?.kind === 'outer' || expectedIdentity?.kind === 'inner' || expectedIdentity?.kind === 'cancel'
      ? expectedIdentity.kind
      : undefined
  )
  const validPath = effectiveKind === 'outer'
    ? isStagedOuterPayloadPath(payloadFile)
    : effectiveKind === 'inner'
      ? isStagedInnerPayloadPath(payloadFile)
      : effectiveKind === 'cancel'
        ? isStagedCancelSignalPath(payloadFile)
        : (isStagedOuterPayloadPath(payloadFile) || isStagedInnerPayloadPath(payloadFile) || isStagedCancelSignalPath(payloadFile))
  if (!validPath) return { status: 'mismatch', removed: false }
  if (!isValidStagedIdentity(expectedIdentity)) return { status: 'mismatch', removed: false }

  let pre
  try {
    pre = fs.lstatSync(payloadFile, { bigint: true })
  } catch (err) {
    if (err?.code === 'ENOENT') {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'missing', removed: false }
    }
    if (err?.code === 'ELOOP' || err?.code === 'ENOTDIR') {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'mismatch', removed: false }
    }
    return { status: 'retry', removed: false, error: err }
  }
  if (pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1n ||
      pre.dev !== expectedIdentity.dev || pre.ino !== expectedIdentity.ino ||
      pre.size !== expectedIdentity.size) {
    forgetStagedPayloadIdentity(payloadFile)
    return { status: 'mismatch', removed: false }
  }

  let fd = null
  let verified = false
  try {
    fd = openNoFollow(payloadFile, fs.constants.O_RDONLY)
    const st = fs.fstatSync(fd, { bigint: true })
    // Short-circuit BEFORE reading any bytes if size/identity changed!
    if (!st.isFile() || st.nlink !== 1n ||
        st.dev !== expectedIdentity.dev || st.ino !== expectedIdentity.ino ||
        st.size !== expectedIdentity.size) {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'mismatch', removed: false }
    }
    const currentBytes = readBoundedExactBytes(fd, Number(expectedIdentity.size))
    if (!currentBytes) {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'mismatch', removed: false }
    }
    const actualSha256 = createHash('sha256').update(currentBytes).digest('hex')
    if (actualSha256 !== expectedIdentity.sha256) {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'mismatch', removed: false }
    }
    // Re-verify pathname binding while STILL holding fd open so an atomic swap
    // during verification cannot cause unlinking a replacement file.
    const post = fs.lstatSync(payloadFile, { bigint: true })
    if (post.isSymbolicLink() || !post.isFile() || post.nlink !== 1n ||
        post.dev !== st.dev || post.ino !== st.ino || post.size !== st.size) {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'mismatch', removed: false }
    }
    verified = true
    if (process.platform !== 'win32') {
      fs.unlinkSync(payloadFile)
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'deleted', removed: true }
    }
  } catch (err) {
    if (err?.code === 'ENOENT') {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'missing', removed: false }
    }
    if (err?.code === 'ELOOP' || err?.code === 'WORKFLOW_STORAGE_UNSAFE_FILE' ||
        err?.code === 'EISDIR' || err?.code === 'ENOTDIR') {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'mismatch', removed: false }
    }
    return { status: 'retry', removed: false, error: err }
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
    }
  }

  if (verified && process.platform === 'win32') {
    try {
      const postClose = fs.lstatSync(payloadFile, { bigint: true })
      if (postClose.isSymbolicLink() || !postClose.isFile() || postClose.nlink !== 1n ||
          postClose.dev !== expectedIdentity.dev || postClose.ino !== expectedIdentity.ino ||
          postClose.size !== expectedIdentity.size) {
        forgetStagedPayloadIdentity(payloadFile)
        return { status: 'mismatch', removed: false }
      }
      fs.unlinkSync(payloadFile)
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'deleted', removed: true }
    } catch (err) {
      if (err?.code === 'ENOENT') {
        forgetStagedPayloadIdentity(payloadFile)
        return { status: 'missing', removed: false }
      }
      if (err?.code === 'ELOOP' || err?.code === 'ENOTDIR') {
        forgetStagedPayloadIdentity(payloadFile)
        return { status: 'mismatch', removed: false }
      }
      return { status: 'retry', removed: false, error: err }
    }
  }
  forgetStagedPayloadIdentity(payloadFile)
  return { status: 'mismatch', removed: false }
}

// Adapter returning legacy status strings ('removed' | 'absent' | 'mismatch' | 'retry')
// for platform/sandbox.mjs and existing callers.
export function cleanupStagedPayloadRecord(record) {
  if (!record || typeof record !== 'object' ||
      (record.kind !== 'outer' && record.kind !== 'inner' && record.kind !== 'cancel') ||
      typeof record.file !== 'string' || !record.file) {
    return 'mismatch'
  }
  const outcome = cleanupStagedPayloadFile(record.file, record, { kind: record.kind })
  if (outcome.status === 'deleted') return 'removed'
  if (outcome.status === 'missing') return 'absent'
  if (outcome.status === 'retry') return 'retry'
  return 'mismatch'
}

export function cleanupInnerPayloadAfterLaunch(record, { launchedCleanly = false } = {}) {
  if (!record) return 'skipped'
  if (launchedCleanly) {
    if (typeof record.file === 'string' && record.file) {
      forgetStagedPayloadIdentity(record.file)
    }
    return 'skipped'
  }
  const outcome = cleanupStagedPayloadFile(record.file, record, { kind: 'inner' })
  if (outcome.status === 'retry') {
    retainPendingStagedPayloadCleanup(record.file, record, 'inner')
    return 'retry'
  }
  if (outcome.status === 'deleted') return 'removed'
  if (outcome.status === 'missing') return 'absent'
  return 'mismatch'
}

function readPartialPrefixIdentity(fd, buf, kind, file) {
  try {
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n || st.size < 0n || st.size > BigInt(buf.length)) {
      return null
    }
    const partialLen = Number(st.size)
    const actual = readBoundedExactBytes(fd, partialLen)
    if (!actual || !buf.subarray(0, partialLen).equals(actual)) {
      return null
    }
    return Object.freeze({
      kind,
      file,
      dev: st.dev,
      ino: st.ino,
      size: st.size,
      sha256: createHash('sha256').update(actual).digest('hex'),
    })
  } catch {
    return null
  }
}

function stageExclusivePayloadFile(file, buf, kind, onStaged) {
  const validPath = kind === 'inner'
    ? isStagedInnerPayloadPath(file)
    : kind === 'cancel'
      ? isStagedCancelSignalPath(file)
      : isStagedOuterPayloadPath(file)
  if (!validPath) throw Error('Staged launcher payload path failed cache validation')
  assertStagedPayloadSize(buf.length, kind)
  const expectedSha256 = createHash('sha256').update(buf).digest('hex')
  const expectedSize = BigInt(buf.length)
  let fd = null
  let openedDev = null
  let openedIno = null
  let writeCompleted = false
  let createdIdentity = null
  try {
    const openFlags = fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL |
      (fs.constants.O_NOFOLLOW ?? 0)
    fd = fs.openSync(file, openFlags, 0o600)
    // Capture (dev, ino) immediately after O_CREAT | O_EXCL BEFORE writing.
    // If pre-write fstatSync fails (e.g. EIO), close fd and rethrow without
    // returning a null identity or performing an unchecked pathname unlink.
    const openedStat = fs.fstatSync(fd, { bigint: true })
    if (!openedStat.isFile() || openedStat.nlink !== 1n) {
      throw Error('Staged launcher payload identity changed during creation')
    }
    openedDev = openedStat.dev
    openedIno = openedStat.ino

    fs.writeFileSync(fd, buf)
    writeCompleted = true

    // Re-verify (dev, ino, size) via fstatSync(fd) AFTER writing while still
    // holding the exclusive descriptor; never swallow EIO.
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n ||
        st.dev !== openedDev || st.ino !== openedIno || st.size !== expectedSize) {
      throw Error('Staged launcher payload identity changed during creation')
    }
    const writtenBytes = readBoundedExactBytes(fd, buf.length)
    if (!writtenBytes || createHash('sha256').update(writtenBytes).digest('hex') !== expectedSha256) {
      throw Error('Staged launcher payload digest mismatch during creation')
    }
    createdIdentity = Object.freeze({
      kind,
      file,
      dev: st.dev,
      ino: st.ino,
      size: st.size,
      sha256: expectedSha256,
    })
    fs.closeSync(fd)
    fd = null

    assertNoReparse(file)
    const post = fs.lstatSync(file, { bigint: true })
    if (post.isSymbolicLink() || !post.isFile() || post.nlink !== 1n ||
        post.dev !== createdIdentity.dev || post.ino !== createdIdentity.ino ||
        post.size !== createdIdentity.size) {
      throw Error('Staged launcher payload identity changed during creation')
    }
    const verifyFd = openNoFollow(file, fs.constants.O_RDONLY)
    try {
      const vst = fs.fstatSync(verifyFd, { bigint: true })
      if (!vst.isFile() || vst.nlink !== 1n ||
          vst.dev !== createdIdentity.dev || vst.ino !== createdIdentity.ino ||
          vst.size !== createdIdentity.size) {
        throw Error('Staged launcher payload identity changed during creation')
      }
      const verifiedBytes = readBoundedExactBytes(verifyFd, buf.length)
      if (!verifiedBytes || createHash('sha256').update(verifiedBytes).digest('hex') !== expectedSha256) {
        throw Error('Staged launcher payload digest mismatch during creation')
      }
    } finally {
      fs.closeSync(verifyFd)
    }

    const record = recordStagedPayloadIdentity(file, createdIdentity)
    if (!record) throw Error('Staged launcher payload identity could not be recorded')
    onStaged?.(record)
    return { file, record }
  } catch (err) {
    // NEVER perform an unchecked pathname unlink or adopt an unverified
    // pathname replacement: only clean up when we possess a descriptor-verified
    // (dev, ino, size, nlink === 1n, sha256) identity from our own O_CREAT|O_EXCL fd!
    let cleanupIdentity = createdIdentity
    let handledZeroByteCancel = false
    if (fd !== null) {
      if (!cleanupIdentity && openedDev !== null && openedIno !== null) {
        cleanupIdentity = readPartialPrefixIdentity(fd, buf, kind, file)
        if (!cleanupIdentity && writeCompleted) {
          cleanupIdentity = Object.freeze({
            kind,
            file,
            dev: openedDev,
            ino: openedIno,
            size: expectedSize,
            sha256: expectedSha256,
          })
        }
      } else if (!cleanupIdentity && kind === 'cancel' && !writeCompleted && isStagedCancelSignalPath(file)) {
        // Retry fstatSync(fd) while STILL holding our O_CREAT|O_EXCL descriptor
        // open so we only ever clean up when the descriptor itself yields a
        // verified (dev, ino, size === 0n, nlink === 1n) identity. If all
        // descriptor retries fail, NEVER adopt or unlink an unverified pathname!
        let zeroIdentity = null
        for (let attempt = 0; attempt < 2 && !zeroIdentity; attempt++) {
          try {
            const retryStat = fs.fstatSync(fd, { bigint: true })
            if (retryStat.isFile() && retryStat.nlink === 1n && retryStat.size === 0n) {
              zeroIdentity = Object.freeze({
                kind: 'cancel',
                file,
                dev: retryStat.dev,
                ino: retryStat.ino,
                size: 0n,
                sha256: EMPTY_SHA256,
              })
            } else {
              break
            }
          } catch {}
        }
        if (zeroIdentity) {
          let matchesDescriptor = false
          let transientCheckError = false
          try {
            assertNoReparse(file)
            const preZero = fs.lstatSync(file, { bigint: true })
            if (!preZero.isSymbolicLink() && preZero.isFile() && preZero.nlink === 1n &&
                preZero.dev === zeroIdentity.dev && preZero.ino === zeroIdentity.ino &&
                preZero.size === 0n) {
              matchesDescriptor = true
            }
          } catch (statErr) {
            if (statErr?.code !== 'ENOENT' && statErr?.code !== 'ELOOP' &&
                statErr?.code !== 'ENOTDIR' && statErr?.code !== 'WORKFLOW_STORAGE_UNSAFE_FILE') {
              transientCheckError = true
            }
          }
          if (transientCheckError) {
            retainPendingStagedPayloadCleanup(file, zeroIdentity, 'cancel')
            handledZeroByteCancel = true
          } else if (matchesDescriptor && process.platform !== 'win32') {
            try {
              fs.unlinkSync(file)
              handledZeroByteCancel = true
            } catch (unlinkErr) {
              if (unlinkErr?.code === 'ENOENT') {
                handledZeroByteCancel = true
              } else if (unlinkErr?.code !== 'ELOOP' && unlinkErr?.code !== 'ENOTDIR') {
                retainPendingStagedPayloadCleanup(file, zeroIdentity, 'cancel')
                handledZeroByteCancel = true
              }
            }
          }
          try { fs.closeSync(fd) } catch {}
          fd = null
          if (!handledZeroByteCancel && matchesDescriptor && process.platform === 'win32') {
            try {
              const postClose = fs.lstatSync(file, { bigint: true })
              if (!postClose.isSymbolicLink() && postClose.isFile() && postClose.nlink === 1n &&
                  postClose.dev === zeroIdentity.dev && postClose.ino === zeroIdentity.ino &&
                  postClose.size === 0n) {
                try {
                  fs.unlinkSync(file)
                } catch (unlinkErr) {
                  if (unlinkErr?.code !== 'ENOENT' && unlinkErr?.code !== 'ELOOP' && unlinkErr?.code !== 'ENOTDIR') {
                    retainPendingStagedPayloadCleanup(file, zeroIdentity, 'cancel')
                  }
                }
              }
            } catch (postErr) {
              if (postErr?.code !== 'ENOENT' && postErr?.code !== 'ELOOP' && postErr?.code !== 'ENOTDIR') {
                retainPendingStagedPayloadCleanup(file, zeroIdentity, 'cancel')
              }
            }
          }
        }
      }
      if (fd !== null) {
        try { fs.closeSync(fd) } catch {}
        fd = null
      }
    }
    if (cleanupIdentity) {
      const outcome = cleanupStagedPayloadFile(file, cleanupIdentity, { kind })
      if (outcome.status === 'retry') {
        retainPendingStagedPayloadCleanup(file, cleanupIdentity, kind)
      }
    }
    throw err
  }
}

export function writeLauncherPayloadFile({ stateDirectory, content, extension = 'bin', onStaged }) {
  if (extension !== 'bin' && extension !== 'json') throw Error('Invalid launcher payload extension')
  const byteLength = Buffer.isBuffer(content) ? content.length : Buffer.byteLength(String(content), 'utf8')
  assertStagedPayloadSize(byteLength, 'inner')
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8')
  retryPendingStagedPayloadCleanups()
  const cache = ensureLauncherCache(stateDirectory)
  const file = path.join(cache, 'payload-' + randomUUID() + '.' + extension)
  return stageExclusivePayloadFile(file, buf, 'inner', onStaged).file
}

export function stageWindowsOuterPayload(spec, argv, { onStaged } = {}) {
  if (!spec?.stateDirectory || pathContains(spec.workspace, spec.stateDirectory, 'win32'))
    throw Error('Windows ACL recovery requires private storage outside the workspace')
  if (!Array.isArray(argv) || !argv.length)
    throw Error('Windows launcher requires a non-empty command vector')
  const serialized = JSON.stringify({
    __unitflowStagedPayload: OUTER_PAYLOAD_MARKER,
    version: 1,
    spec,
    argv,
  })
  const byteLength = Buffer.byteLength(serialized, 'utf8')
  assertStagedPayloadSize(byteLength, 'outer')
  const buf = Buffer.from(serialized, 'utf8')
  retryPendingStagedPayloadCleanups()
  const cache = ensureLauncherCache(spec.stateDirectory)
  const file = path.join(cache, 'outer-payload-' + randomUUID() + '.json')
  return stageExclusivePayloadFile(file, buf, 'outer', onStaged).file
}

export function readWindowsOuterPayload(payloadFile, onValidated) {
  if (typeof payloadFile !== 'string' || !payloadFile) throw Error('Invalid outer launcher payload file')
  assertDirectoryChain(path.dirname(payloadFile))
  assertNoReparse(payloadFile)
  const pre = fs.lstatSync(payloadFile, { bigint: true })
  if (pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1n) throw Error('Invalid outer launcher payload file')
  if (pre.size > BigInt(MAX_STAGED_PAYLOAD_READ_BYTES)) throw Error('Outer launcher payload exceeds maximum size')
  if (!isStagedOuterPayloadPath(payloadFile)) throw Error('Outer launcher payload file is not in launcher cache')
  const fd = openNoFollow(payloadFile, fs.constants.O_RDONLY)
  let rawBytes, st
  try {
    st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n || st.dev !== pre.dev || st.ino !== pre.ino || st.size !== pre.size) {
      throw Error('Invalid outer launcher payload file')
    }
    rawBytes = readBoundedExactBytes(fd, Number(st.size))
    if (!rawBytes) throw Error('Outer launcher payload file changed during validation')
  } finally {
    fs.closeSync(fd)
  }
  const sha256 = createHash('sha256').update(rawBytes).digest('hex')
  const parsed = JSON.parse(rawBytes.toString('utf8'))
  if (!parsed || typeof parsed !== 'object' ||
      parsed.__unitflowStagedPayload !== OUTER_PAYLOAD_MARKER ||
      parsed.version !== 1 || !parsed.spec || typeof parsed.spec !== 'object' ||
      !Array.isArray(parsed.argv) || !parsed.argv.length) {
    throw Error('Invalid outer launcher payload content')
  }
  const post = fs.lstatSync(payloadFile, { bigint: true })
  if (post.isSymbolicLink() || post.dev !== st.dev || post.ino !== st.ino || post.size !== st.size) {
    throw Error('Outer launcher payload file changed during validation')
  }
  const identity = recordStagedPayloadIdentity(payloadFile, {
    kind: 'outer',
    file: payloadFile,
    dev: st.dev,
    ino: st.ino,
    size: st.size,
    sha256,
  })
  onValidated?.(identity)
  return { policy: parsed.spec, argv: parsed.argv }
}

export function ensureCompiledLauncher({ sourcePath, stateDirectory, compiler, compile }) {
  const hash = createHash('sha256').update(fs.readFileSync(sourcePath)).digest('hex')
  const cache = ensureLauncherCache(stateDirectory)
  const exe = path.join(cache, hash + '.exe')
  if (!fs.existsSync(exe)) {
    const pending = path.join(cache, randomUUID() + '.exe')
    try {
      if (compile) {
        compile(compiler, sourcePath, pending)
      } else {
        const result = spawnSync(compiler, ['/nologo', '/target:exe', '/out:' + pending, sourcePath], {
          encoding: 'utf8', timeout: 30000, windowsHide: true,
        })
        if (result.status !== 0) {
          throw Error('WindowsLauncher compilation failed: ' + (result.error?.message || result.stderr?.trim() || result.stdout?.trim() || 'exit ' + result.status))
        }
      }
      try { fs.renameSync(pending, exe) }
      catch (error) { if (!fs.existsSync(exe)) throw error }
    } finally {
      try { fs.rmSync(pending, { force: true }) } catch {}
    }
  }
  assertNoReparse(exe)
  return exe
}

// Parse AND validate the complete staged payload structure (including full
// JSON + binary payload decoding via WindowsLauncher.ConsumeJson on a pinned
// handle with SetFileInformationByHandle(FileDispositionInfo)) BEFORE deleting
// the staged file; NEVER unconditionally delete in `finally` on truncated,
// malformed, or unverified input.
const POWERSHELL_FALLBACK_ENCODED = Buffer.from([
  "$ErrorActionPreference='Stop';$f=[IO.File];",
  'trap{[Console]::Error.WriteLine("unitflow sandbox: $_");exit 125};',
  "if($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){throw 'MachinePolicy/UserPolicy GPO'};",
  '$p=$env:UNITFLOW_WIN_PAYLOAD;$s=$env:UNITFLOW_WIN_CS;',
  'if($f::GetAttributes($p) -band 1024){throw 1};',
  '$c=$f::ReadAllText($p)|ConvertFrom-Json;if(!$s){$s=$c.sourcePath};',
  'Add-Type ($f::ReadAllText($s));',
  '$c=@{b=[UnitFlow.WindowsLauncher]::ConsumeJson($p)};',
  'exit [UnitFlow.WindowsLauncher]::Run($c.b)',
].join(''), 'utf16le').toString('base64')

// Never invoke `-File windows.ps1`: default Windows clients set ExecutionPolicy
// to Restricted and refuse unsigned script files. Prefer direct native csc.exe
// compilation above, and use `-ExecutionPolicy Bypass -EncodedCommand` as the
// PowerShell fallback with explicit GPO / ConstrainedLanguageMode diagnostics.
// Pass staged paths via dedicated UNITFLOW_WIN_PAYLOAD / UNITFLOW_WIN_CS env
// vars (cleared inside WindowsLauncher.Run before child spawn) so the PowerShell
// command line has a constant length (< 1,500 chars) regardless of path length,
// quotes, or workload size.
export function buildPowerShellFallbackLaunch(powershell, payloadPath, sourcePath) {
  if (typeof payloadPath !== 'string' || !payloadPath || payloadPath.includes('\0'))
    throw Error('Invalid launcher payload path')
  if (sourcePath !== undefined && (typeof sourcePath !== 'string' || !sourcePath || sourcePath.includes('\0')))
    throw Error('Invalid launcher source path')
  const argv = [powershell, '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
    '-EncodedCommand', POWERSHELL_FALLBACK_ENCODED]
  const env = { UNITFLOW_WIN_PAYLOAD: payloadPath }
  if (sourcePath) env.UNITFLOW_WIN_CS = sourcePath
  return { argv, env }
}

export function buildPowerShellFallbackCommand(powershell, payloadFileB64, sourcePath) {
  if (typeof payloadFileB64 !== 'string' || !payloadFileB64 || !/^[A-Za-z0-9+/=]+$/.test(payloadFileB64))
    throw Error('Invalid base64 launcher payload path')
  const payloadPath = Buffer.from(payloadFileB64, 'base64').toString('utf8')
  const { argv, env } = buildPowerShellFallbackLaunch(powershell, payloadPath, sourcePath)
  Object.defineProperty(argv, 'env', { value: env, enumerable: false })
  return argv
}

function defaultIsFile(file) {
  try { return fs.statSync(file).isFile() } catch { return false }
}

function findWindowsEnv(env, ...names) {
  const entries = Object.entries(env ?? {})
  for (const name of names) {
    const upper = name.toUpperCase()
    const match = entries.find(([key, value]) => key.toUpperCase() === upper && typeof value === 'string' && value.trim())
    if (match) return match[1].trim()
  }
  return ''
}

function isAbsoluteDirForApi(dir, api) {
  if (!dir || !api.isAbsolute(dir)) return false
  if (api === path.win32) {
    if (!/^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)/.test(dir)) return false
    if (dir.slice(2).includes(':')) return false
  }
  return true
}

export function resolveWindowsPowerShell(env = process.env, exists = defaultIsFile) {
  const systemRoot = findWindowsEnv(env, 'SystemRoot', 'WINDIR') || 'C:\\Windows'
  const api = systemRoot.startsWith('/') ? path.posix : path.win32
  const system32 = api.join(systemRoot, 'System32')
  const rawPath = findWindowsEnv(env, 'PATH')
  const pathDirs = rawPath
    ? rawPath.split(';').map(p => p.trim().replace(/^"|"$/g, '')).filter(p => isAbsoluteDirForApi(p, api))
    : []
  for (const dir of new Set([system32, ...pathDirs])) {
    const pwsh = api.join(dir, 'pwsh.exe')
    if (exists(pwsh)) return pwsh
  }
  const inbox = api.join(system32, 'WindowsPowerShell', 'v1.0', 'powershell.exe')
  if (exists(inbox)) return inbox
  for (const dir of new Set(pathDirs)) {
    const ps = api.join(dir, 'powershell.exe')
    if (exists(ps)) return ps
  }
  return inbox
}

export function resolveWindowsLauncherCommand({ policy, program, commandLine, cwd, systemRoot,
  sourcePath = fileURLToPath(new URL('./WindowsLauncher.cs', import.meta.url)),
  findCompiler = findDotNetCompiler, compile, onPayloadFile, onPayloadRecord, onEnv }) {
  if (typeof commandLine === 'string' && commandLine.length > WINDOWS_MAX_COMMAND_LINE) {
    throw Object.assign(
      Error(`WINDOWS_COMMAND_TOO_LONG: Windows launcher command line exceeds CreateProcessW limit (${commandLine.length} > ${WINDOWS_MAX_COMMAND_LINE} UTF-16 code units)`),
      { code: 'WINDOWS_COMMAND_TOO_LONG', length: commandLine.length, limit: WINDOWS_MAX_COMMAND_LINE },
    )
  }
  const compiler = findCompiler(systemRoot)
  if (compiler) {
    const exe = ensureCompiledLauncher({ sourcePath, stateDirectory: policy.stateDirectory, compiler, compile })
    let stagedRecord = null
    const payloadFile = writeLauncherPayloadFile({
      stateDirectory: policy.stateDirectory,
      content: encodeLauncherPayloadBuffer({ policy, program, commandLine, cwd }),
      extension: 'bin',
      onStaged: record => {
        stagedRecord = record
        onPayloadRecord?.(record)
      },
    })
    onPayloadFile?.(payloadFile, stagedRecord)
    onEnv?.({})
    return [exe, '--payload-file', payloadFile]
  }
  const api = systemRoot.startsWith('/') ? path.posix : path.win32
  const powershell = api.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
  let stagedRecord = null
  const payloadFile = writeLauncherPayloadFile({
    stateDirectory: policy.stateDirectory,
    content: JSON.stringify({
      __unitflowStagedPayload: OUTER_PAYLOAD_MARKER,
      policy, program, commandLine, cwd, sourcePath,
      b: encodeLauncherPayload({ policy, program, commandLine, cwd }),
    }),
    extension: 'json',
    onStaged: record => {
      stagedRecord = record
      onPayloadRecord?.(record)
    },
  })
  onPayloadFile?.(payloadFile, stagedRecord)
  const fallbackArgv = buildPowerShellFallbackCommand(powershell, Buffer.from(payloadFile, 'utf8').toString('base64'), sourcePath)
  onEnv?.(fallbackArgv.env)
  return fallbackArgv
}

export async function runStagedWindowsLauncher({
  launchVector,
  env,
  payloadFile = null,
  payloadIdentity,
  payloadRecord = null,
  spawn = spawnProcess,
  retryAttempts = DEFAULT_CLEANUP_RETRY_ATTEMPTS,
  retryDelayMs = DEFAULT_CLEANUP_RETRY_DELAY_MS,
}) {
  const resolvedFile = payloadFile ?? payloadRecord?.file ?? null
  retryPendingStagedPayloadCleanups({ exclude: resolvedFile })
  let launched = false
  let exitCode = 125
  try {
    const child = spawn(launchVector, { env, stdio: 'inherit' })
    exitCode = await new Promise((resolve, reject) => {
      child.once('spawn', () => { launched = true })
      child.once('error', reject)
      child.once('close', code => {
        launched = true
        resolve(code ?? 125)
      })
    })
    return exitCode
  } finally {
    if (resolvedFile) {
      const identity = payloadIdentity !== undefined
        ? payloadIdentity
        : (payloadRecord ?? getStagedPayloadIdentity(resolvedFile))
      if (!launched || exitCode !== 0) {
        await cleanupStagedPayloadWithRetry(resolvedFile, identity, {
          kind: 'inner',
          retryAttempts,
          retryDelayMs,
        })
      } else {
        forgetStagedPayloadIdentity(resolvedFile)
      }
    }
    retryPendingStagedPayloadCleanups({ exclude: resolvedFile })
  }
}

async function main() {
  const rawArgs = process.argv.slice(2)
  const rawCancelFile = process.env.UNITFLOW_WIN_CANCEL_FILE
  const rawCancelNonce = process.env.UNITFLOW_WIN_CANCEL_NONCE
  let outerPayloadFile = null
  let outerPayloadOwned = false
  let outerPayloadRecord = null
  let policy, argv
  try {
    if (rawArgs[0] === '--payload-file') {
      if (rawArgs.length !== 2 || !rawArgs[1]) throw Error('Expected --payload-file <path>')
      outerPayloadFile = rawArgs[1]
      ;({ policy, argv } = readWindowsOuterPayload(outerPayloadFile, record => {
        outerPayloadOwned = true
        outerPayloadRecord = record ?? null
      }))
      if (outerPayloadOwned && outerPayloadFile) {
        const outcome = await cleanupStagedPayloadWithRetry(outerPayloadFile, outerPayloadRecord, { kind: 'outer' })
        if (outcome.status !== 'retry') {
          outerPayloadOwned = false
          outerPayloadRecord = null
        }
      }
    } else {
      const [encoded, ...rest] = rawArgs
      policy = JSON.parse(encoded)
      argv = rest
    }
    if (!policy.stateDirectory || pathContains(policy.workspace, policy.stateDirectory, 'win32'))
      throw Error('Windows ACL recovery requires private storage outside the workspace')
    if (policy.absentDirectories?.length)
      throw Object.assign(Error('Windows ACL sandbox cannot protect absent declared private directories: ' + policy.absentDirectories.join(', ')), {
        code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE',
      })
    assertDirectoryChain(policy.stateDirectory)
    const cancelChannel = (isValidCancelNonce(rawCancelNonce) && isStagedCancelSignalPath(rawCancelFile, policy.stateDirectory))
      ? { file: path.resolve(rawCancelFile), nonce: rawCancelNonce }
      : null
    if (cancelChannel && isWindowsCancelSignalPresent(cancelChannel.file, cancelChannel.nonce, policy.stateDirectory)) {
      process.exitCode = 0
      return
    }
    if (!policy.privateRoots.includes(policy.stateDirectory)) policy.privateRoots.push(policy.stateDirectory)
    const env = terminalEnvironment(process.env, policy.credentialEnvironment)
    const system = path.join(env.SystemRoot, 'System32')
    const roots = [system, ...(env.PATH ?? '').split(';').filter(p => path.isAbsolute(p))]
    const names = path.extname(argv[0]) ? [argv[0]] : [argv[0] + '.exe']
    const candidate = names.flatMap(name => path.isAbsolute(name) ? [name] : roots.map(dir => path.join(dir, name)))
      .find(p => fs.statSync(p, { throwIfNoEntry: false })?.isFile())
    if (!candidate || path.extname(candidate).toLowerCase() !== '.exe') throw Error('Windows executable unavailable')
    const program = fs.realpathSync(candidate)
    validateWorkspaceLinks(policy.workspace, policy.privateRoots)
    const reads = new Set((policy.readPaths ?? []).map(p => fs.realpathSync(p)))
    const runtime = path.dirname(program)
    if ((policy.tier === 'appcontainer-lpac-job' || policy.tier === 'restricted-token-acl-job') && !pathContains(system, runtime) && !pathContains(policy.workspace, runtime)) {
      if (policy.privateRoots.some(root => pathContains(runtime, root))) throw Error('Executable runtime overlaps private paths')
      reads.add(runtime)
    }
    if ([program, ...reads].some(p => policy.privateRoots.some(root => pathContains(root, p))))
      throw Error('Executable or read grant is private')
    policy.readPaths = [...reads].filter(p => !pathContains(policy.workspace, p))
    let innerPayloadRecord = null
    let launcherEnv = {}
    let handedOff = false
    try {
      const launchVector = resolveWindowsLauncherCommand({
        policy, program, commandLine: windowsCommandLine([program, ...argv.slice(1)]),
        cwd: process.cwd(), systemRoot: env.SystemRoot,
        onPayloadRecord: record => { innerPayloadRecord = record },
        onEnv: extra => { launcherEnv = extra ?? {} },
      })
      const childEnv = { ...env }
      delete childEnv.UNITFLOW_WIN_PAYLOAD
      delete childEnv.UNITFLOW_WIN_CS
      delete childEnv.UNITFLOW_WIN_CANCEL_FILE
      delete childEnv.UNITFLOW_WIN_CANCEL_NONCE
      if (policy.tier === 'appcontainer-lpac-job') {
        if (childEnv.DOTNET_EnableDiagnostics === undefined) childEnv.DOTNET_EnableDiagnostics = '0'
        if (childEnv.COMPlus_EnableDiagnostics === undefined) childEnv.COMPlus_EnableDiagnostics = '0'
        if (childEnv.POWERSHELL_TELEMETRY_OPTOUT === undefined) childEnv.POWERSHELL_TELEMETRY_OPTOUT = '1'
        if (childEnv.POWERSHELL_UPDATECHECK === undefined) childEnv.POWERSHELL_UPDATECHECK = 'Off'
      }
      Object.assign(childEnv, launcherEnv)
      if (cancelChannel) {
        childEnv.UNITFLOW_WIN_CANCEL_FILE = cancelChannel.file
        childEnv.UNITFLOW_WIN_CANCEL_NONCE = cancelChannel.nonce
      }
      handedOff = true
      process.exitCode = await runStagedWindowsLauncher({
        launchVector,
        env: childEnv,
        payloadFile: innerPayloadRecord?.file ?? null,
        payloadIdentity: innerPayloadRecord,
      })
    } finally {
      if (!handedOff && innerPayloadRecord?.file) {
        await cleanupStagedPayloadWithRetry(innerPayloadRecord.file, innerPayloadRecord, { kind: 'inner' })
      }
    }
  } finally {
    if (outerPayloadOwned && outerPayloadFile) {
      await cleanupStagedPayloadWithRetry(outerPayloadFile, outerPayloadRecord, { kind: 'outer' })
    }
  }
}

if (process.argv[1] && path.relative(process.argv[1], fileURLToPath(import.meta.url)) === '') {
  main().catch(error => { console.error('unitflow sandbox:', error.message); process.exitCode = 125 })
}
