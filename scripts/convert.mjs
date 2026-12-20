#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
// Offline migration CLI & library (`dsh-unitflow-convert`) for migrating legacy
// two-plugin deployments (`dsh-better-task-grapth` + `dsh-dynamic-context`) to
// unified `dsh-unitflow` + `unitflow-core` across both `files` and `sqlite` modes.
//
// NOTE: Cross-host session JSONL records (`plugin:dsh-dynamic-context/*`) are
// intentionally preserved untouched and are never rewritten by this tool.
import { isRealPath, openNoFollow, syncDirectory, atomicRename } from '../platform/fs.mjs'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import readline from 'node:readline/promises'
import { randomUUID } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml'
import { canonical, digest } from 'unitflow-core/graph'
import { needsReleaseUpdate, validateFrozenRelease } from 'unitflow-core/compatibility'
import { priorScriptVariants } from 'unitflow-core/engine/workflow/script-recovery.mjs'
import { hostExecutionConfig } from 'unitflow-core/engine/policies/role-configuration.mjs'
import { durableConfigHash as coreDurableConfigHash } from 'unitflow-core/engine/runtime/engine.mjs'
import { validateConfig } from '../index.mjs'
import {
  acquireFileLease,
  assertBlobsTxEpochClean,
  assertNoOtherSameThreadBlobsTx,
  beginBlobsTxEpoch,
  blobsTxOwnerKeys,
  drainPendingFileLease,
  finishBlobsTxEpoch,
  readBlobsTxEpoch,
  registerSameThreadBlobsTxOwner,
  rollbackStrandedBeginEpoch,
  sameBlobsTxEpoch,
  unregisterSameThreadBlobsTxOwner,
} from '../platform/store.mjs'
import { WorkflowDatabase, openReadOnlySqlite, privateFile, sha256, withStorageLock } from '../workflow-database.mjs'
import { legacyStorageBindings, storageBinding, storePathKey } from '../workflow-io.mjs'
import { backupWorkflow } from '../workflow-backup.mjs'

export const TARGET_PLUGIN_ID = 'dsh-unitflow'
export const LEGACY_TASKGRAPH_IDS = Object.freeze(['dsh-better-task-grapth', 'dsh-bettertaskgraphs'])
export const LEGACY_DYNAMIC_ID = 'dsh-dynamic-context'
export const LEGACY_PLUGIN_IDS = Object.freeze([...LEGACY_TASKGRAPH_IDS, LEGACY_DYNAMIC_ID])

const RETIRED_TASKGRAPH_KEYS = new Set(['enableSwitch', 'storageRelative'])
const RETIRED_TOOL_PREFIX = 'transaction_graph_'
const CHECKPOINT_PHASES = new Set(['READY', 'PAUSED', 'REPORT_READY'])
const FILE_RELEASE_TAG = 'files-compatibility-v1\n'
const STORAGE_MARKER = '.workflow-storage-v1'
const SESSION_RECORDS_NOTE = 'Cross-host session JSONL records (plugin:dsh-dynamic-context/*) are intentionally preserved untouched.'
const WORKFLOW_LEASE_FILE = '.direct-execution.lock'
const BLOBS_TX_LEASE_FILE = '.blobs-tx.lock'
const SWAP_INTENT_FILE = 'continuation.swap-intent.json'
const RESERVED_SWAP_INTENT_FILE = '.pending-convert-swap-intent.json'
const SWAP_INTENT_FORMAT = 'dsh-continuation-swap-intent-v1'
const PRE_CONVERT_PREFIX = 'continuation.pre-convert-'
const MIGRATING_PREFIX = 'continuation.migrating-'
const BROKEN_CONVERT_PREFIX = '.pending-convert-broken-'
const MIGRATING_DIR_RE = /^continuation\.migrating-[0-9a-f]{8}-[0-9a-f]{3,4}(?:-[0-9a-f]{4}){0,2}(?:-[0-9a-f]{12})?$/
const PRE_CONVERT_DIR_RE = /^continuation\.pre-convert-[0-9a-f]{8}-[0-9a-f]{3,4}(?:-[0-9a-f]{4}){0,2}(?:-[0-9a-f]{12})?$/
const BROKEN_CONVERT_DIR_RE = /^\.pending-convert-broken-[0-9a-f]{8}-[0-9a-f]{3,4}(?:-[0-9a-f]{4}){0,2}(?:-[0-9a-f]{12})?$/
const ARTIFACT_OWNER_PREFIX = '.pending-convert-artifact.'
const ARTIFACT_OWNER_SUFFIX = '.json'
const ARTIFACT_OWNER_FORMAT = 'dsh-conversion-artifact-v1'
const CONVERT_SWAP_EPOCH_TX_PREFIX = 'convert-swap-'
const CONVERT_ROLLBACK_EPOCH_TX_PREFIX = 'convert-rollback-'
const SHA256_HEX_RE = /^[a-f0-9]{64}$/

function isConversionOwnedEpochTxId(txId) {
  return typeof txId === 'string' && (
    txId.startsWith(CONVERT_SWAP_EPOCH_TX_PREFIX)
    || txId.startsWith(CONVERT_ROLLBACK_EPOCH_TX_PREFIX)
  )
}
const DETERMINISTIC_CONTINUATION_INVALID_CODES = new Set([
  'ENOENT',
  'ENOTDIR',
  'EISDIR',
  'DIRECT_NO_SAFE_CHECKPOINT',
  'DIRECT_JOURNAL_INVALID_JSON',
  'DIRECT_JOURNAL_CHECKSUM',
  'DIRECT_JOURNAL_SEQUENCE',
  'DIRECT_JOURNAL_CHAIN',
  'DIRECT_JOURNAL_UNCOMMITTED_TAIL',
  'DIRECT_JOURNAL_REFERENCE_INVALID',
  'DIRECT_CHECKPOINT_HASH_MISMATCH',
  'DIRECT_CHECKPOINT_SCOPE_MISMATCH',
  'DIRECT_RECOVERY_TRACE_DIVERGED',
])
const WORKFLOW_LEASE_CODES = Object.freeze({
  busy: 'DIRECT_EXECUTION_LEASE_HELD',
  invalid: 'LOCK_OWNERSHIP_CHANGED',
  unavailable: 'DIRECT_EXECUTION_LEASE_UNAVAILABLE',
})
const LEASE_UUID_RE = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/
const LEASE_INCOMPLETE_GRACE_MS = 5000
const SLEEP_CELL = new Int32Array(new SharedArrayBuffer(4))

function sleepSync(ms) {
  if (ms > 0) Atomics.wait(SLEEP_CELL, 0, 0, ms)
}

function readLinuxProcessStartToken(pid) {
  if (process.platform !== 'linux') return undefined
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8')
    return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]
  } catch {
    return undefined
  }
}

function localLeaseIdentity() {
  const owner = { host: os.hostname(), pid: process.pid }
  if (process.platform === 'linux') {
    try { owner.boot = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim() } catch {}
    try { owner.pidNamespace = fs.readlinkSync('/proc/self/ns/pid') } catch {}
    try { owner.machine = fs.readFileSync('/etc/machine-id', 'utf8').trim() } catch {}
    owner.start = readLinuxProcessStartToken(process.pid)
  }
  return owner
}

function isOwnerRecordStaleReadOnly(prior) {
  const current = localLeaseIdentity()
  const priorBoot = prior.boot ?? prior.bootId
  const sameKernel = process.platform === 'linux' && current.boot && priorBoot === current.boot
  if (!sameKernel) {
    if (prior.machine && current.machine && prior.machine !== current.machine) return false
    if (prior.host !== current.host && !(prior.machine && prior.machine === current.machine)) return false
    if (priorBoot && current.boot && priorBoot !== current.boot) return true
  }
  if (prior.pidNamespace !== current.pidNamespace) return false
  try {
    process.kill(prior.pid, 0)
  } catch (error) {
    return error?.code === 'ESRCH'
  }
  if (prior.pid === current.pid) return false
  if (prior.start) {
    const start = readLinuxProcessStartToken(prior.pid)
    if (start && prior.start !== start) return true
  }
  return false
}

function isLeaseSentinelActiveReadOnly(lockPath) {
  const sentinel = lockPath + '.owner'
  let fd
  try {
    fd = openNoFollow(sentinel, fs.constants.O_RDONLY)
  } catch (error) {
    if (error?.code === 'ENOENT') return false
    if (error?.code === 'ELOOP' || error?.code === 'WORKFLOW_STORAGE_UNSAFE_FILE') {
      throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', sentinel)
    }
    throw error
  }
  try {
    const stat = fs.fstatSync(fd, { bigint: true })
    if (!stat.isFile() || stat.size > 4096n) return false
    const raw = fs.readFileSync(fd, 'utf8')
    let data
    try {
      data = JSON.parse(raw)
    } catch {
      return Date.now() - Number(stat.mtimeMs) < LEASE_INCOMPLETE_GRACE_MS
    }
    if (!data || typeof data !== 'object') return false
    if (data.aborted === true) return false
    if (!LEASE_UUID_RE.test(data.token) || !Number.isSafeInteger(data.pid) || data.pid < 1 || !data.host) {
      return false
    }
    return !isOwnerRecordStaleReadOnly(data)
  } finally {
    fs.closeSync(fd)
  }
}

function hasActiveFilesWriterLease(workflowDir, { checkWorkflowLease = true } = {}) {
  if (!workflowDir) return false
  if (isLeaseSentinelActiveReadOnly(path.join(workflowDir, BLOBS_TX_LEASE_FILE))) return true
  if (checkWorkflowLease && isLeaseSentinelActiveReadOnly(path.join(workflowDir, WORKFLOW_LEASE_FILE))) return true
  return false
}

function isDeterministicContinuationInvalidError(error) {
  if (!error) return false
  if (error instanceof SyntaxError) return true
  return typeof error.code === 'string' && DETERMINISTIC_CONTINUATION_INVALID_CODES.has(error.code)
}

function inspectPublicSwapIntentFile(intentFile, { allowDirectory = false } = {}) {
  const st = fs.lstatSync(intentFile, { throwIfNoEntry: false, bigint: true })
  if (!st) return null
  if (st.isSymbolicLink()) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', intentFile)
  }
  if (st.isDirectory()) {
    if (allowDirectory && fs.realpathSync(intentFile) === intentFile) return null
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', intentFile)
  }
  if (!st.isFile() || st.nlink !== 1n || fs.realpathSync(intentFile) !== intentFile) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', intentFile)
  }
  let rawBytes
  try {
    rawBytes = fs.readFileSync(intentFile)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR' || error?.code === 'EISDIR') return null
    throw error
  }
  let parsed = null
  try {
    const candidate = JSON.parse(rawBytes.toString('utf8'))
    parsed = (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) ? candidate : null
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error
  }
  const validDoc = isValidSwapIntentDoc(parsed)
  return {
    file: intentFile,
    dev: String(st.dev),
    ino: String(st.ino),
    sha256: sha256(rawBytes),
    doc: validDoc ? parsed : null,
    validDoc,
  }
}

function readSwapIntentIfPresent(intentFile, { allowDirectory = false } = {}) {
  const st = fs.lstatSync(intentFile, { throwIfNoEntry: false })
  if (!st) return null
  if (st.isSymbolicLink()) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', intentFile)
  }
  if (st.isDirectory()) {
    if (allowDirectory && fs.realpathSync(intentFile) === intentFile) return null
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', intentFile)
  }
  if (!st.isFile() || st.nlink !== 1 || fs.realpathSync(intentFile) !== intentFile) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', intentFile)
  }
  let raw
  try {
    raw = fs.readFileSync(intentFile, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR' || error?.code === 'EISDIR') return null
    throw error
  }
  try {
    const parsed = JSON.parse(raw)
    return (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) ? parsed : null
  } catch (error) {
    if (error instanceof SyntaxError) return null
    throw error
  }
}

function isValidConverterArtifactDirName(dirName, kind) {
  if (typeof dirName !== 'string' || !dirName) return false
  if (kind === 'staging') return MIGRATING_DIR_RE.test(dirName)
  if (kind === 'pre-convert') return PRE_CONVERT_DIR_RE.test(dirName)
  if (kind === 'broken') return BROKEN_CONVERT_DIR_RE.test(dirName)
  if (kind === 'swap-intent') return dirName === SWAP_INTENT_FILE
  return false
}

function isValidSwapIntentDoc(doc) {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return false
  if (doc.schema !== 1) return false
  if (Object.hasOwn(doc, 'format') && doc.format !== SWAP_INTENT_FORMAT) return false
  if (doc.live !== 'continuation') return false
  if (!isValidConverterArtifactDirName(doc.staging, 'staging')) return false
  if (!isValidConverterArtifactDirName(doc.backup, 'pre-convert')) return false
  if (!Object.hasOwn(doc, 'expectedHeadChecksum')) return false
  if (
    doc.expectedHeadChecksum !== null
    && (typeof doc.expectedHeadChecksum !== 'string' || !SHA256_HEX_RE.test(doc.expectedHeadChecksum))
  ) {
    return false
  }
  if (Object.hasOwn(doc, 'swapEpochTxId') && doc.swapEpochTxId !== null) {
    if (!isConversionOwnedEpochTxId(doc.swapEpochTxId)) {
      return false
    }
  }
  if (Object.hasOwn(doc, 'swapEpochOddSeq') && doc.swapEpochOddSeq !== null) {
    if (!Number.isSafeInteger(doc.swapEpochOddSeq) || doc.swapEpochOddSeq < 1 || doc.swapEpochOddSeq % 2 !== 1) {
      return false
    }
  }
  for (const idKey of ['stagingDev', 'stagingIno', 'backupDev', 'backupIno']) {
    if (Object.hasOwn(doc, idKey) && doc[idKey] !== null) {
      if (normalizeOptionalUintId(doc[idKey]).invalid) return false
    }
  }
  if (typeof doc.createdAt !== 'string' || !doc.createdAt) return false
  return true
}

function normalizeOptionalUintId(value) {
  if (value === undefined || value === null) return { present: false, invalid: false, value: null }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) return { present: true, invalid: true, value: null }
    return { present: true, invalid: false, value: String(value) }
  }
  if (typeof value === 'string' && /^\d+$/.test(value)) {
    return { present: true, invalid: false, value: value.replace(/^0+(?=\d)/, '') }
  }
  return { present: true, invalid: true, value: null }
}

function statOwnedArtifactDirIdentity(dirPath) {
  const st = fs.lstatSync(dirPath, { bigint: true })
  if (st.isSymbolicLink() || !st.isDirectory() || fs.realpathSync(dirPath) !== dirPath) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', dirPath)
  }
  return {
    dev: String(st.dev),
    ino: String(st.ino),
  }
}

function matchesArtifactDirIdentity(st, expectedIdentity) {
  if (!st || !expectedIdentity) return false
  if (expectedIdentity.dev !== null && expectedIdentity.dev !== undefined && String(st.dev) !== expectedIdentity.dev) {
    return false
  }
  if (expectedIdentity.ino !== null && expectedIdentity.ino !== undefined && String(st.ino) !== expectedIdentity.ino) {
    return false
  }
  return true
}

function matchesIntentDirIdentity(dirStat, intent, kind) {
  const devField = kind === 'staging' ? intent?.stagingDev : intent?.backupDev
  const inoField = kind === 'staging' ? intent?.stagingIno : intent?.backupIno
  const expectedDev = normalizeOptionalUintId(devField)
  const expectedIno = normalizeOptionalUintId(inoField)
  if (expectedDev.invalid || expectedIno.invalid) return false
  if (expectedDev.present && String(dirStat.dev) !== expectedDev.value) return false
  if (expectedIno.present && String(dirStat.ino) !== expectedIno.value) return false
  return true
}

function expectedNamesFromSwapIntentMarker(marker) {
  if (!marker || marker.kind !== 'swap-intent') return null
  const opStaging = typeof marker.opId === 'string' && isValidConverterArtifactDirName(`${MIGRATING_PREFIX}${marker.opId}`, 'staging')
    ? `${MIGRATING_PREFIX}${marker.opId}`
    : null
  const opBackup = typeof marker.opId === 'string' && isValidConverterArtifactDirName(`${PRE_CONVERT_PREFIX}${marker.opId}`, 'pre-convert')
    ? `${PRE_CONVERT_PREFIX}${marker.opId}`
    : null
  const stagingName = marker.stagingName ?? opStaging
  const backupName = marker.backupName ?? opBackup
  return { stagingName, backupName }
}

function matchesSwapIntentIdentity(inspected, expectedIdentity) {
  if (!inspected || !expectedIdentity) return false
  if (expectedIdentity.dev !== null && expectedIdentity.dev !== undefined && inspected.dev !== expectedIdentity.dev) return false
  if (expectedIdentity.ino !== null && expectedIdentity.ino !== undefined && inspected.ino !== expectedIdentity.ino) return false
  if (expectedIdentity.sha256 !== null && expectedIdentity.sha256 !== undefined && inspected.sha256 !== expectedIdentity.sha256) return false
  return true
}

function matchesPublicIntentOwnerMarker(inspected, marker) {
  if (!inspected || !inspected.validDoc || !marker || marker.kind !== 'swap-intent') {
    return false
  }
  const hasCompleteFileIdentity = marker.targetDev !== null
    && marker.targetIno !== null
    && marker.targetSha256 !== null
  if (marker.targetDev !== null && inspected.dev !== marker.targetDev) return false
  if (marker.targetIno !== null && inspected.ino !== marker.targetIno) return false
  if (marker.targetSha256 !== null && inspected.sha256 !== marker.targetSha256) return false
  const expected = expectedNamesFromSwapIntentMarker(marker)
  if (marker.stagingName !== null && inspected.doc.staging !== marker.stagingName) return false
  if (marker.backupName !== null && inspected.doc.backup !== marker.backupName) return false
  if (!hasCompleteFileIdentity) {
    if (!expected?.stagingName || !expected?.backupName) return false
    if (inspected.doc.staging !== expected.stagingName || inspected.doc.backup !== expected.backupName) {
      return false
    }
  }
  return true
}

function artifactOwnerMarkerName(dirName) {
  return `${ARTIFACT_OWNER_PREFIX}${dirName}${ARTIFACT_OWNER_SUFFIX}`
}

function writeArtifactOwnerMarker(attemptDir, { attempt, kind, dirName, opId, targetDev = null, targetIno = null }) {
  if (!isValidConverterArtifactDirName(dirName, kind)) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', path.join(attemptDir, String(dirName)))
  }
  const markerPath = path.join(attemptDir, artifactOwnerMarkerName(dirName))
  const existing = fs.lstatSync(markerPath, { throwIfNoEntry: false })
  if (existing?.isSymbolicLink()) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', markerPath)
  }
  const payload = JSON.stringify({
    format: ARTIFACT_OWNER_FORMAT,
    kind,
    attempt,
    dirName,
    opId,
    ...(targetDev !== null && targetDev !== undefined ? { targetDev: String(targetDev) } : {}),
    ...(targetIno !== null && targetIno !== undefined ? { targetIno: String(targetIno) } : {}),
    createdAt: new Date().toISOString(),
  }, null, 2) + '\n'
  atomicWriteFile(markerPath, payload, 0o600)
  return markerPath
}

function removeArtifactOwnerMarker(attemptDir, dirName) {
  const markerPath = path.join(attemptDir, artifactOwnerMarkerName(dirName))
  const st = fs.lstatSync(markerPath, { throwIfNoEntry: false })
  if (!st) return false
  if (st.isSymbolicLink() || !st.isFile()) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', markerPath)
  }
  fs.rmSync(markerPath, { force: true })
  return true
}

function removeOwnedArtifactDir(attemptDir, dirName, { expectedIdentity = null } = {}) {
  // Always unlink the ownership marker + syncDirectory(attemptDir) STRICTLY BEFORE
  // removing the directory so an interruption can NEVER leave a stale marker pointing
  // at a vacated public-named path.
  removeArtifactOwnerMarker(attemptDir, dirName)
  syncDirectory(attemptDir)
  const targetPath = path.join(attemptDir, dirName)
  if (expectedIdentity) {
    const st = fs.lstatSync(targetPath, { throwIfNoEntry: false, bigint: true })
    if (!st) return
    if (st.isSymbolicLink() || !st.isDirectory()) return
    if (!matchesArtifactDirIdentity(st, expectedIdentity)) return
  }
  removeTreeForce(targetPath)
}

function removeOwnedSwapIntent(attemptDir, intentFile, { expectedIdentity = null } = {}) {
  if (!intentFile) return
  if (path.basename(intentFile) === SWAP_INTENT_FILE) {
    // Unlink the legacy owner marker FIRST and fsync attemptDir so an interruption
    // between unlinks can NEVER leave a stale marker behind to claim a replacement public blob.
    removeArtifactOwnerMarker(attemptDir, SWAP_INTENT_FILE)
    syncDirectory(attemptDir)
    const inspected = inspectPublicSwapIntentFile(intentFile, { allowDirectory: true })
    if (!inspected || !inspected.validDoc) return
    if (expectedIdentity && !matchesSwapIntentIdentity(inspected, expectedIdentity)) return
  }
  fs.rmSync(intentFile, { force: true })
}

function readArtifactOwnerMarker(attemptDir, markerName, expectedAttempt) {
  if (
    typeof markerName !== 'string'
    || !markerName.startsWith(ARTIFACT_OWNER_PREFIX)
    || !markerName.endsWith(ARTIFACT_OWNER_SUFFIX)
  ) {
    return null
  }
  const dirName = markerName.slice(ARTIFACT_OWNER_PREFIX.length, -ARTIFACT_OWNER_SUFFIX.length)
  const expectedKind = MIGRATING_DIR_RE.test(dirName)
    ? 'staging'
    : PRE_CONVERT_DIR_RE.test(dirName)
      ? 'pre-convert'
      : BROKEN_CONVERT_DIR_RE.test(dirName)
        ? 'broken'
        : dirName === SWAP_INTENT_FILE
          ? 'swap-intent'
          : null
  if (!expectedKind) return null

  const markerPath = path.join(attemptDir, markerName)
  const st = fs.lstatSync(markerPath, { throwIfNoEntry: false })
  if (!st) return null
  if (st.isSymbolicLink() || !st.isFile() || st.nlink !== 1 || fs.realpathSync(markerPath) !== markerPath) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', markerPath)
  }
  let raw
  try {
    raw = fs.readFileSync(markerPath, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR' || error?.code === 'EISDIR') return null
    throw error
  }
  let doc
  try {
    doc = JSON.parse(raw)
  } catch (error) {
    if (error instanceof SyntaxError) return null
    throw error
  }
  const expectedDirName = expectedKind === 'staging'
    ? `${MIGRATING_PREFIX}${doc?.opId}`
    : expectedKind === 'pre-convert'
      ? `${PRE_CONVERT_PREFIX}${doc?.opId}`
      : expectedKind === 'broken'
        ? `${BROKEN_CONVERT_PREFIX}${doc?.opId}`
        : SWAP_INTENT_FILE
  if (
    !doc
    || typeof doc !== 'object'
    || Array.isArray(doc)
    || doc.format !== ARTIFACT_OWNER_FORMAT
    || doc.kind !== expectedKind
    || doc.attempt !== expectedAttempt
    || doc.dirName !== dirName
    || typeof doc.opId !== 'string'
    || !doc.opId
    || doc.dirName !== expectedDirName
  ) {
    return null
  }
  const targetDev = normalizeOptionalUintId(doc.targetDev)
  const targetIno = normalizeOptionalUintId(doc.targetIno)
  if (targetDev.invalid || targetIno.invalid) return null
  let targetSha256 = null
  if (doc.targetSha256 !== undefined && doc.targetSha256 !== null) {
    if (typeof doc.targetSha256 !== 'string' || !SHA256_HEX_RE.test(doc.targetSha256)) return null
    targetSha256 = doc.targetSha256
  }
  let stagingName = null
  if (doc.stagingName !== undefined && doc.stagingName !== null) {
    if (!isValidConverterArtifactDirName(doc.stagingName, 'staging')) return null
    stagingName = doc.stagingName
  }
  let backupName = null
  if (doc.backupName !== undefined && doc.backupName !== null) {
    if (!isValidConverterArtifactDirName(doc.backupName, 'pre-convert')) return null
    backupName = doc.backupName
  }
  return {
    markerName,
    markerPath,
    kind: expectedKind,
    dirName,
    opId: doc.opId,
    targetDev: targetDev.value,
    targetIno: targetIno.value,
    targetSha256,
    stagingName,
    backupName,
  }
}

function discoverOwnedConversionArtifacts(attemptDir, attemptName, entries, { ownedSwapEpoch = null } = {}) {
  const entrySet = new Set(entries)
  const ownedPreConvert = new Set()
  const ownedMigrating = new Set()
  const ownedBroken = new Set()
  const ownedDirIdentities = new Map()
  const rejectedDirNames = new Set()
  const ownedMarkers = []
  const orphanOwnerMarkers = []
  let publicIntentOwnerMarker = null

  // 1. Any strict converter-named artifact backed by a verified reserved sibling
  //    ownership marker (.pending-convert-artifact.<name>.json) is converter-owned,
  //    subject to exact directory type and recorded (dev, ino) identity match.
  for (const name of entries) {
    if (!name.startsWith(ARTIFACT_OWNER_PREFIX) || !name.endsWith(ARTIFACT_OWNER_SUFFIX)) continue
    const marker = readArtifactOwnerMarker(attemptDir, name, attemptName)
    if (!marker) continue
    ownedMarkers.push(marker)
    if (entrySet.has(marker.dirName)) {
      if (marker.kind === 'swap-intent') {
        publicIntentOwnerMarker = marker
      } else {
        const targetPath = path.join(attemptDir, marker.dirName)
        const targetStat = fs.lstatSync(targetPath, { throwIfNoEntry: false, bigint: true })
        if (!targetStat) {
          orphanOwnerMarkers.push(marker)
        } else if (targetStat.isSymbolicLink()) {
          throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', targetPath)
        } else if (!targetStat.isDirectory()) {
          // A directory ownership marker NEVER claims a regular file at a vacated path.
          orphanOwnerMarkers.push(marker)
          rejectedDirNames.add(marker.dirName)
        } else if (fs.realpathSync(targetPath) !== targetPath) {
          throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', targetPath)
        } else if (
          (marker.targetDev !== null && String(targetStat.dev) !== marker.targetDev)
          || (marker.targetIno !== null && String(targetStat.ino) !== marker.targetIno)
        ) {
          // Stale directory ownership marker does not match the live directory's (dev, ino):
          // remove ONLY the stale marker and NEVER claim or delete a replacement user directory.
          orphanOwnerMarkers.push(marker)
          rejectedDirNames.add(marker.dirName)
        } else {
          if (marker.kind === 'pre-convert') ownedPreConvert.add(marker.dirName)
          else if (marker.kind === 'staging') ownedMigrating.add(marker.dirName)
          else if (marker.kind === 'broken') ownedBroken.add(marker.dirName)
          ownedDirIdentities.set(marker.dirName, {
            dev: String(targetStat.dev),
            ino: String(targetStat.ino),
          })
        }
      }
    } else {
      orphanOwnerMarkers.push(marker)
    }
  }

  // 2. Any reserved dot-prefixed quarantine directory (.pending-convert-broken-<uuid>)
  //    cannot be created via public blob APIs and is always converter-owned.
  for (const name of entries) {
    if (!BROKEN_CONVERT_DIR_RE.test(name)) continue
    const brokenPath = path.join(attemptDir, name)
    const brokenStat = fs.lstatSync(brokenPath, { throwIfNoEntry: false, bigint: true })
    if (brokenStat?.isSymbolicLink()) {
      throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', brokenPath)
    }
    ownedBroken.add(name)
    if (brokenStat?.isDirectory() && !ownedDirIdentities.has(name)) {
      ownedDirIdentities.set(name, {
        dev: String(brokenStat.dev),
        ino: String(brokenStat.ino),
      })
    }
  }

  // 3. Resolve converter-owned swap intent strictly from unforgeable authority:
  //    - Reserved .pending-convert-swap-intent.json (cannot be written via public DshBlobStore), OR
  //    - Legacy public continuation.swap-intent.json ONLY when it parses as a valid converter
  //      swap-intent AND is directly authenticated by either a matching reserved owner marker
  //      (including targetDev/targetIno/targetSha256 if recorded, or exact match on ALL claimed
  //      names when file identity is absent) OR a converter-owned odd .blobs-tx.epoch.
  //      NEVER infer ownership solely from two public paths!
  let hasIntent = false
  let intentFile = null
  let intent = null
  let intentIdentity = null
  let intentAuthSource = null
  if (entrySet.has(RESERVED_SWAP_INTENT_FILE)) {
    const reservedIntentFile = path.join(attemptDir, RESERVED_SWAP_INTENT_FILE)
    const parsedReserved = readSwapIntentIfPresent(reservedIntentFile)
    hasIntent = true
    intentFile = reservedIntentFile
    intent = isValidSwapIntentDoc(parsedReserved) ? parsedReserved : null
    intentAuthSource = 'reserved'
    if (publicIntentOwnerMarker) {
      orphanOwnerMarkers.push(publicIntentOwnerMarker)
    }
  } else if (entrySet.has(SWAP_INTENT_FILE)) {
    const publicIntentFile = path.join(attemptDir, SWAP_INTENT_FILE)
    const inspectedPublic = inspectPublicSwapIntentFile(publicIntentFile, { allowDirectory: true })
    const validPublicDoc = Boolean(inspectedPublic?.validDoc)
    const parsedPublic = validPublicDoc ? inspectedPublic.doc : null
    const matchesOwnedSwapEpoch = Boolean(
      validPublicDoc
      && ownedSwapEpoch
      && ownedSwapEpoch.attempt === attemptName
      && ownedSwapEpoch.txId === parsedPublic.swapEpochTxId
      && ownedSwapEpoch.oddSeq === parsedPublic.swapEpochOddSeq,
    )
    const matchesOwnerMarker = Boolean(
      publicIntentOwnerMarker
      && matchesPublicIntentOwnerMarker(inspectedPublic, publicIntentOwnerMarker),
    )
    if (matchesOwnerMarker || matchesOwnedSwapEpoch) {
      hasIntent = true
      intentFile = publicIntentFile
      intent = parsedPublic
      intentAuthSource = matchesOwnedSwapEpoch ? 'public-epoch' : 'public-marker'
      intentIdentity = {
        dev: inspectedPublic.dev,
        ino: inspectedPublic.ino,
        sha256: inspectedPublic.sha256,
      }
    } else if (publicIntentOwnerMarker) {
      // Stale swap-intent owner marker does not match the live public blob:
      // remove ONLY the stale marker and NEVER claim or delete the user's blob.
      orphanOwnerMarkers.push(publicIntentOwnerMarker)
    }
  }

  // 4. Any strict converter-named directory explicitly referenced by a valid,
  //    unforgeably authenticated converter-owned swap-intent is also converter-owned,
  //    PROVIDED:
  //    - the target exists as a real directory (never a regular file),
  //    - it was not already rejected by a mismatched directory ownership marker,
  //    - any (dev, ino) recorded in the swap-intent matches the live directory, AND
  //    - when the swap-intent is a legacy public descriptor (authenticated only by a
  //      swap-intent owner marker), that exact name is explicitly authorized by the marker.
  if (intent) {
    const publicMarkerNames = intentAuthSource === 'public-marker'
      ? expectedNamesFromSwapIntentMarker(publicIntentOwnerMarker)
      : null
    const maybeClaimIntentDir = (dirName, kind) => {
      if (!isValidConverterArtifactDirName(dirName, kind) || !entrySet.has(dirName)) return
      if (rejectedDirNames.has(dirName)) return
      if (intentAuthSource === 'public-marker') {
        const authorizedName = kind === 'staging' ? publicMarkerNames?.stagingName : publicMarkerNames?.backupName
        if (!authorizedName || authorizedName !== dirName) return
      }
      const targetPath = path.join(attemptDir, dirName)
      const targetStat = fs.lstatSync(targetPath, { throwIfNoEntry: false, bigint: true })
      if (!targetStat) return
      if (targetStat.isSymbolicLink()) {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', targetPath)
      }
      if (!targetStat.isDirectory()) return
      if (fs.realpathSync(targetPath) !== targetPath) {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', targetPath)
      }
      if (!matchesIntentDirIdentity(targetStat, intent, kind)) return
      if (kind === 'staging') ownedMigrating.add(dirName)
      else ownedPreConvert.add(dirName)
      if (!ownedDirIdentities.has(dirName)) {
        ownedDirIdentities.set(dirName, {
          dev: String(targetStat.dev),
          ino: String(targetStat.ino),
        })
      }
    }
    maybeClaimIntentDir(intent.staging, 'staging')
    maybeClaimIntentDir(intent.backup, 'pre-convert')
  }

  return {
    hasIntent,
    intentFile,
    intent,
    intentIdentity,
    preConvertNames: [...ownedPreConvert].sort(),
    migratingNames: [...ownedMigrating].sort(),
    brokenNames: [...ownedBroken].sort(),
    ownedDirIdentities,
    ownedMarkers,
    orphanOwnerMarkers,
  }
}

function findConversionOwnedSwapEpoch(workflowDir, epoch) {
  if (!epoch?.exists || epoch.seq % 2 === 0 || epoch.state !== null) return null
  if (!isConversionOwnedEpochTxId(epoch.txId)) return null
  const realWorkflowDir = fs.realpathSync(path.resolve(workflowDir))
  const matches = []
  for (const entry of fs.readdirSync(realWorkflowDir, { withFileTypes: true })) {
    if (!entry.name.startsWith('attempt_')) continue
    const attemptDir = path.join(realWorkflowDir, entry.name)
    const attemptStat = fs.lstatSync(attemptDir, { throwIfNoEntry: false })
    if (!attemptStat) continue
    if (attemptStat.isSymbolicLink()) throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', attemptDir)
    if (!attemptStat.isDirectory()) continue

    const reservedIntentFile = path.join(attemptDir, RESERVED_SWAP_INTENT_FILE)
    const publicIntentFile = path.join(attemptDir, SWAP_INTENT_FILE)
    let intentFile = null
    let intent = null
    const reservedStat = fs.lstatSync(reservedIntentFile, { throwIfNoEntry: false })
    if (reservedStat) {
      const reservedIntent = readSwapIntentIfPresent(reservedIntentFile)
      if (reservedIntent && isValidSwapIntentDoc(reservedIntent)) {
        intentFile = reservedIntentFile
        intent = reservedIntent
      }
    } else {
      const publicIntent = readSwapIntentIfPresent(publicIntentFile, { allowDirectory: true })
      if (publicIntent && isValidSwapIntentDoc(publicIntent)) {
        intentFile = publicIntentFile
        intent = publicIntent
      }
    }
    if (!intent) continue
    if (
      intent.swapEpochTxId !== epoch.txId
      || intent.swapEpochOddSeq !== epoch.seq
    ) {
      continue
    }
    const stagingPath = path.join(attemptDir, intent.staging)
    const backupPath = path.join(attemptDir, intent.backup)
    const livePath = path.join(attemptDir, 'continuation')
    const stagingStat = fs.lstatSync(stagingPath, { throwIfNoEntry: false })
    const backupStat = fs.lstatSync(backupPath, { throwIfNoEntry: false })
    const liveStat = fs.lstatSync(livePath, { throwIfNoEntry: false })
    if (stagingStat?.isSymbolicLink()) throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', stagingPath)
    if (backupStat?.isSymbolicLink()) throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', backupPath)
    if (liveStat?.isSymbolicLink()) throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', livePath)
    const hasStaging = Boolean(stagingStat?.isDirectory() && fs.realpathSync(stagingPath) === stagingPath)
    const hasBackup = Boolean(backupStat?.isDirectory() && fs.realpathSync(backupPath) === backupPath)
    const hasLive = Boolean(liveStat?.isDirectory() && fs.realpathSync(livePath) === livePath)
    if (!hasStaging && !hasBackup && !hasLive) continue
    matches.push({
      attempt: entry.name,
      attemptDir,
      intentFile,
      intent,
      oddSeq: epoch.seq,
      txId: epoch.txId,
    })
  }
  return matches.length === 1 ? matches[0] : null
}

function assertFilesBlobsTxEpochClean(workflowDir, { allowConversionSwap = false } = {}) {
  const current = readBlobsTxEpoch(workflowDir)
  if (current.state === 'rollback_failed') {
    throw fail('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', `rollback_failed blobs-tx epoch ${current.seq}`)
  }
  if (current.seq % 2 === 0) return current
  if (allowConversionSwap && findConversionOwnedSwapEpoch(workflowDir, current)) {
    return current
  }
  return assertBlobsTxEpochClean(workflowDir)
}

function checkFilesBlobsTxEpochReadOnly(workflowDir, { allowActiveWriter = false, allowConversionSwap = false } = {}) {
  const current = readBlobsTxEpoch(workflowDir)
  if (current.state === 'rollback_failed') {
    throw fail('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', `rollback_failed blobs-tx epoch ${current.seq}`)
  }
  if (current.seq % 2 === 0) return current
  if (allowConversionSwap && findConversionOwnedSwapEpoch(workflowDir, current)) {
    return current
  }
  if (!allowActiveWriter || !isLeaseSentinelActiveReadOnly(path.join(workflowDir, BLOBS_TX_LEASE_FILE))) {
    return assertFilesBlobsTxEpochClean(workflowDir)
  }
  return current
}

function finalizeDryRunFilesBlobsTxEpoch(workflowDir, epochBefore, { allowConversionSwap = false } = {}) {
  let current = checkFilesBlobsTxEpochReadOnly(workflowDir, { allowActiveWriter: true, allowConversionSwap })
  const isIdleConversionSwap = epoch =>
    allowConversionSwap
    && epoch.seq % 2 !== 0
    && !isLeaseSentinelActiveReadOnly(path.join(workflowDir, BLOBS_TX_LEASE_FILE))
    && Boolean(findConversionOwnedSwapEpoch(workflowDir, epoch))
  if (current.seq % 2 !== 0 && !isIdleConversionSwap(current)) {
    for (const delayMs of ACTIVE_LEASE_HEAD_WAIT_MS) {
      sleepSync(delayMs)
      current = checkFilesBlobsTxEpochReadOnly(workflowDir, { allowActiveWriter: true, allowConversionSwap })
      if (current.seq % 2 === 0 || isIdleConversionSwap(current)) break
    }
    if (current.seq % 2 !== 0 && !isIdleConversionSwap(current)) {
      current = checkFilesBlobsTxEpochReadOnly(workflowDir, { allowActiveWriter: true, allowConversionSwap })
      if (current.seq % 2 !== 0 && !isIdleConversionSwap(current)) {
        throw fail(
          'DIRECT_EXECUTION_LEASE_HELD',
          `${workflowDir}: active files blob transaction in progress (epoch ${current.seq})`,
        )
      }
    }
  }
  return {
    epochAfter: current,
    epochChanged: Boolean(epochBefore && !sameBlobsTxEpoch(epochBefore, current)),
  }
}

const PACKAGE_ROOT = path.resolve(fileURLToPath(new URL('../', import.meta.url)))

let cachedRecoveryBuilds = null
function loadRecoveryBuilds() {
  if (!cachedRecoveryBuilds) {
    cachedRecoveryBuilds = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'recovery-compatibility.json'), 'utf8'))
  }
  return cachedRecoveryBuilds
}

function fail(code, message, details) {
  return Object.assign(new Error(message ? `${code}: ${message}` : code), { code, ...(details ? { details } : {}) })
}

const clean = value => JSON.parse(JSON.stringify(value))
const seal = value => { const body = clean(value); return { ...body, checksum: digest(body) } }
const encodeSealed = value => Buffer.from(JSON.stringify(seal(value)) + '\n', 'utf8')

function decodeSealed(bytes, label = 'journal') {
  let parsed
  try {
    parsed = JSON.parse(Buffer.isBuffer(bytes) ? bytes.toString('utf8') : String(bytes))
  } catch {
    throw fail('DIRECT_JOURNAL_INVALID_JSON', label)
  }
  if (!parsed || typeof parsed !== 'object' || parsed.schema !== 1) {
    throw fail('DIRECT_JOURNAL_CHECKSUM', label)
  }
  const { checksum, ...body } = parsed
  if (checksum !== digest(body)) {
    throw fail('DIRECT_JOURNAL_CHECKSUM', label)
  }
  return parsed
}


function atomicWriteFile(file, content, mode = 0o600) {
  const dir = path.dirname(file)
  const tmp = path.join(dir, `.convert-${randomUUID()}.tmp`)
  const fd = fs.openSync(tmp, 'wx', mode)
  try {
    fs.writeFileSync(fd, content)
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  atomicRename(tmp, file)
  syncDirectory(dir)
}

function preserveExistingMode(file) {
  try {
    const stat = fs.lstatSync(file)
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', `Refusing to preserve mode of non-regular file: ${file}`)
    }
    return stat.mode & 0o777
  } catch (error) {
    if (error?.code === 'WORKFLOW_STORAGE_UNSAFE_FILE') throw error
    return 0o600
  }
}

export function resolveTargetRelease(override) {
  if (override) {
    validateFrozenRelease(override, Object.keys(override.pluginVersions ?? {}))
    return clean(override)
  }
  const unitflowPkg = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'package.json'), 'utf8'))
  const corePkgPath = fileURLToPath(import.meta.resolve('unitflow-core/package.json'))
  const corePkg = JSON.parse(fs.readFileSync(corePkgPath, 'utf8'))
  const release = {
    workflowCompatibilityEpoch: corePkg.workflowCompatibilityEpoch ?? 1,
    pluginVersions: {
      'dsh-unitflow': unitflowPkg.version,
      'unitflow-core': corePkg.version,
    },
  }
  validateFrozenRelease(release, Object.keys(release.pluginVersions))
  return release
}

function meterIdentity(meter) {
  if (!meter) return null
  if (typeof meter.measure === 'function') {
    return {
      version: meter.version,
      implementation: sha256(Function.prototype.toString.call(meter.measure)),
      observer: meter.observe ? sha256(Function.prototype.toString.call(meter.observe)) : null,
      ...(meter.configurationFingerprint === undefined ? {} : { configurationFingerprint: meter.configurationFingerprint }),
    }
  }
  if (typeof meter.measureInput === 'function' || typeof meter.fingerprint === 'function') {
    const fp = meter.fingerprint?.() ?? null
    return fp ? { fingerprint: fp } : null
  }
  return null
}

function hashExecutionConfig(config, meter, implementation) {
  const limits = config.workflowLimits ?? {}
  const { maxUnits, maxDepth, ...materialLimits } = limits
  const { workflowLimits: _ignored, ...rest } = config
  const executionConfig = { ...rest, workflowLimits: materialLimits }
  return digest({
    config: JSON.parse(JSON.stringify(executionConfig)),
    meter: meterIdentity(meter),
    code: implementation,
  })
}

function normalizeExecutionConfig(config) {
  if (!config) return null
  return validateConfig(config)
}

function normalizeSourceExecutionConfig(config) {
  if (!config) return null
  const cleaned = { ...config }
  for (const retiredKey of RETIRED_TASKGRAPH_KEYS) {
    delete cleaned[retiredKey]
  }
  return validateConfig(cleaned)
}

function withPolicyFileReader(config) {
  if (!config?.rolePolicyFile) return config
  return {
    ...config,
    readFile: file => fs.readFileSync(file, 'utf8'),
    readPolicyFile: file => fs.readFileSync(file, 'utf8'),
  }
}

export function computeDurableConfigHash(config, meter = null, implementation = null, legacy = Array.isArray(implementation)) {
  const normalized = normalizeExecutionConfig(config)
  const effectiveImplementation = implementation ?? resolveTargetRelease().pluginVersions
  return coreDurableConfigHash(withPolicyFileReader(normalized), meter, effectiveImplementation, legacy)
}

function matchesLegacyConfig(savedHash, config, meter, implementation) {
  const normalized = normalizeExecutionConfig(config)
  const prepared = withPolicyFileReader(normalized)
  return (!Array.isArray(implementation) && hashExecutionConfig(hostExecutionConfig(prepared, true), meter, implementation) === savedHash)
    || priorScriptVariants(normalized).some(prior => coreDurableConfigHash(withPolicyFileReader(prior), meter, implementation, true) === savedHash)
}

export function authenticateTaggedCheckpoint(savedHash, config, meter = null, savedPluginVersions) {
  const directHash = computeDurableConfigHash(config, meter, savedPluginVersions)
  if (savedHash === directHash) {
    return {
      authenticated: true,
      matchKind: 'exact-versioned',
      expectedSourceConfigHash: directHash,
    }
  }
  if (matchesLegacyConfig(savedHash, config, meter, savedPluginVersions)) {
    return {
      authenticated: true,
      matchKind: 'legacy-versioned-variant',
      expectedSourceConfigHash: directHash,
    }
  }
  return {
    authenticated: false,
    matchKind: null,
    expectedSourceConfigHash: directHash,
  }
}

export function authenticateUntaggedCheckpoint(savedHash, config, meter = null) {
  const { versionTransition, previousCode = [], permissionInheritanceCode = [] } = loadRecoveryBuilds()
  if (matchesLegacyConfig(savedHash, config, meter, versionTransition.previousCode)) {
    return {
      authenticated: true,
      matchKind: 'versionTransition',
      fallbackPluginVersions: structuredClone(versionTransition.pluginVersions),
      inputsAndPolicyUnchanged: true,
    }
  }
  if (matchesLegacyConfig(savedHash, config, meter, versionTransition.pluginVersions)) {
    return {
      authenticated: true,
      matchKind: 'versionTransitionPluginVersions',
      fallbackPluginVersions: structuredClone(versionTransition.pluginVersions),
      inputsAndPolicyUnchanged: true,
    }
  }
  for (let i = 0; i < previousCode.length; i++) {
    const code = previousCode[i]
    if (matchesLegacyConfig(savedHash, config, meter, code)) {
      return {
        authenticated: true,
        matchKind: `previousCode[${i}]`,
        fallbackPluginVersions: structuredClone(versionTransition.pluginVersions),
        inputsAndPolicyUnchanged: true,
      }
    }
    const indexHash = new Map(code).get('index.mjs')
    if (permissionInheritanceCode.includes(indexHash)
      && config.direct?.runtime?.sandboxMode === 'auto'
      && config.direct?.runtime?.approvalPolicy === 'auto') {
      const prior = structuredClone(config)
      prior.direct.runtime.sandboxMode = 'workspace-write'
      prior.direct.runtime.approvalPolicy = 'ask'
      if (matchesLegacyConfig(savedHash, prior, meter, code)) {
        return {
          authenticated: true,
          matchKind: `permissionInheritance[${i}]`,
          fallbackPluginVersions: structuredClone(versionTransition.pluginVersions),
          inputsAndPolicyUnchanged: false,
          permissionMigration: {
            from: { sandboxMode: 'workspace-write', approvalPolicy: 'ask' },
            to: { sandboxMode: 'auto', approvalPolicy: 'auto' },
          },
        }
      }
    }
  }
  return {
    authenticated: false,
    matchKind: null,
    fallbackPluginVersions: structuredClone(versionTransition.pluginVersions),
  }
}

// ---------------------------------------------------------------------------
// Atomic timestamped backup before any write
// ---------------------------------------------------------------------------

function makeBackupTimestamp() {
  return new Date().toISOString().replace(/[:.]/g, '-')
}

function isInsidePath(parentDir, targetPath) {
  const rel = path.relative(path.resolve(parentDir), path.resolve(targetPath))
  return rel === '' || (!rel.startsWith('..' + path.sep) && rel !== '..' && !path.isAbsolute(rel))
}

function resolveRealOrAncestor(targetPath) {
  const abs = path.resolve(targetPath)
  const suffix = []
  let cursor = abs
  while (!fs.existsSync(cursor)) {
    const parent = path.dirname(cursor)
    if (parent === cursor) break
    suffix.unshift(path.basename(cursor))
    cursor = parent
  }
  const realBase = fs.existsSync(cursor) ? fs.realpathSync(cursor) : cursor
  return suffix.length ? path.join(realBase, ...suffix) : realBase
}

function assertBackupDirOutside(backupDir, workflowDir) {
  if (!backupDir || !workflowDir) return
  const realWorkflow = resolveRealOrAncestor(workflowDir)
  const realBackup = resolveRealOrAncestor(backupDir)
  if (isInsidePath(realWorkflow, realBackup)) {
    throw fail(
      'INVALID_BACKUP_DIRECTORY',
      `Backup directory (${realBackup}) must not be inside workflow directory (${realWorkflow})`,
    )
  }
}

function ensureBackupDirectoryChain(targetDir) {
  const resolved = path.resolve(targetDir)
  const missing = []
  let cursor = resolved
  while (!fs.existsSync(cursor)) {
    const parent = path.dirname(cursor)
    if (parent === cursor) break
    missing.unshift(cursor)
    cursor = parent
  }
  for (const dir of missing) {
    fs.mkdirSync(dir, { mode: 0o700 })
    syncDirectory(path.dirname(dir))
  }
}

function writeSyncedBackupFile(dest, bytes, mode = 0o600) {
  const dir = path.dirname(dest)
  ensureBackupDirectoryChain(dir)
  const fd = fs.openSync(dest, 'wx', mode)
  try {
    fs.writeFileSync(fd, bytes)
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  syncDirectory(dir)
}

function snapshotSqliteForBackup(src, dest) {
  ensureBackupDirectoryChain(path.dirname(dest))
  fs.closeSync(fs.openSync(dest, 'wx', 0o600))
  const sqliteDest = process.platform === 'win32' && dest.length >= 240 && !dest.startsWith('\\\\?\\')
    ? path.win32.toNamespacedPath(dest)
    : dest
  const ro = openReadOnlySqlite(src, { busyTimeoutMs: 5000 })
  try {
    // Source handle is opened SQLITE_OPEN_READONLY; disable query_only so
    // SQLite permits VACUUM INTO writing exclusively to the new backup file.
    ro.exec('PRAGMA query_only=OFF')
    ro.prepare('VACUUM INTO ?').run(sqliteDest)
  } catch (error) {
    try { fs.rmSync(dest, { force: true }) } catch {}
    throw error
  } finally {
    ro.close()
  }
  const fd = fs.openSync(dest, process.platform === 'win32' ? fs.constants.O_RDWR : fs.constants.O_RDONLY)
  try {
    fs.fsyncSync(fd)
    return fs.readFileSync(fd)
  } finally {
    fs.closeSync(fd)
  }
}

function isTransientBackupEntry(name, relDir = '') {
  if (relDir === '') {
    if (
      [
        '.workflow-open.lock',
        '.workflow-open.lock-journal',
        '.workflow-open.lock-wal',
        '.workflow-open.lock-shm',
        '.direct-execution.lock',
        '.blobs-tx.lock',
        '.backup.lock',
        '.backup.lock-journal',
        '.backup.lock-wal',
        '.backup.lock-shm',
        '.workflow.lease',
        '.transaction-graph.lock',
      ].includes(name)
      || name.startsWith('.direct-execution.lock.')
      || name.startsWith('.blobs-tx.lock.')
      || /^(?:\.workflow(?:-.*)?\.lease|\.transaction-graph\.lock)(?:\.gate|\.owner(?:\..*)?)?$/.test(name)
      || name.startsWith('.restore-')
    ) {
      return true
    }
  } else if (relDir === 'recovery') {
    if (
      [
        '.backup.lock',
        '.backup.lock-journal',
        '.backup.lock-wal',
        '.backup.lock-shm',
      ].includes(name)
    ) {
      return true
    }
  }
  return /\.sqlite(?:-wal|-shm|-journal)$/i.test(name)
    || /^\.(?:snapshot-|manifest-|tmp-|convert-.*\.tmp$|exclusive-publish)/.test(name)
}

function readRegularFileNoFollow(filePath, encoding) {
  let fd
  try {
    fd = openNoFollow(filePath, fs.constants.O_RDONLY)
  } catch (error) {
    if (error?.code === 'ELOOP') {
      throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', `Symlink rejected: ${filePath}`)
    }
    throw error
  }
  try {
    const stat = fs.fstatSync(fd)
    if (!stat.isFile()) {
      throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', `Expected regular file: ${filePath}`)
    }
    return encoding ? fs.readFileSync(fd, encoding) : fs.readFileSync(fd)
  } finally {
    fs.closeSync(fd)
  }
}

function assertRegularFileNotSymlink(filePath, missingCode = 'ENOENT') {
  const stat = fs.lstatSync(filePath, { throwIfNoEntry: false })
  if (!stat) throw fail(missingCode, filePath)
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', `Regular file required (symlinks are rejected): ${filePath}`)
  }
  return stat
}

function assertRegularDirNotSymlink(dirPath) {
  const stat = fs.lstatSync(dirPath, { throwIfNoEntry: false })
  if (!stat) throw fail('ENOENT', dirPath)
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', `Regular directory required (symlinks are rejected): ${dirPath}`)
  }
  return stat
}

function assertNoSymlinksInTree(targetPath, relDir = '') {
  const stat = fs.lstatSync(targetPath)
  if (stat.isSymbolicLink()) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', `Symlink rejected in conversion tree: ${targetPath}`)
  }
  if (stat.isDirectory()) {
    for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
      const child = path.join(targetPath, entry.name)
      if (entry.isSymbolicLink()) {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', `Symlink rejected in conversion tree: ${child}`)
      }
      if (isTransientBackupEntry(entry.name, relDir)) continue
      assertNoSymlinksInTree(child, relDir ? `${relDir}/${entry.name}` : entry.name)
    }
    return
  }
  if (!stat.isFile()) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', `Unsupported filesystem entry in conversion tree: ${targetPath}`)
  }
}

function copyTreeForBackup(src, dest, manifestEntries, baseRel = '', relDir = '') {
  const stat = fs.lstatSync(src)
  if (stat.isSymbolicLink()) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', `Refusing to back up or convert symlink: ${src}`)
  }
  if (stat.isDirectory()) {
    ensureBackupDirectoryChain(dest)
    for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
      const childSrc = path.join(src, entry.name)
      if (entry.isSymbolicLink()) {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', `Refusing to back up or convert symlink: ${childSrc}`)
      }
      if (isTransientBackupEntry(entry.name, relDir)) continue
      copyTreeForBackup(
        childSrc,
        path.join(dest, entry.name),
        manifestEntries,
        baseRel ? `${baseRel}/${entry.name}` : entry.name,
        relDir ? `${relDir}/${entry.name}` : entry.name,
      )
    }
    syncDirectory(dest)
    return
  }
  if (!stat.isFile()) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', `Unsupported filesystem entry during backup: ${src}`)
  }
  let bytes
  if (/\.sqlite$/i.test(src)) {
    bytes = snapshotSqliteForBackup(src, dest)
    syncDirectory(path.dirname(dest))
  } else {
    bytes = readRegularFileNoFollow(src)
    writeSyncedBackupFile(dest, bytes, 0o600)
  }
  manifestEntries.push({
    originalPath: src,
    backupRelativePath: baseRel || path.basename(dest),
    bytes: bytes.length,
    sha256: sha256(bytes),
  })
}

function createAtomicBackup({ backupDir, anchorPath, label, targets }) {
  const root = backupDir
    ? path.resolve(backupDir)
    : path.join(path.dirname(path.resolve(anchorPath)), '.dsh-unitflow-convert-backups')
  ensureBackupDirectoryChain(root)
  const snapshotDir = path.join(root, `${label}-${makeBackupTimestamp()}-${randomUUID().slice(0, 8)}`)
  ensureBackupDirectoryChain(snapshotDir)
  const entries = []
  try {
    for (const target of targets) {
      if (!fs.lstatSync(target.path, { throwIfNoEntry: false })) continue
      const dest = path.join(snapshotDir, target.name)
      copyTreeForBackup(target.path, dest, entries, target.name)
    }
    syncDirectory(snapshotDir)
    const manifest = {
      schema: 1,
      tool: 'dsh-unitflow-convert',
      createdAt: new Date().toISOString(),
      label,
      entries,
    }
    atomicWriteFile(path.join(snapshotDir, 'backup-manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 0o600)
    syncDirectory(root)
    return { backupPath: snapshotDir, fileCount: entries.length }
  } catch (error) {
    try { fs.rmSync(snapshotDir, { recursive: true, force: true }) } catch {}
    throw error
  }
}

// ---------------------------------------------------------------------------
// Phase 1 — Profile & cordis.patch.yml migration
// ---------------------------------------------------------------------------

function isLegacyTaskGraphName(name) {
  return typeof name === 'string' && LEGACY_TASKGRAPH_IDS.includes(name)
}

function isLegacyDynamicName(name) {
  return name === LEGACY_DYNAMIC_ID
}

function isTargetName(name) {
  return name === TARGET_PLUGIN_ID
}

function pluginEntryIdentity(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null
  if (typeof entry.name === 'string') return entry.name
  if (typeof entry.id === 'string') return entry.id
  return null
}

function mergeLegacyConfigs({ taskGraphConfig, dynamicConfig, unitflowConfig }) {
  const removedKeys = []
  const removedAllowedTools = []
  const merged = {}

  if (taskGraphConfig && typeof taskGraphConfig === 'object') {
    for (const [key, value] of Object.entries(taskGraphConfig)) {
      if (RETIRED_TASKGRAPH_KEYS.has(key)) {
        removedKeys.push(key)
        continue
      }
      merged[key] = structuredClone(value)
    }
  }

  for (const layer of [dynamicConfig, unitflowConfig]) {
    if (!layer || typeof layer !== 'object') continue
    for (const [key, value] of Object.entries(layer)) {
      if (RETIRED_TASKGRAPH_KEYS.has(key)) {
        removedKeys.push(key)
        continue
      }
      if (key === 'workflowLimits' && merged.workflowLimits && value && typeof value === 'object') {
        merged.workflowLimits = { ...merged.workflowLimits, ...structuredClone(value) }
      } else {
        merged[key] = structuredClone(value)
      }
    }
  }

  if (Array.isArray(merged.allowedTools)) {
    const filtered = []
    for (const toolId of merged.allowedTools) {
      if (typeof toolId === 'string' && toolId.startsWith(RETIRED_TOOL_PREFIX)) {
        removedAllowedTools.push(toolId)
      } else {
        filtered.push(toolId)
      }
    }
    if (removedAllowedTools.length > 0) merged.allowedTools = filtered
  }
  if (Array.isArray(merged.direct?.agentlessTools)) {
    const filteredAgentless = merged.direct.agentlessTools.filter(
      toolId => !(typeof toolId === 'string' && toolId.startsWith(RETIRED_TOOL_PREFIX)),
    )
    if (filteredAgentless.length !== merged.direct.agentlessTools.length) {
      merged.direct = { ...merged.direct, agentlessTools: filteredAgentless }
    }
  }

  // Strictly preserve storageRoot and directory from dynamic-context (or existing unitflow).
  const authoritative = unitflowConfig ?? dynamicConfig
  if (authoritative && typeof authoritative === 'object') {
    if (Object.hasOwn(authoritative, 'storageRoot')) merged.storageRoot = authoritative.storageRoot
    if (Object.hasOwn(authoritative, 'directory')) merged.directory = authoritative.directory
  }

  return { config: merged, removedKeys: [...new Set(removedKeys)], removedAllowedTools }
}

function migratePluginArray(list, stats) {
  if (!Array.isArray(list)) return list
  let taskGraphEntry = null
  let dynamicEntry = null
  let unitflowEntry = null
  let firstLegacyIndex = -1
  let unitflowIndex = -1

  for (let i = 0; i < list.length; i++) {
    const item = list[i]
    const ident = pluginEntryIdentity(item)
    if (isLegacyTaskGraphName(ident)) {
      if (firstLegacyIndex === -1) firstLegacyIndex = i
      taskGraphEntry = item
      stats.legacyEntriesFound.push(ident)
    } else if (isLegacyDynamicName(ident)) {
      if (firstLegacyIndex === -1) firstLegacyIndex = i
      dynamicEntry = item
      stats.legacyEntriesFound.push(ident)
    } else if (isTargetName(ident)) {
      unitflowIndex = i
      unitflowEntry = item
      stats.existingTargetFound = true
    }
  }

  // Recurse into nested structures (insert, children, plugins) on non-legacy entries.
  const out = []
  let insertedMerged = false
  const hasLegacy = Boolean(taskGraphEntry || dynamicEntry)

  if (!hasLegacy && unitflowEntry) {
    // Check if an already-migrated unitflow entry still has retired keys or retired allowedTools.
    const check = mergeLegacyConfigs({ unitflowConfig: unitflowEntry.config })
    if (check.removedKeys.length === 0 && check.removedAllowedTools.length === 0) {
      stats.originalConfigs.push(structuredClone(unitflowEntry.config ?? {}))
      stats.migratedConfigs.push(unitflowEntry.config ?? {})
      for (const item of list) {
        out.push(migrateNestedNode(item, stats))
      }
      return out
    }
  }

  const insertAt = unitflowIndex >= 0 ? unitflowIndex : firstLegacyIndex
  let mergedEntry = null
  if (hasLegacy || unitflowEntry) {
    const preMutationSource = dynamicEntry?.config ?? unitflowEntry?.config ?? taskGraphEntry?.config ?? {}
    stats.originalConfigs.push(structuredClone(preMutationSource))
    const { config, removedKeys, removedAllowedTools } = mergeLegacyConfigs({
      taskGraphConfig: taskGraphEntry?.config,
      dynamicConfig: dynamicEntry?.config,
      unitflowConfig: unitflowEntry?.config,
    })
    stats.removedKeys.push(...removedKeys)
    stats.removedAllowedTools.push(...removedAllowedTools)
    stats.migratedConfigs.push(config)
    if (taskGraphEntry && !dynamicEntry && !unitflowEntry && removedKeys.includes('storageRelative')) {
      const dropped = taskGraphEntry.config?.storageRelative
      stats.warnings.push(
        `Legacy ${pluginEntryIdentity(taskGraphEntry)}-only profile dropped storageRelative`
        + `${dropped ? ` (${dropped})` : ''}; standalone transaction-graph.json ledgers are retired in dsh-unitflow and are not auto-imported.`,
      )
    }
    const template = unitflowEntry ?? dynamicEntry ?? taskGraphEntry
    mergedEntry = { ...structuredClone(template), id: TARGET_PLUGIN_ID }
    if (Object.hasOwn(template, 'name') || Object.hasOwn(mergedEntry, 'name')) {
      mergedEntry.name = TARGET_PLUGIN_ID
    }
    mergedEntry.config = config
    if (hasLegacy || removedKeys.length > 0 || removedAllowedTools.length > 0) {
      stats.changed = true
    }
  }

  for (let i = 0; i < list.length; i++) {
    const item = list[i]
    const ident = pluginEntryIdentity(item)
    if (isLegacyTaskGraphName(ident) || isLegacyDynamicName(ident) || isTargetName(ident)) {
      if (!insertedMerged && i === insertAt && mergedEntry) {
        out.push(mergedEntry)
        insertedMerged = true
      }
      continue
    }
    out.push(migrateNestedNode(item, stats))
  }
  if (!insertedMerged && mergedEntry) out.push(mergedEntry)
  return out
}

function migratePluginMap(mapObj, stats) {
  if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) return mapObj
  const keys = Object.keys(mapObj)
  let taskGraphKey = null
  let dynamicKey = null
  let unitflowKey = null
  for (const key of keys) {
    if (isLegacyTaskGraphName(key)) {
      taskGraphKey = key
      stats.legacyEntriesFound.push(key)
    } else if (isLegacyDynamicName(key)) {
      dynamicKey = key
      stats.legacyEntriesFound.push(key)
    } else if (isTargetName(key)) {
      unitflowKey = key
      stats.existingTargetFound = true
    }
  }
  if (!taskGraphKey && !dynamicKey) {
    if (unitflowKey) {
      stats.originalConfigs.push(structuredClone(mapObj[unitflowKey] ?? {}))
      const check = mergeLegacyConfigs({ unitflowConfig: mapObj[unitflowKey] })
      if (check.removedKeys.length === 0 && check.removedAllowedTools.length === 0) {
        stats.migratedConfigs.push(mapObj[unitflowKey] ?? {})
        return mapObj
      }
      stats.removedKeys.push(...check.removedKeys)
      stats.removedAllowedTools.push(...check.removedAllowedTools)
      stats.migratedConfigs.push(check.config)
      stats.changed = true
      return { ...mapObj, [TARGET_PLUGIN_ID]: check.config }
    }
    return mapObj
  }

  const preMutationSource = dynamicKey
    ? mapObj[dynamicKey]
    : unitflowKey
      ? mapObj[unitflowKey]
      : mapObj[taskGraphKey]
  stats.originalConfigs.push(structuredClone(preMutationSource ?? {}))
  const { config, removedKeys, removedAllowedTools } = mergeLegacyConfigs({
    taskGraphConfig: taskGraphKey ? mapObj[taskGraphKey] : undefined,
    dynamicConfig: dynamicKey ? mapObj[dynamicKey] : undefined,
    unitflowConfig: unitflowKey ? mapObj[unitflowKey] : undefined,
  })
  stats.removedKeys.push(...removedKeys)
  stats.removedAllowedTools.push(...removedAllowedTools)
  stats.migratedConfigs.push(config)
  if (taskGraphKey && !dynamicKey && !unitflowKey && removedKeys.includes('storageRelative')) {
    const dropped = mapObj[taskGraphKey]?.storageRelative
    stats.warnings.push(
      `Legacy ${taskGraphKey}-only profile dropped storageRelative`
      + `${dropped ? ` (${dropped})` : ''}; standalone transaction-graph.json ledgers are retired in dsh-unitflow and are not auto-imported.`,
    )
  }
  stats.changed = true

  const result = {}
  let inserted = false
  for (const key of keys) {
    if (key === taskGraphKey || key === dynamicKey || key === unitflowKey) {
      if (!inserted) {
        result[TARGET_PLUGIN_ID] = config
        inserted = true
      }
      continue
    }
    result[key] = mapObj[key]
  }
  if (!inserted) result[TARGET_PLUGIN_ID] = config
  return result
}

function migrateBundleList(bundles, stats) {
  if (!Array.isArray(bundles)) return bundles
  const hasLegacy = bundles.some(name => isLegacyTaskGraphName(name) || isLegacyDynamicName(name))
  const hasTarget = bundles.some(name => isTargetName(name))
  if (hasTarget) stats.existingTargetFound = true
  if (!hasLegacy) return bundles
  for (const name of bundles) {
    if (isLegacyTaskGraphName(name) || isLegacyDynamicName(name)) stats.legacyEntriesFound.push(name)
  }
  stats.changed = true
  const out = []
  let inserted = false
  for (const name of bundles) {
    if (isLegacyTaskGraphName(name) || isLegacyDynamicName(name) || isTargetName(name)) {
      if (!inserted) {
        out.push(TARGET_PLUGIN_ID)
        inserted = true
      }
      continue
    }
    out.push(name)
  }
  return out
}

function migrateNestedNode(node, stats) {
  if (!node || typeof node !== 'object') return node
  if (Array.isArray(node)) return migratePluginArray(node, stats)
  const copy = { ...node }
  if (Array.isArray(copy.insert)) copy.insert = migratePluginArray(copy.insert, stats)
  if (Array.isArray(copy.children)) copy.children = migratePluginArray(copy.children, stats)
  if (Array.isArray(copy.patches)) copy.patches = migratePluginArray(copy.patches, stats)
  if (Array.isArray(copy.plugins)) copy.plugins = migratePluginArray(copy.plugins, stats)
  else if (copy.plugins && typeof copy.plugins === 'object') copy.plugins = migratePluginMap(copy.plugins, stats)
  if (copy.dsh?.profile && Array.isArray(copy.dsh.profile.bundles)) {
    copy.dsh = {
      ...copy.dsh,
      profile: {
        ...copy.dsh.profile,
        bundles: migrateBundleList(copy.dsh.profile.bundles, stats),
      },
    }
  }
  return copy
}

function parseConfigDocument(filePath) {
  assertRegularFileNotSymlink(filePath, 'CONFIG_FILE_NOT_FOUND')
  const raw = readRegularFileNoFollow(filePath, 'utf8')
  const ext = path.extname(filePath).toLowerCase()
  const format = ext === '.json' ? 'json' : 'yaml'
  const data = format === 'json' ? JSON.parse(raw) : parseYaml(raw)
  return { raw, format, data }
}

function serializeConfigDocument(data, format) {
  if (format === 'json') return JSON.stringify(data, null, 2) + '\n'
  return stringifyYaml(data, { lineWidth: 120 })
}

function extractPluginConfigFromDoc(doc) {
  const stats = { legacyEntriesFound: [], existingTargetFound: false, migratedConfigs: [], removedKeys: [], removedAllowedTools: [], changed: false }
  const walk = node => {
    if (!node || typeof node !== 'object') return
    if (Array.isArray(node)) {
      for (const item of node) {
        const ident = pluginEntryIdentity(item)
        if (isTargetName(ident)) stats.migratedConfigs.push(item.config ?? {})
        else walk(item)
      }
      return
    }
    if (node.plugins && typeof node.plugins === 'object' && !Array.isArray(node.plugins) && Object.hasOwn(node.plugins, TARGET_PLUGIN_ID)) {
      stats.migratedConfigs.push(node.plugins[TARGET_PLUGIN_ID] ?? {})
    }
    for (const key of ['insert', 'children', 'patches', 'plugins']) {
      if (node[key]) walk(node[key])
    }
  }
  walk(doc)
  return stats.migratedConfigs[0] ?? null
}

function verifyMigratedDocument(filePath, expectedStorageRoot, expectedDirectory) {
  const { data } = parseConfigDocument(filePath)
  const legacyRemaining = []
  let targetFound = false
  const scan = node => {
    if (!node || typeof node !== 'object') return
    if (Array.isArray(node)) {
      for (const item of node) {
        const ident = pluginEntryIdentity(item)
        if (isLegacyTaskGraphName(ident) || isLegacyDynamicName(ident)) legacyRemaining.push(ident)
        if (isTargetName(ident)) targetFound = true
        scan(item)
      }
      return
    }
    if (node.plugins && typeof node.plugins === 'object' && !Array.isArray(node.plugins)) {
      for (const k of Object.keys(node.plugins)) {
        if (isLegacyTaskGraphName(k) || isLegacyDynamicName(k)) legacyRemaining.push(k)
        if (isTargetName(k)) targetFound = true
      }
    }
    if (Array.isArray(node.dsh?.profile?.bundles)) {
      for (const b of node.dsh.profile.bundles) {
        if (isLegacyTaskGraphName(b) || isLegacyDynamicName(b)) legacyRemaining.push(b)
        if (isTargetName(b)) targetFound = true
      }
    }
    for (const key of ['insert', 'children', 'patches', 'plugins']) {
      if (node[key]) scan(node[key])
    }
  }
  scan(data)
  if (legacyRemaining.length > 0) {
    throw fail('VERIFY_LEGACY_PLUGIN_REMAINING', `${filePath}: ${legacyRemaining.join(', ')}`)
  }
  const cfg = extractPluginConfigFromDoc(data)
  if (expectedStorageRoot !== undefined && cfg?.storageRoot !== expectedStorageRoot) {
    throw fail('VERIFY_STORAGE_ROOT_CHANGED', `${filePath}: storageRoot mutated during conversion`)
  }
  if (expectedDirectory !== undefined && cfg?.directory !== expectedDirectory) {
    throw fail('VERIFY_DIRECTORY_CHANGED', `${filePath}: directory mutated during conversion`)
  }
  return { verified: true, targetFound, legacyRemaining: [], config: cfg }
}

function convertStructuredConfigFile(filePath, { dryRun = false, backupDir = null, label = 'profile' } = {}) {
  const resolved = path.resolve(filePath)
  assertRegularFileNotSymlink(resolved, 'CONFIG_FILE_NOT_FOUND')
  const { format, data } = parseConfigDocument(resolved)
  const stats = {
    legacyEntriesFound: [],
    existingTargetFound: false,
    originalConfigs: [],
    migratedConfigs: [],
    removedKeys: [],
    removedAllowedTools: [],
    warnings: [],
    changed: false,
  }
  const migrated = migrateNestedNode(data, stats)
  const alreadyMigrated = !stats.changed && stats.existingTargetFound && stats.legacyEntriesFound.length === 0
  const originalConfig = stats.originalConfigs[0] ?? null
  const migratedConfig = stats.migratedConfigs[0] ?? null
  const preservedPaths = migratedConfig ? {
    ...(Object.hasOwn(migratedConfig, 'storageRoot') ? { storageRoot: migratedConfig.storageRoot } : {}),
    ...(Object.hasOwn(migratedConfig, 'directory') ? { directory: migratedConfig.directory } : {}),
  } : {}

  let backup = null
  let verification = null
  if (stats.changed && !dryRun) {
    assertRegularFileNotSymlink(resolved, 'CONFIG_FILE_NOT_FOUND')
    backup = createAtomicBackup({
      backupDir,
      anchorPath: resolved,
      label,
      targets: [{ name: path.basename(resolved), path: resolved }],
    })
    assertRegularFileNotSymlink(resolved, 'CONFIG_FILE_NOT_FOUND')
    const serialized = serializeConfigDocument(migrated, format)
    atomicWriteFile(resolved, serialized, preserveExistingMode(resolved))
    verification = verifyMigratedDocument(
      resolved,
      Object.hasOwn(preservedPaths, 'storageRoot') ? preservedPaths.storageRoot : undefined,
      Object.hasOwn(preservedPaths, 'directory') ? preservedPaths.directory : undefined,
    )
  } else if (!dryRun && alreadyMigrated) {
    verification = verifyMigratedDocument(
      resolved,
      Object.hasOwn(preservedPaths, 'storageRoot') ? preservedPaths.storageRoot : undefined,
      Object.hasOwn(preservedPaths, 'directory') ? preservedPaths.directory : undefined,
    )
  }

  return {
    ok: true,
    file: resolved,
    format,
    dryRun,
    changed: stats.changed,
    alreadyMigrated,
    legacyEntriesFound: [...new Set(stats.legacyEntriesFound)],
    removedKeys: [...new Set(stats.removedKeys)],
    removedAllowedTools: [...new Set(stats.removedAllowedTools)],
    warnings: [...new Set(stats.warnings)],
    preservedPaths,
    originalConfig,
    migratedConfig,
    backup,
    verification,
  }
}

export function convertProfile(profilePath, options = {}) {
  return convertStructuredConfigFile(profilePath, { ...options, label: 'profile' })
}

export function convertCordisPatch(patchPath, options = {}) {
  return convertStructuredConfigFile(patchPath, { ...options, label: 'cordis-patch' })
}

// ---------------------------------------------------------------------------
// Phase 2 & 3 — Workflow instance (frozen release + active checkpoints)
// ---------------------------------------------------------------------------

function readSqliteBinding(sqliteFile) {
  const ro = openReadOnlySqlite(sqliteFile, { busyTimeoutMs: 1500 })
  try {
    const appId = ro.prepare('PRAGMA application_id').get()?.application_id
    if (appId !== 1146308663) throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', sqliteFile)
    const row = ro.prepare('SELECT binding FROM instance WHERE id=1').get()
    if (!row?.binding) throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', sqliteFile)
    return row.binding
  } finally {
    ro.close()
  }
}

function releaseEmptyDryRunSidecars(sqliteFile) {
  const walStat = fs.lstatSync(sqliteFile + '-wal', { throwIfNoEntry: false })
  const shmStat = fs.lstatSync(sqliteFile + '-shm', { throwIfNoEntry: false })
  if (!walStat && !shmStat) return
  if (walStat && (!walStat.isFile() || walStat.isSymbolicLink() || walStat.size !== 0)) return
  let closer = null
  try {
    const sqliteTarget = process.platform === 'win32' && sqliteFile.length >= 240 && !sqliteFile.startsWith('\\\\?\\')
      ? path.win32.toNamespacedPath(sqliteFile)
      : sqliteFile
    closer = new DatabaseSync(sqliteTarget)
    closer.exec('PRAGMA busy_timeout=0; PRAGMA query_only=ON; PRAGMA trusted_schema=OFF')
    closer.prepare('PRAGMA schema_version').get()
  } catch {
    // Busy, read-only media, or another connection is active — leave sidecars intact.
  } finally {
    try { closer?.close() } catch {}
  }
}

function readFilesMarker(markerPath) {
  privateFile(markerPath)
  const body = fs.readFileSync(markerPath, 'utf8')
  if (!body.startsWith(FILE_RELEASE_TAG)) {
    throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', markerPath)
  }
  const parsed = JSON.parse(body.slice(FILE_RELEASE_TAG.length))
  if (typeof parsed?.binding !== 'string' || !parsed.binding || !parsed?.release) {
    throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', markerPath)
  }
  return parsed
}

function isAbsoluteForPlatform(value, platform) {
  if (typeof value !== 'string' || !value) return false
  if (platform === 'win32') {
    return path.win32.isAbsolute(value) || value.startsWith('/')
  }
  return path.isAbsolute(value)
}

function computeAcceptedLegacyBindings(effectiveRoot, workflowDir, platform, {
  rawRootInput = null,
  resolvedRootInput = null,
  workflowDirInput = null,
  resolvedWorkflowInput = null,
} = {}) {
  if (!effectiveRoot || platform !== 'win32') return []
  const canonicalBinding = storageBinding(effectiveRoot, workflowDir, 'win32')
  const rootFold = storePathKey(effectiveRoot, 'win32')
  const dirFold = storePathKey(workflowDir, 'win32')
  const rootCandidates = [effectiveRoot]
  for (const candidate of [resolvedRootInput, rawRootInput]) {
    if (
      isAbsoluteForPlatform(candidate, 'win32')
      && !rootCandidates.includes(candidate)
      && storePathKey(candidate, 'win32') === rootFold
    ) {
      rootCandidates.push(candidate)
    }
  }
  const dirCandidates = [workflowDir]
  for (const candidate of [resolvedWorkflowInput, workflowDirInput]) {
    if (
      isAbsoluteForPlatform(candidate, 'win32')
      && !dirCandidates.includes(candidate)
      && storePathKey(candidate, 'win32') === dirFold
    ) {
      dirCandidates.push(candidate)
    }
  }
  const bindings = new Set()
  for (const r of rootCandidates) {
    for (const d of dirCandidates) {
      for (const candidate of legacyStorageBindings(r, d, 'win32')) {
        if (candidate !== canonicalBinding) bindings.add(candidate)
      }
    }
  }
  return [...bindings]
}

function isTargetFamilyRelease(release) {
  const pv = release?.pluginVersions
  if (!pv || typeof pv !== 'object' || Array.isArray(pv)) return false
  return Object.hasOwn(pv, TARGET_PLUGIN_ID) || Object.hasOwn(pv, 'unitflow-core')
}

function assertSafeFilesPath(workflowDir, relKey, { allowMissingLeaf = false, expectDirectory = false, platform = process.platform } = {}) {
  const raw = String(relKey)
  const normalized = (platform === 'win32' ? raw.replaceAll('\\', '/') : raw).replace(/^\/+|\/+$/g, '')
  const parts = normalized ? normalized.split('/') : []
  if (!parts.length || parts.some(p => !p || p === '.' || p === '..' || p.includes('\0'))) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', relKey)
  }
  const rootReal = fs.realpathSync(workflowDir)
  let cursor = rootReal
  for (let i = 0; i < parts.length; i++) {
    const isLeaf = i === parts.length - 1
    cursor = path.join(cursor, parts[i])
    const stat = fs.lstatSync(cursor, { throwIfNoEntry: false })
    if (!stat) {
      if (isLeaf && allowMissingLeaf) return cursor
      if (allowMissingLeaf) return cursor
      throw fail('ENOENT', cursor)
    }
    if (stat.isSymbolicLink()) {
      throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', cursor)
    }
    if (isLeaf && !expectDirectory) {
      if (!stat.isFile() || stat.nlink !== 1) throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', cursor)
    } else if (!stat.isDirectory()) {
      throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', cursor)
    }
    if (fs.realpathSync(cursor) !== cursor) {
      throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', cursor)
    }
  }
  return cursor
}

function buildJournalAdapter({ mode, workflowDir, db, allowInterruptedFallback = false, checkWorkflowLease = true, platform = process.platform }) {
  if (mode === 'sqlite') {
    return {
      mode: 'sqlite',
      listContinuationPrefixes() {
        return db.q(
          "SELECT DISTINCT parent FROM files WHERE parent >= 'attempt_' AND parent < 'attempt`' AND length(parent) >= 21 AND substr(parent, 1, 8) = 'attempt_' AND substr(parent, -13) = '/continuation' AND instr(substr(parent, 1, length(parent) - 13), '/') = 0 ORDER BY parent",
        )
          .all()
          .map(row => row.parent)
      },
      getInterruptedSwaps() {
        return []
      },
      isInterruptedSwap() {
        return false
      },
      readGraphState() {
        return db.withReadSnapshot(() => {
          const current = db.info('.unitflow-ledger/state')
          if (current) return JSON.parse(db.range(current).toString('utf8'))
          const legacy = db.info('graph/state')
          if (!legacy) return null
          if (legacy.origin === 'public') return null
          if (legacy.origin === undefined || legacy.origin === null) {
            const tagged = db.q('SELECT 1 FROM versions WHERE kind=? AND doc=? LIMIT 1').get('graph', legacy.doc)
            if (!tagged) return null
          }
          return JSON.parse(db.range(legacy).toString('utf8'))
        })
      },
      withReadSnapshot(fn) {
        return db.withReadSnapshot(fn)
      },
      exists(relKey) {
        return Boolean(db.info(relKey))
      },
      readBytes(relKey) {
        return db.read(relKey)
      },
      writeBytes(relKey, bytes) {
        db.put(relKey, bytes)
      },
      resolveSnapshotRelKey(continuationPrefix, snapshotRef) {
        const expectedDir = path.join(workflowDir, continuationPrefix)
        const base = path.basename(snapshotRef)
        if (!/^snapshot-[a-f0-9-]+\.json$/.test(base)) {
          throw fail('DIRECT_JOURNAL_REFERENCE_INVALID', snapshotRef)
        }
        if (path.isAbsolute(snapshotRef) && path.dirname(snapshotRef) !== expectedDir) {
          throw fail('DIRECT_JOURNAL_REFERENCE_INVALID', snapshotRef)
        }
        return `${continuationPrefix}/${base}`
      },
      tx(fn) {
        return db.transaction(fn)
      },
      withPublishLock(fn) {
        return withStorageLock(
          path.join(workflowDir, '.workflow-open.lock'),
          false,
          3000,
          'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
          fn,
        )
      },
    }
  }
  const overrideDirs = new Map()
  const interruptedSwaps = new Map()
  const resolveFilesReadPath = (relKey, { allowMissingLeaf = false } = {}) => {
    for (const [prefix, dir] of overrideDirs.entries()) {
      if (!relKey.startsWith(prefix + '/')) continue
      const leaf = relKey.slice(prefix.length + 1)
      if (!leaf || leaf.includes('/') || (platform === 'win32' && leaf.includes('\\')) || leaf === '.' || leaf === '..' || leaf.includes('\0')) {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', relKey)
      }
      const full = path.join(dir, leaf)
      const stat = fs.lstatSync(full, { throwIfNoEntry: false })
      if (!stat) {
        if (allowMissingLeaf) return full
        throw fail('ENOENT', full)
      }
      if (stat.isSymbolicLink() || !stat.isFile() || stat.nlink !== 1 || fs.realpathSync(full) !== full) {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', full)
      }
      return full
    }
    return assertSafeFilesPath(workflowDir, relKey, { allowMissingLeaf, platform })
  }
  return {
    mode: 'files',
    workflowDir,
    hasActiveWriterLease() {
      return hasActiveFilesWriterLease(workflowDir, { checkWorkflowLease })
    },
    listContinuationPrefixes() {
      overrideDirs.clear()
      interruptedSwaps.clear()
      const prefixes = []
      const rawEpoch = readBlobsTxEpoch(workflowDir)
      const ownedSwapEpoch = findConversionOwnedSwapEpoch(workflowDir, rawEpoch)
      for (const entry of fs.readdirSync(workflowDir, { withFileTypes: true })) {
        if (!entry.name.startsWith('attempt_')) continue
        const attemptPath = path.join(workflowDir, entry.name)
        const attemptStat = fs.lstatSync(attemptPath)
        if (attemptStat.isSymbolicLink()) {
          throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', attemptPath)
        }
        if (!attemptStat.isDirectory()) continue
        const prefix = `${entry.name}/continuation`
        const attemptEntries = fs.readdirSync(attemptPath)
        const {
          hasIntent,
          intentFile,
          intent,
          preConvertNames,
          migratingNames,
          brokenNames,
        } = discoverOwnedConversionArtifacts(attemptPath, entry.name, attemptEntries, { ownedSwapEpoch })
        const hasInterruptedArtifacts = hasIntent
          || preConvertNames.length > 0
          || migratingNames.length > 0
          || brokenNames.length > 0
        const isAttemptOwnedOddEpoch = Boolean(ownedSwapEpoch && ownedSwapEpoch.attempt === entry.name)

        if (hasInterruptedArtifacts) {
          for (const candidate of [
            'continuation',
            ...(hasIntent && intentFile ? [path.basename(intentFile)] : []),
            ...preConvertNames,
            ...migratingNames,
            ...brokenNames,
          ]) {
            const full = path.join(attemptPath, candidate)
            const st = fs.lstatSync(full, { throwIfNoEntry: false })
            if (st?.isSymbolicLink()) throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', full)
          }
        }

        const contPath = path.join(attemptPath, 'continuation')
        const contStat = fs.lstatSync(contPath, { throwIfNoEntry: false })
        const hasStagedSnapshotField = Boolean(intent && Object.hasOwn(intent, 'stagedSnapshot'))
        const intentStagedSnapshot = hasStagedSnapshotField ? deserializeDirTreeSnapshot(intent.stagedSnapshot) : null
        const hasLiveSnapshotField = Boolean(intent && Object.hasOwn(intent, 'liveSnapshot'))
        const intentLiveSnapshot = hasLiveSnapshotField ? deserializeDirTreeSnapshot(intent.liveSnapshot) : null

        const pickFallbackDir = ({ verifySnapshots = false } = {}) => {
          let backupDamageReason = null
          const chosenBackup = (intent?.backup && preConvertNames.includes(intent.backup))
            ? intent.backup
            : preConvertNames.at(-1)
          if (chosenBackup) {
            const backupDir = path.join(attemptPath, chosenBackup)
            const st = fs.lstatSync(backupDir, { throwIfNoEntry: false })
            if (!st || st.isSymbolicLink() || !st.isDirectory() || fs.realpathSync(backupDir) !== backupDir) {
              throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', backupDir)
            }
            const backupSnapCheck = verifySnapshots
              ? verifyArtifactMatchesSnapshot(backupDir, {
                  hasSnapshotField: hasLiveSnapshotField,
                  expectedSnapshot: intentLiveSnapshot,
                  label: 'liveSnapshot',
                  platform,
                })
              : { ok: true, reason: null }
            if (!backupSnapCheck.ok) {
              backupDamageReason = backupSnapCheck.reason
            } else if (fs.lstatSync(path.join(backupDir, 'head.json'), { throwIfNoEntry: false })) {
              return { sourceKind: 'pre-convert', sourceDir: backupDir }
            }
          }
          let stagingDamageReason = null
          const chosenStaging = (intent?.staging && migratingNames.includes(intent.staging))
            ? intent.staging
            : migratingNames.at(-1)
          if (chosenStaging) {
            const stagingDir = path.join(attemptPath, chosenStaging)
            const st = fs.lstatSync(stagingDir, { throwIfNoEntry: false })
            if (!st || st.isSymbolicLink() || !st.isDirectory() || fs.realpathSync(stagingDir) !== stagingDir) {
              throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', stagingDir)
            }
            const stagingSnapCheck = verifySnapshots
              ? verifyArtifactMatchesSnapshot(stagingDir, {
                  hasSnapshotField: hasStagedSnapshotField,
                  expectedSnapshot: intentStagedSnapshot,
                  label: 'stagedSnapshot',
                  platform,
                })
              : { ok: true, reason: null }
            if (!stagingSnapCheck.ok) {
              stagingDamageReason = stagingSnapCheck.reason
            } else if (fs.lstatSync(path.join(stagingDir, 'head.json'), { throwIfNoEntry: false })) {
              return { sourceKind: 'migrating', sourceDir: stagingDir }
            }
          }
          if (backupDamageReason || stagingDamageReason) {
            const detail = [backupDamageReason, stagingDamageReason].filter(Boolean).join('; ')
            throw fail(
              'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
              `${entry.name}: interrupted conversion artifacts failed integrity verification (${detail})`,
            )
          }
          return null
        }

        const findStagingDir = () => {
          const chosenStaging = (intent?.staging && migratingNames.includes(intent.staging))
            ? intent.staging
            : migratingNames.at(-1)
          if (!chosenStaging) return null
          const stagingDir = path.join(attemptPath, chosenStaging)
          const st = fs.lstatSync(stagingDir, { throwIfNoEntry: false })
          if (!st || st.isSymbolicLink() || !st.isDirectory() || fs.realpathSync(stagingDir) !== stagingDir) {
            throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', stagingDir)
          }
          if (!fs.lstatSync(path.join(stagingDir, 'head.json'), { throwIfNoEntry: false })) return null
          return { stagingName: chosenStaging, stagingDir }
        }
        const stagingCandidate = hasInterruptedArtifacts ? findStagingDir() : null

        if (contStat) {
          if (contStat.isSymbolicLink() || !contStat.isDirectory() || fs.realpathSync(contPath) !== contPath) {
            throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', contPath)
          }
          if (hasInterruptedArtifacts && allowInterruptedFallback) {
            if (preConvertNames.length > 0 && migratingNames.length > 0) {
              throw fail(
                'WORKFLOW_CONVERSION_LIVE_DIVERGED',
                `${entry.name}: live continuation directory exists alongside both pre-convert backup and migrating staging artifacts (diverged write after moved-live); refusing to overwrite or delete live continuation`,
              )
            }
            const liveValid = verifyFilesContinuationDir(workflowDir, entry.name, contPath, contPath, { platform })
            if (isAttemptOwnedOddEpoch && migratingNames.length === 0 && preConvertNames.length === 0) {
              const liveMatchesLiveSnapshot = Boolean(
                intentLiveSnapshot
                && verifyArtifactMatchesSnapshot(contPath, {
                  hasSnapshotField: true,
                  expectedSnapshot: intentLiveSnapshot,
                  label: 'liveSnapshot',
                  platform,
                }).ok,
              )
              const liveMatchesStagedSnapshot = Boolean(
                intentStagedSnapshot
                && verifyArtifactMatchesSnapshot(contPath, {
                  hasSnapshotField: true,
                  expectedSnapshot: intentStagedSnapshot,
                  label: 'stagedSnapshot',
                  platform,
                }).ok,
              )
              if (!liveValid || (!liveMatchesLiveSnapshot && !liveMatchesStagedSnapshot)) {
                throw fail(
                  'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                  `${entry.name}: live continuation under owned odd swap epoch matches neither liveSnapshot nor stagedSnapshot`,
                )
              }
              interruptedSwaps.set(prefix, {
                attempt: entry.name,
                attemptDir: attemptPath,
                liveDir: contPath,
                liveExists: true,
                hasIntent,
                intent,
                preConvertNames,
                migratingNames,
                stagingName: stagingCandidate?.stagingName ?? null,
                stagingDir: stagingCandidate?.stagingDir ?? null,
                sourceKind: 'live',
                sourceDir: contPath,
              })
              prefixes.push(prefix)
              continue
            }
            let oddEpochLiveDamageReason = null
            if (liveValid && isAttemptOwnedOddEpoch && migratingNames.length === 0 && preConvertNames.length > 0) {
              const liveStagedCheck = verifyArtifactMatchesSnapshot(contPath, {
                hasSnapshotField: true,
                expectedSnapshot: intentStagedSnapshot,
                label: 'stagedSnapshot',
                platform,
              })
              if (!liveStagedCheck.ok) {
                oddEpochLiveDamageReason = liveStagedCheck.reason
              }
            }
            if (liveValid && !oddEpochLiveDamageReason) {
              interruptedSwaps.set(prefix, {
                attempt: entry.name,
                attemptDir: attemptPath,
                liveDir: contPath,
                liveExists: true,
                hasIntent,
                intent,
                preConvertNames,
                migratingNames,
                stagingName: stagingCandidate?.stagingName ?? null,
                stagingDir: stagingCandidate?.stagingDir ?? null,
                sourceKind: 'live',
                sourceDir: contPath,
              })
              prefixes.push(prefix)
              continue
            }
            if (migratingNames.length > 0) {
              throw fail(
                'WORKFLOW_CONVERSION_LIVE_DIVERGED',
                `${entry.name}: live continuation directory is invalid while migrating staging artifacts exist; refusing to overwrite or delete live continuation`,
              )
            }
            const fallback = pickFallbackDir()
            if (fallback) {
              if (fallback.sourceKind === 'pre-convert') {
                if (isAttemptOwnedOddEpoch) {
                  const backupSnapCheck = verifyArtifactMatchesSnapshot(fallback.sourceDir, {
                    hasSnapshotField: true,
                    expectedSnapshot: intentLiveSnapshot,
                    label: 'liveSnapshot',
                    platform,
                  })
                  if (!backupSnapCheck.ok) {
                    throw fail(
                      'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                      `${entry.name}: pre-convert backup failed integrity verification (${backupSnapCheck.reason}); refusing to replace damaged live continuation with damaged backup`,
                    )
                  }
                  const backupVerification = tryVerifyFilesContinuationDir(workflowDir, entry.name, fallback.sourceDir, contPath, { platform })
                  if (!backupVerification.ok) {
                    throw fail(
                      oddEpochLiveDamageReason ? 'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED' : 'DIRECT_NO_SAFE_CHECKPOINT',
                      `${entry.name}: both live and pre-convert continuation failed verification`,
                    )
                  }
                } else {
                  const backupVerification = tryVerifyFilesContinuationDir(workflowDir, entry.name, fallback.sourceDir, contPath, { platform })
                  if (!backupVerification.ok) {
                    throw fail('DIRECT_NO_SAFE_CHECKPOINT', `${entry.name}: both live and pre-convert continuation failed verification`)
                  }
                  if (hasStagedSnapshotField && !intentStagedSnapshot) {
                    throw fail(
                      'WORKFLOW_CONVERSION_LIVE_DIVERGED',
                      `${entry.name}: swap-intent stagedSnapshot is invalid; refusing to roll back or delete corrupt live continuation`,
                    )
                  }
                  const ownedFilesCheck = resolveVerifiedJournalOwnedFiles({
                    intent,
                    backupAdapter: backupVerification.adapter,
                    continuationPrefix: prefix,
                    backupVerified: backupVerification.verified,
                  })
                  if (!ownedFilesCheck.ok) {
                    throw fail(
                      'WORKFLOW_CONVERSION_LIVE_DIVERGED',
                      `${entry.name}: ${ownedFilesCheck.reason}; refusing to roll back or delete corrupt live continuation`,
                    )
                  }
                  const divergence = detectPostSwapLiveDivergence(contPath, intentStagedSnapshot, fallback.sourceDir, ownedFilesCheck.ownedSet, { platform })
                  if (divergence) {
                    throw fail(
                      'WORKFLOW_CONVERSION_LIVE_DIVERGED',
                      `${entry.name}: corrupt swapped live continuation has post-swap divergence (${divergence}); refusing to roll back or delete live continuation`,
                    )
                  }
                  const backupSnapCheck = verifyArtifactMatchesSnapshot(fallback.sourceDir, {
                    hasSnapshotField: hasLiveSnapshotField,
                    expectedSnapshot: intentLiveSnapshot,
                    label: 'liveSnapshot',
                    platform,
                  })
                  if (!backupSnapCheck.ok) {
                    throw fail(
                      'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                      `${entry.name}: pre-convert backup failed integrity verification (${backupSnapCheck.reason}); refusing to replace corrupt live continuation with damaged backup`,
                    )
                  }
                }
              }
              overrideDirs.set(prefix, fallback.sourceDir)
              interruptedSwaps.set(prefix, {
                attempt: entry.name,
                attemptDir: attemptPath,
                liveDir: contPath,
                liveExists: true,
                hasIntent,
                intent,
                preConvertNames,
                migratingNames,
                stagingName: stagingCandidate?.stagingName ?? null,
                stagingDir: stagingCandidate?.stagingDir ?? null,
                sourceKind: fallback.sourceKind,
                sourceDir: fallback.sourceDir,
              })
              prefixes.push(prefix)
              continue
            }
            if (oddEpochLiveDamageReason) {
              throw fail(
                'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                `${entry.name}: swapped live continuation failed stagedSnapshot verification (${oddEpochLiveDamageReason}) and no valid pre-convert backup is available`,
              )
            }
          }
          const headRel = `${prefix}/head.json`
          const headFull = path.join(contPath, 'head.json')
          if (fs.lstatSync(headFull, { throwIfNoEntry: false })) {
            assertSafeFilesPath(workflowDir, headRel, { platform })
            prefixes.push(prefix)
          }
          continue
        }

        if (hasInterruptedArtifacts && allowInterruptedFallback) {
          const fallback = pickFallbackDir({ verifySnapshots: true })
          if (fallback) {
            overrideDirs.set(prefix, fallback.sourceDir)
            interruptedSwaps.set(prefix, {
              attempt: entry.name,
              attemptDir: attemptPath,
              liveDir: contPath,
              liveExists: false,
              hasIntent,
              intent,
              preConvertNames,
              migratingNames,
              stagingName: stagingCandidate?.stagingName ?? null,
              stagingDir: stagingCandidate?.stagingDir ?? null,
              sourceKind: fallback.sourceKind,
              sourceDir: fallback.sourceDir,
            })
            prefixes.push(prefix)
          } else {
            interruptedSwaps.set(prefix, {
              attempt: entry.name,
              attemptDir: attemptPath,
              liveDir: contPath,
              liveExists: false,
              hasIntent,
              intent,
              preConvertNames,
              migratingNames,
              stagingName: null,
              stagingDir: null,
              sourceKind: 'intent-only',
              sourceDir: null,
            })
          }
        }
      }
      return prefixes.sort()
    },
    getInterruptedSwaps() {
      return [...interruptedSwaps.entries()]
    },
    getInterruptedSwap(prefix) {
      return interruptedSwaps.get(prefix) ?? null
    },
    isInterruptedSwap(prefix) {
      return interruptedSwaps.has(prefix)
    },
    verifyPendingSwapStaging(prefix) {
      const info = interruptedSwaps.get(prefix)
      if (!info?.hasIntent || !info.intent || !info.stagingName || !info.stagingDir) return null
      const verified = verifyPendingStagingForIntent({
        workflowDir,
        attemptName: info.attempt,
        attemptDir: info.attemptDir,
        liveDir: info.liveDir,
        intent: info.intent,
        migratingNames: info.migratingNames,
        platform,
      })
      if (!verified) return null
      let liveDivergenceReason = null
      if (info.liveExists) {
        const currentEpoch = checkFilesBlobsTxEpochReadOnly(workflowDir, { allowActiveWriter: true, allowConversionSwap: true })
        const ownedSwapEpoch = findConversionOwnedSwapEpoch(workflowDir, currentEpoch)
        const liveCheck = verifyIntentLiveUnchanged({
          intent: info.intent,
          liveDir: info.liveDir,
          currentEpoch,
          ownedSwapEpoch,
          attemptName: info.attempt,
          platform,
        })
        if (!liveCheck.ok) liveDivergenceReason = liveCheck.reason
      }
      return { ...verified, liveDivergenceReason }
    },
    readGraphState() {
      const file = path.join(workflowDir, 'dynamic-context.json')
      if (!fs.lstatSync(file, { throwIfNoEntry: false })) return null
      assertSafeFilesPath(workflowDir, 'dynamic-context.json', { platform })
      return JSON.parse(fs.readFileSync(file, 'utf8'))
    },
    exists(relKey) {
      const full = resolveFilesReadPath(relKey, { allowMissingLeaf: true })
      return Boolean(fs.lstatSync(full, { throwIfNoEntry: false }))
    },
    readBytes(relKey) {
      const full = resolveFilesReadPath(relKey)
      privateFile(full)
      return fs.readFileSync(full)
    },
    writeBytes(relKey, bytes) {
      const full = assertSafeFilesPath(workflowDir, relKey, { allowMissingLeaf: true, platform })
      atomicWriteFile(full, bytes, 0o600)
    },
    resolveSnapshotRelKey(continuationPrefix, snapshotRef) {
      const expectedDir = path.join(workflowDir, continuationPrefix)
      const base = path.basename(snapshotRef)
      if (!/^snapshot-[a-f0-9-]+\.json$/.test(base)) {
        throw fail('DIRECT_JOURNAL_REFERENCE_INVALID', snapshotRef)
      }
      if (path.isAbsolute(snapshotRef) && path.dirname(snapshotRef) !== expectedDir) {
        throw fail('DIRECT_JOURNAL_REFERENCE_INVALID', snapshotRef)
      }
      return `${continuationPrefix}/${base}`
    },
    atomicReplaceContinuation({ continuationPrefix, updates, expectedHeadChecksum, expectedPreStageEpoch, onStep, beforePublish, afterPublish }) {
      stagedReplaceFilesContinuation({
        workflowDir,
        continuationPrefix,
        updates,
        expectedHeadChecksum,
        expectedPreStageEpoch,
        onStep,
        beforePublish,
        afterPublish,
        platform,
      })
    },
    tx(fn) {
      return fn()
    },
  }
}

function writeFileSynced(file, bytes, mode = 0o600) {
  const initialMode = process.platform === 'win32' ? (mode & 0o777) : 0o600
  const fd = fs.openSync(file, 'w', initialMode)
  try {
    fs.writeFileSync(fd, bytes)
    if (process.platform !== 'win32') {
      fs.fchmodSync(fd, mode & 0o7777)
    }
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
}

function removeTreeForce(targetPath) {
  try {
    fs.rmSync(targetPath, { recursive: true, force: true })
  } catch (error) {
    if (process.platform !== 'win32' && (error?.code === 'EACCES' || error?.code === 'EPERM')) {
      const makeWritable = dir => {
        const st = fs.lstatSync(dir, { throwIfNoEntry: false })
        if (!st || st.isSymbolicLink() || !st.isDirectory()) return
        try { fs.chmodSync(dir, (st.mode & 0o7777) | 0o700) } catch {}
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          if (entry.isDirectory()) makeWritable(path.join(dir, entry.name))
        }
      }
      try { makeWritable(targetPath) } catch {}
      fs.rmSync(targetPath, { recursive: true, force: true })
      return
    }
    throw error
  }
}

function copyLiveContinuationToStaging(srcDir, destDir, updateMap, { platform = process.platform } = {}) {
  const pendingDirModes = []
  const walk = (curSrc, curDest, curRel) => {
    for (const entry of fs.readdirSync(curSrc, { withFileTypes: true })) {
      if (
        !entry.name
        || entry.name === '.'
        || entry.name === '..'
        || entry.name.includes('/')
        || (platform === 'win32' && entry.name.includes('\\'))
        || entry.name.includes('\0')
      ) {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', path.join(curSrc, entry.name))
      }
      const srcPath = path.join(curSrc, entry.name)
      const destPath = path.join(curDest, entry.name)
      const relPath = curRel ? `${curRel}/${entry.name}` : entry.name
      const stat = fs.lstatSync(srcPath)
      if (stat.isSymbolicLink() || fs.realpathSync(srcPath) !== srcPath) {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', srcPath)
      }
      if (stat.isDirectory()) {
        if (updateMap.has(relPath)) {
          throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', srcPath)
        }
        fs.mkdirSync(destPath, { mode: 0o700 })
        walk(srcPath, destPath, relPath)
        syncDirectory(destPath)
        const dirMode = stat.mode & 0o7777
        if (process.platform !== 'win32') {
          pendingDirModes.push({ path: destPath, mode: dirMode })
        }
      } else if (stat.isFile()) {
        let fd
        try {
          fd = openNoFollow(srcPath, fs.constants.O_RDONLY)
        } catch (error) {
          if (error?.code === 'ELOOP') throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', srcPath)
          throw error
        }
        let bytes
        let fileMode
        try {
          const fst = fs.fstatSync(fd)
          if (!fst.isFile() || fst.nlink !== 1) {
            throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', srcPath)
          }
          if (updateMap.has(relPath)) {
            bytes = updateMap.get(relPath)
            fileMode = 0o600
            updateMap.delete(relPath)
          } else {
            bytes = fs.readFileSync(fd)
            fileMode = fst.mode & 0o7777
          }
        } finally {
          fs.closeSync(fd)
        }
        writeFileSynced(destPath, bytes, fileMode)
      } else {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', srcPath)
      }
    }
  }
  walk(srcDir, destDir, '')
  for (const [base, bytes] of updateMap) {
    writeFileSynced(path.join(destDir, base), bytes, 0o600)
  }
  syncDirectory(destDir)
  for (const item of pendingDirModes) {
    fs.chmodSync(item.path, item.mode)
  }
}

function buildStagingVerifyAdapter({ workflowDir, runPrefix, stagingDir, liveDir, platform = process.platform }) {
  const contPrefix = `${runPrefix}/continuation`
  const traceKey = `${runPrefix}/trace.json`
  const resolvePathForKey = relKey => {
    if (relKey === traceKey) {
      return assertSafeFilesPath(workflowDir, relKey, { allowMissingLeaf: true, platform })
    }
    if (!relKey.startsWith(contPrefix + '/')) {
      throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', relKey)
    }
    const leaf = relKey.slice(contPrefix.length + 1)
    if (!leaf || leaf.includes('/') || (platform === 'win32' && leaf.includes('\\')) || leaf === '.' || leaf === '..' || leaf.includes('\0')) {
      throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', relKey)
    }
    const full = path.join(stagingDir, leaf)
    const stat = fs.lstatSync(full, { throwIfNoEntry: false })
    if (stat && (stat.isSymbolicLink() || !stat.isFile() || stat.nlink !== 1 || fs.realpathSync(full) !== full)) {
      throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', full)
    }
    return full
  }
  return {
    mode: 'files',
    exists(relKey) {
      const full = resolvePathForKey(relKey)
      return Boolean(fs.lstatSync(full, { throwIfNoEntry: false }))
    },
    readBytes(relKey) {
      const full = resolvePathForKey(relKey)
      privateFile(full)
      return fs.readFileSync(full)
    },
    resolveSnapshotRelKey(continuationPrefix, snapshotRef) {
      const base = path.basename(snapshotRef)
      if (!/^snapshot-[a-f0-9-]+\.json$/.test(base)) {
        throw fail('DIRECT_JOURNAL_REFERENCE_INVALID', snapshotRef)
      }
      if (path.isAbsolute(snapshotRef) && path.dirname(snapshotRef) !== liveDir) {
        throw fail('DIRECT_JOURNAL_REFERENCE_INVALID', snapshotRef)
      }
      return `${continuationPrefix}/${base}`
    },
  }
}

function tryVerifyFilesContinuationDir(workflowDir, runDirName, targetDir, liveDir, { platform = process.platform } = {}) {
  try {
    const adapter = buildStagingVerifyAdapter({
      workflowDir,
      runPrefix: runDirName,
      stagingDir: targetDir,
      liveDir,
      platform,
    })
    const verified = verifyContinuationJournal(adapter, `${runDirName}/continuation`)
    return { ok: true, adapter, verified }
  } catch (error) {
    if (isDeterministicContinuationInvalidError(error)) {
      return { ok: false, adapter: null, verified: null, error }
    }
    throw error
  }
}

function verifyFilesContinuationDir(workflowDir, runDirName, targetDir, liveDir, options) {
  return tryVerifyFilesContinuationDir(workflowDir, runDirName, targetDir, liveDir, options).ok
}

function verifyPendingStagingForIntent({ workflowDir, attemptName, attemptDir, liveDir, intent, migratingNames, platform = process.platform }) {
  if (!intent || typeof intent !== 'object') return null
  const chosenStaging = (typeof intent.staging === 'string' && migratingNames.includes(intent.staging))
    ? intent.staging
    : null
  if (!chosenStaging) return null
  const stagingPath = path.join(attemptDir, chosenStaging)
  const st = fs.lstatSync(stagingPath, { throwIfNoEntry: false })
  if (!st || st.isSymbolicLink() || !st.isDirectory() || fs.realpathSync(stagingPath) !== stagingPath) {
    return null
  }
  const hasStagedSnapshotField = Object.hasOwn(intent, 'stagedSnapshot')
  const intentStagedSnapshot = hasStagedSnapshotField ? deserializeDirTreeSnapshot(intent.stagedSnapshot) : null
  const snapCheck = verifyArtifactMatchesSnapshot(stagingPath, {
    hasSnapshotField: hasStagedSnapshotField,
    expectedSnapshot: intentStagedSnapshot,
    label: 'stagedSnapshot',
    platform,
  })
  if (!snapCheck.ok) {
    return null
  }
  try {
    const adapter = buildStagingVerifyAdapter({
      workflowDir,
      runPrefix: attemptName,
      stagingDir: stagingPath,
      liveDir,
      platform,
    })
    const verified = verifyContinuationJournal(adapter, `${attemptName}/continuation`)
    if (intent.expectedHeadChecksum && verified.head.record !== intent.expectedHeadChecksum) {
      return null
    }
    const snapState = verified.snapshot?.state ?? null
    if (intent.targetConfigHash && snapState?.configHash !== intent.targetConfigHash) {
      return null
    }
    if (intent.targetEpoch !== undefined && intent.targetEpoch !== null && snapState?.workflowCompatibilityEpoch !== intent.targetEpoch) {
      return null
    }
    if (intent.targetPluginVersions && canonical(snapState?.pluginVersions) !== canonical(intent.targetPluginVersions)) {
      return null
    }
    return { stagingName: chosenStaging, stagingPath, verified }
  } catch (error) {
    if (isDeterministicContinuationInvalidError(error)) return null
    throw error
  }
}

function pendingStagingMatchesTarget(verifiedStaging, { targetRelease, expectedTargetHash, hasExplicitConfig }) {
  const snapState = verifiedStaging?.verified?.snapshot?.state
  if (!snapState || !targetRelease) return false
  if (snapState.workflowCompatibilityEpoch !== targetRelease.workflowCompatibilityEpoch) return false
  if (canonical(snapState.pluginVersions) !== canonical(targetRelease.pluginVersions)) return false
  if (expectedTargetHash !== null && expectedTargetHash !== undefined) {
    return snapState.configHash === expectedTargetHash
  }
  return !hasExplicitConfig
}

function liveContinuationMatchesSourceOrTarget(workflowDir, attemptName, liveDir, { targetRelease, expectedTargetHash, sourceConfig, meter, platform = process.platform }) {
  try {
    const adapter = buildStagingVerifyAdapter({
      workflowDir,
      runPrefix: attemptName,
      stagingDir: liveDir,
      liveDir,
      platform,
    })
    const inspected = verifyContinuationJournal(adapter, `${attemptName}/continuation`)
    const snapState = inspected.snapshot?.state
    if (!snapState) return true
    if (
      targetRelease
      && snapState.workflowCompatibilityEpoch === targetRelease.workflowCompatibilityEpoch
      && canonical(snapState.pluginVersions) === canonical(targetRelease.pluginVersions)
      && (expectedTargetHash === null || expectedTargetHash === undefined || snapState.configHash === expectedTargetHash)
    ) {
      return true
    }
    if (!sourceConfig) return false
    if (Object.hasOwn(snapState, 'pluginVersions')) {
      return authenticateTaggedCheckpoint(snapState.configHash, sourceConfig, meter, snapState.pluginVersions).authenticated
    }
    return authenticateUntaggedCheckpoint(snapState.configHash, sourceConfig, meter).authenticated
  } catch (error) {
    if (isDeterministicContinuationInvalidError(error)) return false
    throw error
  }
}

function beginBlobsTxEpochWithLease(workflowDir, txId, lease) {
  try {
    return beginBlobsTxEpoch(workflowDir, txId)
  } catch (beginError) {
    if (beginError?.strandedEpochToken && lease && typeof lease.deferRelease === 'function') {
      const dir = workflowDir
      const strandedToken = beginError.strandedEpochToken
      lease.deferRelease(() => rollbackStrandedBeginEpoch(dir, strandedToken))
    }
    throw beginError
  }
}

function finishBlobsTxEpochWithLease(workflowDir, token, lease) {
  try {
    finishBlobsTxEpoch(workflowDir, token)
  } catch (epochError) {
    if (token && !token.finished && lease && typeof lease.deferRelease === 'function') {
      const dir = workflowDir
      lease.deferRelease(() => finishBlobsTxEpoch(dir, token))
    }
    throw epochError
  }
}

function withBlobsTxLease(workflowDir, fn) {
  const owner = Symbol('convert-blobs-tx')
  const ownerKeys = blobsTxOwnerKeys(workflowDir)
  try {
    assertNoOtherSameThreadBlobsTx(owner, ownerKeys, workflowDir)
  } catch (error) {
    if (error?.code === 'EBUSY') {
      throw fail('DIRECT_EXECUTION_LEASE_HELD', `${workflowDir}: active same-thread files blob transaction`)
    }
    throw error
  }
  const lease = acquireFileLease(path.join(workflowDir, BLOBS_TX_LEASE_FILE), WORKFLOW_LEASE_CODES)
  const ownerEntry = registerSameThreadBlobsTxOwner(ownerKeys, owner, 'convert')
  try {
    return fn(lease)
  } catch (error) {
    if (error?.strandedEpochToken && typeof lease.deferRelease === 'function') {
      const dir = workflowDir
      const strandedToken = error.strandedEpochToken
      lease.deferRelease(() => rollbackStrandedBeginEpoch(dir, strandedToken))
    }
    throw error
  } finally {
    unregisterSameThreadBlobsTxOwner(ownerKeys, ownerEntry)
    lease.release()
  }
}

function snapshotDirTree(rootDir, { allowMissing = false, platform = process.platform } = {}) {
  let rootStat
  try {
    rootStat = fs.lstatSync(rootDir, { bigint: true })
  } catch (error) {
    if (allowMissing && error?.code === 'ENOENT') return null
    throw error
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', rootDir)
  }
  if (fs.realpathSync(rootDir) !== rootDir) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', rootDir)
  }
  const entries = []
  const walk = (dirPath, relPrefix) => {
    let dirEntries
    try {
      dirEntries = fs.readdirSync(dirPath, { withFileTypes: true })
    } catch (error) {
      if (allowMissing && error?.code === 'ENOENT') return false
      throw error
    }
    dirEntries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    for (const entry of dirEntries) {
      if (
        !entry.name
        || entry.name === '.'
        || entry.name === '..'
        || entry.name.includes('/')
        || (platform === 'win32' && entry.name.includes('\\'))
        || entry.name.includes('\0')
      ) {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', path.join(dirPath, entry.name))
      }
      const full = path.join(dirPath, entry.name)
      const relPath = relPrefix ? `${relPrefix}/${entry.name}` : entry.name
      let st
      try {
        st = fs.lstatSync(full, { bigint: true })
      } catch (error) {
        if (allowMissing && error?.code === 'ENOENT') return false
        throw error
      }
      if (st.isSymbolicLink()) {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', full)
      }
      if (st.isDirectory()) {
        if (fs.realpathSync(full) !== full) {
          throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', full)
        }
        entries.push({
          path: relPath,
          kind: 'dir',
          mode: Number(st.mode & 0o7777n),
          dev: st.dev,
          ino: st.ino,
          mtimeNs: st.mtimeNs,
        })
        if (!walk(full, relPath)) return false
      } else if (st.isFile()) {
        let fd
        try {
          fd = openNoFollow(full, fs.constants.O_RDONLY)
        } catch (error) {
          if (allowMissing && error?.code === 'ENOENT') return false
          if (error?.code === 'ELOOP') throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', full)
          throw error
        }
        try {
          const fst = fs.fstatSync(fd, { bigint: true })
          if (!fst.isFile()) {
            throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', full)
          }
          const bytes = fs.readFileSync(fd)
          entries.push({
            path: relPath,
            kind: 'file',
            mode: Number(fst.mode & 0o7777n),
            dev: fst.dev,
            ino: fst.ino,
            nlink: fst.nlink,
            size: fst.size,
            mtimeNs: fst.mtimeNs,
            sha256: sha256(bytes),
          })
        } finally {
          fs.closeSync(fd)
        }
      } else {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', full)
      }
    }
    return true
  }
  if (!walk(rootDir, '')) return null
  return {
    root: {
      mode: Number(rootStat.mode & 0o7777n),
      dev: rootStat.dev,
      ino: rootStat.ino,
      mtimeNs: rootStat.mtimeNs,
    },
    entries,
  }
}

function sameDirTreeSnapshot(a, b) {
  if (!a || !b) return false
  if (
    a.root.mode !== b.root.mode
    || a.root.dev !== b.root.dev
    || a.root.ino !== b.root.ino
    || a.root.mtimeNs !== b.root.mtimeNs
  ) {
    return false
  }
  if (a.entries.length !== b.entries.length) return false
  for (let i = 0; i < a.entries.length; i++) {
    const x = a.entries[i]
    const y = b.entries[i]
    if (
      x.path !== y.path
      || x.kind !== y.kind
      || x.mode !== y.mode
      || x.dev !== y.dev
      || x.ino !== y.ino
      || x.mtimeNs !== y.mtimeNs
    ) {
      return false
    }
    if (x.kind === 'file') {
      if (x.nlink !== y.nlink || x.size !== y.size || x.sha256 !== y.sha256) return false
    }
  }
  return true
}

function diffDirTreeContent(actual, expected) {
  if (!actual || !expected) return 'missing directory tree snapshot'
  if (actual.root.mode !== expected.root.mode) {
    return `root directory mode mismatch (expected ${expected.root.mode.toString(8)}, got ${actual.root.mode.toString(8)})`
  }
  const expByPath = new Map(expected.entries.map(entry => [entry.path, entry]))
  const actByPath = new Map(actual.entries.map(entry => [entry.path, entry]))
  for (const [relPath, act] of actByPath) {
    const exp = expByPath.get(relPath)
    if (!exp) return `unexpected entry "${relPath}"`
    if (act.kind !== exp.kind) return `entry "${relPath}" kind mismatch (expected ${exp.kind}, got ${act.kind})`
    if (act.mode !== exp.mode) {
      return `entry "${relPath}" mode mismatch (expected ${exp.mode.toString(8)}, got ${act.mode.toString(8)})`
    }
    if (act.kind === 'file') {
      if (act.nlink !== 1n || act.nlink !== exp.nlink) {
        return `file "${relPath}" nlink mismatch (expected ${exp.nlink}, got ${act.nlink})`
      }
      if (act.size !== exp.size || act.sha256 !== exp.sha256) {
        return `file "${relPath}" content mismatch`
      }
    }
  }
  for (const relPath of expByPath.keys()) {
    if (!actByPath.has(relPath)) return `missing entry "${relPath}"`
  }
  return null
}

function verifyArtifactMatchesSnapshot(dirPath, { hasSnapshotField, expectedSnapshot, label, platform = process.platform }) {
  if (hasSnapshotField && !expectedSnapshot) {
    return { ok: false, reason: `swap-intent ${label} is invalid` }
  }
  if (!expectedSnapshot) {
    return { ok: true, reason: null }
  }
  let actual
  try {
    actual = snapshotDirTree(dirPath, { platform })
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') {
      return { ok: false, reason: `${label} target directory missing or unreadable (${error.code})` }
    }
    throw error
  }
  const diff = diffDirTreeContent(actual, expectedSnapshot)
  if (diff) {
    return { ok: false, reason: `${label} mismatch (${diff})` }
  }
  return { ok: true, reason: null }
}

function parseBigIntField(value, { allowNegative = false } = {}) {
  if (typeof value !== 'string') return null
  const pattern = allowNegative ? /^-?\d+$/ : /^\d+$/
  if (!pattern.test(value)) return null
  try {
    return BigInt(value)
  } catch {
    return null
  }
}

function isValidModeInt(mode) {
  return Number.isSafeInteger(mode) && mode >= 0 && mode <= 0o7777
}

function serializeBlobsTxEpoch(epoch) {
  if (!epoch || typeof epoch !== 'object') return null
  if (!epoch.exists) {
    return {
      exists: false,
      seq: 0,
      txId: null,
      state: null,
      raw: null,
      dev: null,
      ino: null,
    }
  }
  return {
    exists: true,
    seq: epoch.seq,
    txId: epoch.txId,
    state: epoch.state ?? null,
    raw: epoch.raw,
    dev: epoch.dev.toString(),
    ino: epoch.ino.toString(),
  }
}

function deserializeBlobsTxEpoch(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  if (typeof value.exists !== 'boolean') return null
  if (!value.exists) {
    if (
      value.seq !== 0
      || value.txId !== null
      || value.state !== null
      || value.raw !== null
      || value.dev !== null
      || value.ino !== null
    ) {
      return null
    }
    return { exists: false, seq: 0, txId: null, state: null, raw: null, dev: null, ino: null }
  }
  if (
    !Number.isSafeInteger(value.seq)
    || value.seq < 0
    || typeof value.txId !== 'string'
    || !value.txId
    || (value.state !== null && typeof value.state !== 'string')
    || typeof value.raw !== 'string'
  ) {
    return null
  }
  const dev = parseBigIntField(value.dev)
  const ino = parseBigIntField(value.ino)
  if (dev === null || ino === null) return null
  return {
    exists: true,
    seq: value.seq,
    txId: value.txId,
    state: value.state ?? null,
    raw: value.raw,
    dev,
    ino,
  }
}

function serializeDirTreeSnapshot(snap) {
  if (!snap || typeof snap !== 'object') return null
  return {
    root: {
      mode: snap.root.mode,
      dev: snap.root.dev.toString(),
      ino: snap.root.ino.toString(),
      mtimeNs: snap.root.mtimeNs.toString(),
    },
    entries: snap.entries.map(entry => (
      entry.kind === 'dir'
        ? {
            path: entry.path,
            kind: 'dir',
            mode: entry.mode,
            dev: entry.dev.toString(),
            ino: entry.ino.toString(),
            mtimeNs: entry.mtimeNs.toString(),
          }
        : {
            path: entry.path,
            kind: 'file',
            mode: entry.mode,
            dev: entry.dev.toString(),
            ino: entry.ino.toString(),
            nlink: entry.nlink.toString(),
            size: entry.size.toString(),
            mtimeNs: entry.mtimeNs.toString(),
            sha256: entry.sha256,
          }
    )),
  }
}

function deserializeDirTreeSnapshot(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  if (!value.root || typeof value.root !== 'object' || Array.isArray(value.root)) return null
  if (!Array.isArray(value.entries)) return null
  const rootDev = parseBigIntField(value.root.dev)
  const rootIno = parseBigIntField(value.root.ino)
  const rootMtimeNs = parseBigIntField(value.root.mtimeNs, { allowNegative: true })
  if (!isValidModeInt(value.root.mode) || rootDev === null || rootIno === null || rootMtimeNs === null) {
    return null
  }
  const entries = []
  for (const item of value.entries) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return null
    if (typeof item.path !== 'string' || !item.path) return null
    if (!isValidModeInt(item.mode)) return null
    const dev = parseBigIntField(item.dev)
    const ino = parseBigIntField(item.ino)
    const mtimeNs = parseBigIntField(item.mtimeNs, { allowNegative: true })
    if (dev === null || ino === null || mtimeNs === null) return null
    if (item.kind === 'dir') {
      entries.push({ path: item.path, kind: 'dir', mode: item.mode, dev, ino, mtimeNs })
    } else if (item.kind === 'file') {
      const nlink = parseBigIntField(item.nlink)
      const size = parseBigIntField(item.size)
      if (nlink === null || size === null || typeof item.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(item.sha256)) {
        return null
      }
      entries.push({
        path: item.path,
        kind: 'file',
        mode: item.mode,
        dev,
        ino,
        nlink,
        size,
        mtimeNs,
        sha256: item.sha256,
      })
    } else {
      return null
    }
  }
  return {
    root: {
      mode: value.root.mode,
      dev: rootDev,
      ino: rootIno,
      mtimeNs: rootMtimeNs,
    },
    entries,
  }
}

function verifyIntentLiveUnchanged({ intent, liveDir, currentEpoch, ownedSwapEpoch = null, attemptName, platform = process.platform }) {
  const intentPreStageEpoch = deserializeBlobsTxEpoch(intent?.preStageEpoch)
  const intentLiveSnapshot = deserializeDirTreeSnapshot(intent?.liveSnapshot)
  if (!intentPreStageEpoch || !intentLiveSnapshot) {
    return {
      ok: false,
      reason: 'swap-intent lacks verified preStageEpoch/liveSnapshot provenance',
    }
  }
  const epochUnchanged = currentEpoch.seq % 2 === 0
    ? sameBlobsTxEpoch(currentEpoch, intentPreStageEpoch)
    : Boolean(
        ownedSwapEpoch
        && ownedSwapEpoch.attempt === attemptName
        && ownedSwapEpoch.oddSeq === intentPreStageEpoch.seq + 1
        && ownedSwapEpoch.txId === intent?.swapEpochTxId,
      )
  if (!epochUnchanged) {
    return {
      ok: false,
      reason: `.blobs-tx.epoch advanced since swap intent (recorded seq ${intentPreStageEpoch.seq}, current seq ${currentEpoch.seq})`,
    }
  }
  const currentLiveSnapshot = snapshotDirTree(liveDir, { allowMissing: true, platform })
  if (!sameDirTreeSnapshot(currentLiveSnapshot, intentLiveSnapshot)) {
    return {
      ok: false,
      reason: 'live continuation directory changed since swap intent',
    }
  }
  return { ok: true, reason: null }
}

function collectJournalOwnedFiles(adapter, continuationPrefix, verified) {
  const owned = new Set(['head.json'])
  for (let seq = 1; seq <= verified.head.sequence; seq++) {
    owned.add(`record-${seq}.json`)
  }
  for (const record of verified.records) {
    if (!CHECKPOINT_PHASES.has(record.phase)) continue
    const snapRef = record.data?.snapshot
    if (snapRef && typeof snapRef.ref === 'string') {
      const snapRelKey = adapter.resolveSnapshotRelKey(continuationPrefix, snapRef.ref)
      owned.add(path.basename(snapRelKey))
    }
  }
  return [...owned].sort()
}

function deserializeJournalOwnedFiles(value) {
  if (!Array.isArray(value) || value.length === 0) return null
  const seen = new Set()
  const out = []
  for (const item of value) {
    if (typeof item !== 'string' || !item || item.includes('/') || item.includes('\\') || item.includes('\0')) {
      return null
    }
    const validName = item === 'head.json'
      || /^record-[1-9]\d*\.json$/.test(item)
      || /^snapshot-[a-f0-9-]+\.json$/.test(item)
    if (!validName || seen.has(item)) return null
    seen.add(item)
    out.push(item)
  }
  if (!seen.has('head.json')) return null
  return out.sort()
}

function resolveVerifiedJournalOwnedFiles({ intent, backupAdapter, continuationPrefix, backupVerified }) {
  const derived = collectJournalOwnedFiles(backupAdapter, continuationPrefix, backupVerified)
  const hasOwnedField = Boolean(intent && Object.hasOwn(intent, 'journalOwnedFiles'))
  if (hasOwnedField) {
    const parsed = deserializeJournalOwnedFiles(intent.journalOwnedFiles)
    if (!parsed || canonical(parsed) !== canonical(derived)) {
      return {
        ok: false,
        ownedSet: null,
        reason: 'swap-intent journalOwnedFiles is invalid or does not match verified pre-convert journal',
      }
    }
  }
  return { ok: true, ownedSet: new Set(derived), reason: null }
}

function detectPostSwapLiveDivergence(liveDir, stagedSnapshot, backupPath, journalOwnedFiles, { platform = process.platform } = {}) {
  const baseline = stagedSnapshot ?? snapshotDirTree(backupPath, { platform })
  const current = snapshotDirTree(liveDir, { platform })
  const ownedSet = journalOwnedFiles instanceof Set ? journalOwnedFiles : new Set(journalOwnedFiles ?? [])

  if (current.root.mode !== baseline.root.mode) {
    return `root directory mode changed (${baseline.root.mode.toString(8)} -> ${current.root.mode.toString(8)})`
  }

  const baseByPath = new Map(baseline.entries.map(entry => [entry.path, entry]))
  const curByPath = new Map(current.entries.map(entry => [entry.path, entry]))

  for (const [relPath, cur] of curByPath) {
    const base = baseByPath.get(relPath)
    if (!base) {
      return `post-swap added entry "${relPath}"`
    }
    if (cur.kind !== base.kind) {
      return `entry "${relPath}" changed kind (${base.kind} -> ${cur.kind})`
    }
    if (cur.kind === 'dir') {
      if (cur.mode !== base.mode) {
        return `directory "${relPath}" mode changed (${base.mode.toString(8)} -> ${cur.mode.toString(8)})`
      }
      continue
    }
    if (ownedSet.has(relPath)) {
      continue
    }
    if (
      cur.mode !== base.mode
      || cur.nlink !== base.nlink
      || cur.size !== base.size
      || cur.sha256 !== base.sha256
    ) {
      return `post-swap modified sibling file "${relPath}"`
    }
  }

  for (const [relPath, base] of baseByPath) {
    if (curByPath.has(relPath)) continue
    if (base.kind === 'file' && ownedSet.has(relPath)) {
      continue
    }
    return `post-swap deleted entry "${relPath}"`
  }

  return null
}

function extractReleaseFromSnapshotState(snapState) {
  if (!snapState || typeof snapState !== 'object') return null
  if (!snapState.pluginVersions || typeof snapState.pluginVersions !== 'object' || Array.isArray(snapState.pluginVersions)) {
    return null
  }
  return {
    ...(Object.hasOwn(snapState, 'workflowCompatibilityEpoch')
      ? { workflowCompatibilityEpoch: snapState.workflowCompatibilityEpoch }
      : {}),
    pluginVersions: snapState.pluginVersions,
  }
}

function collectStagedReleases({ verifiedPendingStaging, intent, workflowDir, attemptName, attemptDir, liveDir, migratingNames, platform = process.platform }) {
  const releases = []
  const seen = new Set()
  const push = rel => {
    if (!rel) return
    const key = canonical(rel)
    if (seen.has(key)) return
    seen.add(key)
    releases.push(rel)
  }
  push(extractReleaseFromSnapshotState(verifiedPendingStaging?.verified?.snapshot?.state))
  const candidateStaging = (typeof intent?.staging === 'string' && migratingNames.includes(intent.staging))
    ? intent.staging
    : migratingNames.at(-1)
  if (candidateStaging && candidateStaging !== verifiedPendingStaging?.stagingName) {
    const stagingPath = path.join(attemptDir, candidateStaging)
    const st = fs.lstatSync(stagingPath, { throwIfNoEntry: false })
    if (st && !st.isSymbolicLink() && st.isDirectory() && fs.realpathSync(stagingPath) === stagingPath) {
      try {
        const adapter = buildStagingVerifyAdapter({
          workflowDir,
          runPrefix: attemptName,
          stagingDir: stagingPath,
          liveDir,
          platform,
        })
        const verified = verifyContinuationJournal(adapter, `${attemptName}/continuation`)
        push(extractReleaseFromSnapshotState(verified.snapshot?.state))
      } catch (error) {
        if (!isDeterministicContinuationInvalidError(error)) throw error
      }
    }
  }
  if (intent?.targetPluginVersions && typeof intent.targetPluginVersions === 'object' && !Array.isArray(intent.targetPluginVersions)) {
    push({
      ...(intent.targetEpoch !== undefined && intent.targetEpoch !== null
        ? { workflowCompatibilityEpoch: intent.targetEpoch }
        : {}),
      pluginVersions: intent.targetPluginVersions,
    })
  }
  return releases
}

export function recoverInterruptedFilesConversions(workflowDir, {
  targetRelease = null,
  expectedTargetHash = null,
  sourceConfig = null,
  meter = null,
  hasExplicitConfig = false,
  platform = process.platform,
  _onRecoveryStep = null,
} = {}) {
  const realWorkflowDir = fs.realpathSync(path.resolve(workflowDir))
  drainPendingFileLease(path.join(realWorkflowDir, BLOBS_TX_LEASE_FILE))
  assertFilesBlobsTxEpochClean(realWorkflowDir, { allowConversionSwap: true })
  const recovered = []
  let pendingReleaseError = null
  const markerPath = path.join(realWorkflowDir, STORAGE_MARKER)

  for (const entry of fs.readdirSync(realWorkflowDir, { withFileTypes: true })) {
    if (!entry.name.startsWith('attempt_')) continue
    const attemptDir = path.join(realWorkflowDir, entry.name)
    const attemptStat = fs.lstatSync(attemptDir)
    if (attemptStat.isSymbolicLink()) throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', attemptDir)
    if (!attemptStat.isDirectory()) continue

    const initialEntries = fs.readdirSync(attemptDir)
    const hasInitialArtifacts = initialEntries.includes(SWAP_INTENT_FILE)
      || initialEntries.includes(RESERVED_SWAP_INTENT_FILE)
      || initialEntries.some(name =>
        (name.startsWith(ARTIFACT_OWNER_PREFIX) && name.endsWith(ARTIFACT_OWNER_SUFFIX))
        || BROKEN_CONVERT_DIR_RE.test(name),
      )
    if (!hasInitialArtifacts) continue

    withStorageLock(
      path.join(realWorkflowDir, '.workflow-open.lock'),
      false,
      3000,
      'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
      () => {
        withBlobsTxLease(realWorkflowDir, blobsTxLease => {
          const currentEpoch = assertFilesBlobsTxEpochClean(realWorkflowDir, { allowConversionSwap: true })
          const ownedSwapEpoch = findConversionOwnedSwapEpoch(realWorkflowDir, currentEpoch)
          const isAttemptOwnedOddEpoch = Boolean(ownedSwapEpoch && ownedSwapEpoch.attempt === entry.name)
          let finishedOwnedSwapEpoch = false
          const finishOwnedSwapEpochIfMatching = () => {
            if (!finishedOwnedSwapEpoch && isAttemptOwnedOddEpoch) {
              const finishToken = {
                oddSeq: ownedSwapEpoch.oddSeq,
                txId: ownedSwapEpoch.txId,
                finished: false,
              }
              finishBlobsTxEpochWithLease(realWorkflowDir, finishToken, blobsTxLease)
              finishedOwnedSwapEpoch = true
            }
          }
          if (
            fs.lstatSync(path.join(realWorkflowDir, 'workflow.sqlite'), { throwIfNoEntry: false })
            || fs.lstatSync(path.join(realWorkflowDir, '.workflow-init-v1'), { throwIfNoEntry: false })
          ) {
            throw fail('WORKFLOW_STORAGE_FORMAT_CONFLICT', realWorkflowDir)
          }

          const entries = fs.readdirSync(attemptDir)
          const liveDir = path.join(attemptDir, 'continuation')
          const {
            hasIntent,
            intentFile,
            intent,
            intentIdentity,
            preConvertNames,
            migratingNames,
            brokenNames,
            ownedDirIdentities,
            orphanOwnerMarkers,
          } = discoverOwnedConversionArtifacts(attemptDir, entry.name, entries, { ownedSwapEpoch })
          const removeDiscoveredArtifactDir = name =>
            removeOwnedArtifactDir(attemptDir, name, { expectedIdentity: ownedDirIdentities.get(name) ?? null })
          if (!hasIntent && !preConvertNames.length && !migratingNames.length && !brokenNames.length) {
            if (orphanOwnerMarkers.length > 0) {
              for (const orphan of orphanOwnerMarkers) fs.rmSync(orphan.markerPath, { force: true })
              syncDirectory(attemptDir)
            }
            return
          }

          for (const candidate of [
            'continuation',
            ...(hasIntent && intentFile ? [path.basename(intentFile)] : []),
            ...preConvertNames,
            ...migratingNames,
            ...brokenNames,
          ]) {
            const full = path.join(attemptDir, candidate)
            const st = fs.lstatSync(full, { throwIfNoEntry: false })
            if (st?.isSymbolicLink()) throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', full)
          }

          const hasStagedSnapshotField = Boolean(intent && Object.hasOwn(intent, 'stagedSnapshot'))
          const intentStagedSnapshot = hasStagedSnapshotField ? deserializeDirTreeSnapshot(intent.stagedSnapshot) : null
          const hasLiveSnapshotField = Boolean(intent && Object.hasOwn(intent, 'liveSnapshot'))
          const intentLiveSnapshot = hasLiveSnapshotField ? deserializeDirTreeSnapshot(intent.liveSnapshot) : null

          const verifiedPendingStaging = hasIntent
            ? verifyPendingStagingForIntent({
                workflowDir: realWorkflowDir,
                attemptName: entry.name,
                attemptDir,
                liveDir,
                intent,
                migratingNames,
                platform,
              })
            : null

          // Re-read .workflow-storage-v1 fresh under .workflow-open.lock and check BOTH
          // the staged release and targetRelease so a concurrently admitted newer release
          // (e.g. 1.1.0 > 1.0.0) NEVER has stale 1.0.0 staging promoted to live.
          let stagedReleaseError = null
          let targetReleaseError = null
          if (fs.lstatSync(markerPath, { throwIfNoEntry: false })) {
            const freshMarker = readFilesMarker(markerPath)
            const stagedReleases = collectStagedReleases({
              verifiedPendingStaging,
              intent,
              workflowDir: realWorkflowDir,
              attemptName: entry.name,
              attemptDir,
              liveDir,
              migratingNames,
              platform,
            })
            for (const stagedRelease of stagedReleases) {
              try {
                checkReleaseNeedsUpdate(freshMarker.release, stagedRelease)
              } catch (error) {
                stagedReleaseError ??= error
              }
            }
            if (targetRelease) {
              try {
                checkReleaseNeedsUpdate(freshMarker.release, targetRelease)
              } catch (error) {
                targetReleaseError = error
              }
            }
          }

          const stagingForbidden = Boolean(stagedReleaseError || targetReleaseError)
          const callerReleaseError = targetReleaseError ?? (!targetRelease ? stagedReleaseError : null)
          const stagingMatchesTarget = Boolean(
            !stagingForbidden
            && verifiedPendingStaging
            && pendingStagingMatchesTarget(verifiedPendingStaging, { targetRelease, expectedTargetHash, hasExplicitConfig }),
          )

          const rollbackCorruptLiveFromBackup = (chosenBackup, backupPath) => {
            const brokenOpId = randomUUID()
            const brokenName = `${BROKEN_CONVERT_PREFIX}${brokenOpId}`
            const brokenDir = path.join(attemptDir, brokenName)
            if (fs.lstatSync(brokenDir, { throwIfNoEntry: false })) {
              throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', brokenDir)
            }
            const effectiveLiveSnapshot = intentLiveSnapshot ?? snapshotDirTree(backupPath, { platform })
            const backupIdentity = statOwnedArtifactDirIdentity(backupPath)
            const corruptLiveIdentity = statOwnedArtifactDirIdentity(liveDir)
            let activeIntentFile = hasIntent ? intentFile : null
            let activeRollbackEpochToken = isAttemptOwnedOddEpoch
              ? { oddSeq: ownedSwapEpoch.oddSeq, txId: ownedSwapEpoch.txId, finished: false }
              : null
            if (!activeRollbackEpochToken) {
              const reservedIntentFile = path.join(attemptDir, RESERVED_SWAP_INTENT_FILE)
              const reservedIntentStat = fs.lstatSync(reservedIntentFile, { throwIfNoEntry: false })
              if (reservedIntentStat && (reservedIntentStat.isSymbolicLink() || !reservedIntentStat.isFile())) {
                throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', reservedIntentFile)
              }
              const curEvenEpoch = assertFilesBlobsTxEpochClean(realWorkflowDir)
              const backupOpId = chosenBackup.slice(PRE_CONVERT_PREFIX.length)
              const rollbackEpochTxId = `${CONVERT_ROLLBACK_EPOCH_TX_PREFIX}${backupOpId}-${randomUUID().slice(0, 8)}`
              const rollbackOddSeq = curEvenEpoch.seq + 1
              const rollbackStagingName = isValidConverterArtifactDirName(intent?.staging, 'staging')
                ? intent.staging
                : `${MIGRATING_PREFIX}${backupOpId}`
              const rollbackIntent = {
                schema: 1,
                ...(intent && typeof intent === 'object' ? intent : {}),
                format: SWAP_INTENT_FORMAT,
                live: 'continuation',
                staging: rollbackStagingName,
                backup: chosenBackup,
                backupDev: backupIdentity.dev,
                backupIno: backupIdentity.ino,
                expectedHeadChecksum: intent && Object.hasOwn(intent, 'expectedHeadChecksum')
                  ? intent.expectedHeadChecksum
                  : null,
                swapEpochTxId: rollbackEpochTxId,
                swapEpochOddSeq: rollbackOddSeq,
                liveSnapshot: intent?.liveSnapshot ?? serializeDirTreeSnapshot(effectiveLiveSnapshot),
                createdAt: typeof intent?.createdAt === 'string' && intent.createdAt
                  ? intent.createdAt
                  : new Date().toISOString(),
              }
              atomicWriteFile(reservedIntentFile, JSON.stringify(rollbackIntent, null, 2) + '\n', 0o600)
              if (hasIntent && intentFile && path.basename(intentFile) === SWAP_INTENT_FILE) {
                removeOwnedSwapIntent(attemptDir, intentFile, { expectedIdentity: intentIdentity })
              }
              activeIntentFile = reservedIntentFile
              activeRollbackEpochToken = beginBlobsTxEpochWithLease(realWorkflowDir, rollbackEpochTxId, blobsTxLease)
              _onRecoveryStep?.('opened-rollback-epoch', {
                attempt: entry.name,
                attemptDir,
                liveDir,
                backupPath,
                brokenDir,
                brokenName,
                intentFile: activeIntentFile,
                rollbackEpochToken: activeRollbackEpochToken,
              })
            }
            writeArtifactOwnerMarker(attemptDir, {
              attempt: entry.name,
              kind: 'broken',
              dirName: brokenName,
              opId: brokenOpId,
              targetDev: corruptLiveIdentity.dev,
              targetIno: corruptLiveIdentity.ino,
            })
            atomicRename(liveDir, brokenDir)
            syncDirectory(attemptDir)
            _onRecoveryStep?.('moved-corrupt-live', {
              attempt: entry.name,
              attemptDir,
              liveDir,
              backupPath,
              brokenDir,
              brokenName,
              intentFile: activeIntentFile,
              rollbackEpochToken: activeRollbackEpochToken,
            })
            atomicRename(backupPath, liveDir)
            syncDirectory(attemptDir)
            removeArtifactOwnerMarker(attemptDir, chosenBackup)
            syncDirectory(attemptDir)
            _onRecoveryStep?.('restored-backup-pre-epoch', {
              attempt: entry.name,
              attemptDir,
              liveDir,
              backupPath,
              brokenDir,
              brokenName,
              intentFile: activeIntentFile,
              rollbackEpochToken: activeRollbackEpochToken,
            })
            const restoredSnapCheck = verifyArtifactMatchesSnapshot(liveDir, {
              hasSnapshotField: true,
              expectedSnapshot: effectiveLiveSnapshot,
              label: 'liveSnapshot',
              platform,
            })
            if (!restoredSnapCheck.ok || !verifyFilesContinuationDir(realWorkflowDir, entry.name, liveDir, liveDir, { platform })) {
              throw fail(
                'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                `${entry.name}: restored live continuation failed verification${restoredSnapCheck.ok ? '' : ` (${restoredSnapCheck.reason})`}; refusing to advance odd epoch`,
              )
            }
            finishBlobsTxEpochWithLease(realWorkflowDir, activeRollbackEpochToken, blobsTxLease)
            finishedOwnedSwapEpoch = true
            removeOwnedArtifactDir(attemptDir, brokenName, { expectedIdentity: corruptLiveIdentity })
            if (activeIntentFile) {
              removeOwnedSwapIntent(attemptDir, activeIntentFile, {
                expectedIdentity: activeIntentFile === intentFile ? intentIdentity : null,
              })
            }
            for (const name of migratingNames) removeDiscoveredArtifactDir(name)
            for (const name of preConvertNames) {
              if (name !== chosenBackup) removeDiscoveredArtifactDir(name)
            }
            for (const name of brokenNames) {
              if (name !== brokenName) removeDiscoveredArtifactDir(name)
            }
            for (const orphan of orphanOwnerMarkers) fs.rmSync(orphan.markerPath, { force: true })
            syncDirectory(attemptDir)
            recovered.push({ attempt: entry.name, action: 'replaced-corrupt-live-from-pre-convert', source: chosenBackup })
            if (callerReleaseError) pendingReleaseError ??= callerReleaseError
          }

          const liveStat = fs.lstatSync(liveDir, { throwIfNoEntry: false })
          if (!liveStat) {
            // If a cryptographically verified swap-intent staging dir matches the caller's target
            // release, configHash, AND full stagedSnapshot tree (AND is not superseded by a newer
            // admitted release), complete the swap cleanly!
            if (stagingMatchesTarget && verifiedPendingStaging) {
              atomicRename(verifiedPendingStaging.stagingPath, liveDir)
              syncDirectory(attemptDir)
              removeArtifactOwnerMarker(attemptDir, verifiedPendingStaging.stagingName)
              syncDirectory(attemptDir)
              _onRecoveryStep?.('completed-staging-pre-epoch', {
                attempt: entry.name,
                attemptDir,
                liveDir,
                stagingPath: verifiedPendingStaging.stagingPath,
                intentFile,
              })
              finishOwnedSwapEpochIfMatching()
              if (hasIntent) removeOwnedSwapIntent(attemptDir, intentFile, { expectedIdentity: intentIdentity })
              for (const name of migratingNames) {
                if (name !== verifiedPendingStaging.stagingName) removeDiscoveredArtifactDir(name)
              }
              for (const name of preConvertNames) removeDiscoveredArtifactDir(name)
              for (const name of brokenNames) removeDiscoveredArtifactDir(name)
              for (const orphan of orphanOwnerMarkers) fs.rmSync(orphan.markerPath, { force: true })
              syncDirectory(attemptDir)
              recovered.push({ attempt: entry.name, action: 'completed-from-staging', source: verifiedPendingStaging.stagingName })
              return
            }
            const chosenBackup = (intent?.backup && preConvertNames.includes(intent.backup))
              ? intent.backup
              : preConvertNames.at(-1)
            if (chosenBackup) {
              const backupPath = path.join(attemptDir, chosenBackup)
              const backupSnapCheck = verifyArtifactMatchesSnapshot(backupPath, {
                hasSnapshotField: hasLiveSnapshotField,
                expectedSnapshot: intentLiveSnapshot,
                label: 'liveSnapshot',
                platform,
              })
              if (!backupSnapCheck.ok) {
                throw fail(
                  'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                  `${entry.name}: pre-convert backup failed integrity verification (${backupSnapCheck.reason}); refusing to restore damaged backup`,
                )
              }
              if (!verifyFilesContinuationDir(realWorkflowDir, entry.name, backupPath, liveDir, { platform })) {
                throw fail('DIRECT_NO_SAFE_CHECKPOINT', `${entry.name}: pre-convert backup failed verification`)
              }
              atomicRename(backupPath, liveDir)
              syncDirectory(attemptDir)
              removeArtifactOwnerMarker(attemptDir, chosenBackup)
              syncDirectory(attemptDir)
              _onRecoveryStep?.('restored-pre-convert-pre-epoch', {
                attempt: entry.name,
                attemptDir,
                liveDir,
                backupPath,
                intentFile,
              })
              if (hasLiveSnapshotField) {
                const restoredSnapCheck = verifyArtifactMatchesSnapshot(liveDir, {
                  hasSnapshotField: true,
                  expectedSnapshot: intentLiveSnapshot,
                  label: 'liveSnapshot',
                  platform,
                })
                if (!restoredSnapCheck.ok || !verifyFilesContinuationDir(realWorkflowDir, entry.name, liveDir, liveDir, { platform })) {
                  throw fail(
                    'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                    `${entry.name}: restored live continuation failed verification${restoredSnapCheck.ok ? '' : ` (${restoredSnapCheck.reason})`}; refusing to advance odd epoch`,
                  )
                }
              }
              finishOwnedSwapEpochIfMatching()
              if (hasIntent) removeOwnedSwapIntent(attemptDir, intentFile, { expectedIdentity: intentIdentity })
              for (const name of migratingNames) removeDiscoveredArtifactDir(name)
              for (const name of preConvertNames) {
                if (name !== chosenBackup) removeDiscoveredArtifactDir(name)
              }
              for (const name of brokenNames) removeDiscoveredArtifactDir(name)
              for (const orphan of orphanOwnerMarkers) fs.rmSync(orphan.markerPath, { force: true })
              syncDirectory(attemptDir)
              recovered.push({ attempt: entry.name, action: 'restored-from-pre-convert', source: chosenBackup })
              if (callerReleaseError) pendingReleaseError ??= callerReleaseError
              return
            }
            if (stagingForbidden) {
              pendingReleaseError ??= (targetReleaseError ?? stagedReleaseError)
              return
            }
            const chosenStaging = (intent?.staging && migratingNames.includes(intent.staging))
              ? intent.staging
              : migratingNames.at(-1)
            if (chosenStaging) {
              const stagingPath = path.join(attemptDir, chosenStaging)
              const stagingSnapCheck = verifyArtifactMatchesSnapshot(stagingPath, {
                hasSnapshotField: hasStagedSnapshotField,
                expectedSnapshot: intentStagedSnapshot,
                label: 'stagedSnapshot',
                platform,
              })
              if (!stagingSnapCheck.ok) {
                throw fail(
                  'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                  `${entry.name}: staging continuation failed integrity verification (${stagingSnapCheck.reason}); refusing to promote damaged staging`,
                )
              }
              if (!verifyFilesContinuationDir(realWorkflowDir, entry.name, stagingPath, liveDir, { platform })) {
                throw fail('DIRECT_NO_SAFE_CHECKPOINT', `${entry.name}: staging continuation failed verification`)
              }
              atomicRename(stagingPath, liveDir)
              syncDirectory(attemptDir)
              removeArtifactOwnerMarker(attemptDir, chosenStaging)
              syncDirectory(attemptDir)
              _onRecoveryStep?.('completed-staging-pre-epoch', {
                attempt: entry.name,
                attemptDir,
                liveDir,
                stagingPath,
                intentFile,
              })
              finishOwnedSwapEpochIfMatching()
              if (hasIntent) removeOwnedSwapIntent(attemptDir, intentFile, { expectedIdentity: intentIdentity })
              for (const name of migratingNames) {
                if (name !== chosenStaging) removeDiscoveredArtifactDir(name)
              }
              for (const name of brokenNames) removeDiscoveredArtifactDir(name)
              for (const orphan of orphanOwnerMarkers) fs.rmSync(orphan.markerPath, { force: true })
              syncDirectory(attemptDir)
              recovered.push({ attempt: entry.name, action: 'completed-from-staging', source: chosenStaging })
              return
            }
            if (hasIntent || brokenNames.length > 0 || orphanOwnerMarkers.length > 0) {
              if (hasIntent) removeOwnedSwapIntent(attemptDir, intentFile, { expectedIdentity: intentIdentity })
              for (const name of brokenNames) removeDiscoveredArtifactDir(name)
              for (const orphan of orphanOwnerMarkers) fs.rmSync(orphan.markerPath, { force: true })
              syncDirectory(attemptDir)
            }
            if (callerReleaseError) pendingReleaseError ??= callerReleaseError
            return
          }

          if (!liveStat.isDirectory()) throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', liveDir)

          // If BOTH pre-convert backup and migrating staging directories exist alongside
          // an existing live continuation/ directory, conversion was interrupted at moved-live
          // (where liveDir was renamed away) and a writer subsequently recreated/populated liveDir.
          // NEVER delete or overwrite liveDir — fail closed preserving all acknowledged writes!
          if (preConvertNames.length > 0 && migratingNames.length > 0) {
            throw fail(
              'WORKFLOW_CONVERSION_LIVE_DIVERGED',
              `${entry.name}: live continuation directory exists alongside both pre-convert backup and migrating staging artifacts (diverged write after moved-live); refusing to overwrite or delete live continuation`,
            )
          }

          const liveValid = verifyFilesContinuationDir(realWorkflowDir, entry.name, liveDir, liveDir, { platform })

          // If BOTH staging and pre-convert directories are already gone while the converter
          // still owns the odd .blobs-tx.epoch (e.g. interrupted after renaming verified
          // pre-convert -> live during rollback or staging -> live during forward swap, BEFORE
          // advancing the epoch), verify the FULL live tree matches either liveSnapshot or
          // stagedSnapshot before advancing the odd epoch back to clean EVEN!
          if (isAttemptOwnedOddEpoch && migratingNames.length === 0 && preConvertNames.length === 0) {
            const liveMatchesLiveSnapshot = Boolean(
              intentLiveSnapshot
              && verifyArtifactMatchesSnapshot(liveDir, {
                hasSnapshotField: true,
                expectedSnapshot: intentLiveSnapshot,
                label: 'liveSnapshot',
                platform,
              }).ok,
            )
            const liveMatchesStagedSnapshot = Boolean(
              intentStagedSnapshot
              && verifyArtifactMatchesSnapshot(liveDir, {
                hasSnapshotField: true,
                expectedSnapshot: intentStagedSnapshot,
                label: 'stagedSnapshot',
                platform,
              }).ok,
            )
            if (!liveValid || (!liveMatchesLiveSnapshot && !liveMatchesStagedSnapshot)) {
              throw fail(
                'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                `${entry.name}: live continuation under owned odd swap epoch matches neither liveSnapshot nor stagedSnapshot; refusing to advance odd epoch`,
              )
            }
            finishOwnedSwapEpochIfMatching()
            if (hasIntent) removeOwnedSwapIntent(attemptDir, intentFile, { expectedIdentity: intentIdentity })
            for (const name of brokenNames) removeDiscoveredArtifactDir(name)
            for (const orphan of orphanOwnerMarkers) fs.rmSync(orphan.markerPath, { force: true })
            syncDirectory(attemptDir)
            recovered.push({
              attempt: entry.name,
              action: 'cleaned-leftover-artifacts',
              finalized: liveMatchesLiveSnapshot && !liveMatchesStagedSnapshot ? 'rollback' : 'swap',
            })
            if (callerReleaseError) pendingReleaseError ??= callerReleaseError
            return
          }

          if (liveValid) {
            // If we crashed AFTER renaming staging -> live and BEFORE advancing the
            // converter-owned odd .blobs-tx.epoch to even (migrating gone, pre-convert present,
            // odd epoch still owned), NO public write could have been acknowledged after swap.
            // Verify the FULL live tree against intent.stagedSnapshot before committing!
            if (isAttemptOwnedOddEpoch && migratingNames.length === 0 && preConvertNames.length > 0) {
              const liveStagedCheck = verifyArtifactMatchesSnapshot(liveDir, {
                hasSnapshotField: true,
                expectedSnapshot: intentStagedSnapshot,
                label: 'stagedSnapshot',
                platform,
              })
              if (!liveStagedCheck.ok) {
                const chosenBackup = (intent?.backup && preConvertNames.includes(intent.backup))
                  ? intent.backup
                  : preConvertNames.at(-1)
                if (!chosenBackup) {
                  throw fail(
                    'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                    `${entry.name}: swapped live continuation failed stagedSnapshot verification (${liveStagedCheck.reason}) and no pre-convert backup is available`,
                  )
                }
                const backupPath = path.join(attemptDir, chosenBackup)
                const backupSnapCheck = verifyArtifactMatchesSnapshot(backupPath, {
                  hasSnapshotField: true,
                  expectedSnapshot: intentLiveSnapshot,
                  label: 'liveSnapshot',
                  platform,
                })
                if (!backupSnapCheck.ok) {
                  throw fail(
                    'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                    `${entry.name}: swapped live continuation failed stagedSnapshot verification (${liveStagedCheck.reason}) and pre-convert backup failed integrity verification (${backupSnapCheck.reason}); refusing to commit or overwrite`,
                  )
                }
                const backupVerification = tryVerifyFilesContinuationDir(realWorkflowDir, entry.name, backupPath, liveDir, { platform })
                if (!backupVerification.ok) {
                  throw fail(
                    'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                    `${entry.name}: swapped live continuation failed stagedSnapshot verification (${liveStagedCheck.reason}) and pre-convert backup failed journal verification`,
                  )
                }
                rollbackCorruptLiveFromBackup(chosenBackup, backupPath)
                return
              }
            }

            // If crash happened right after writing swap-intent.json (before moving live) AND the
            // caller's profile was already migrated (so live no longer matches sourceConfig, while
            // the verified staging dir matches target and is not superseded by a newer release),
            // complete the atomic swap cleanly!
            if (
              stagingMatchesTarget
              && verifiedPendingStaging
              && !liveContinuationMatchesSourceOrTarget(realWorkflowDir, entry.name, liveDir, {
                targetRelease,
                expectedTargetHash,
                sourceConfig,
                meter,
                platform,
              })
            ) {
              // Verify BOTH .blobs-tx.epoch AND the full liveDir tree snapshot match the
              // durable swap-intent provenance BEFORE moving/overwriting liveDir. If any write
              // landed between intent and odd epoch (or if intent lacks provenance), remove
              // stale staging/intent WITHOUT touching liveDir and fail closed!
              const liveCheck = verifyIntentLiveUnchanged({
                intent,
                liveDir,
                currentEpoch,
                ownedSwapEpoch,
                attemptName: entry.name,
                platform,
              })
              if (!liveCheck.ok) {
                finishOwnedSwapEpochIfMatching()
                if (hasIntent) removeOwnedSwapIntent(attemptDir, intentFile, { expectedIdentity: intentIdentity })
                for (const name of migratingNames) removeDiscoveredArtifactDir(name)
                for (const name of preConvertNames) removeDiscoveredArtifactDir(name)
                for (const name of brokenNames) removeDiscoveredArtifactDir(name)
                for (const orphan of orphanOwnerMarkers) fs.rmSync(orphan.markerPath, { force: true })
                syncDirectory(attemptDir)
                throw fail(
                  'WORKFLOW_CONVERSION_LIVE_DIVERGED',
                  `${entry.name}: ${liveCheck.reason}; removed stale staging artifacts and refused to overwrite live continuation`,
                )
              }
              const backupOpId = randomUUID().slice(0, 12)
              const backupName = isValidConverterArtifactDirName(intent?.backup, 'pre-convert')
                ? intent.backup
                : `${PRE_CONVERT_PREFIX}${backupOpId}`
              const backupPath = path.join(attemptDir, backupName)
              const effectiveBackupOpId = backupName.slice(PRE_CONVERT_PREFIX.length)
              const stagingIdentity = statOwnedArtifactDirIdentity(verifiedPendingStaging.stagingPath)
              const liveIdentity = statOwnedArtifactDirIdentity(liveDir)
              let activeIntentFile = intentFile
              let activeSwapEpochToken = isAttemptOwnedOddEpoch
                ? { oddSeq: ownedSwapEpoch.oddSeq, txId: ownedSwapEpoch.txId, finished: false }
                : null
              if (!activeSwapEpochToken) {
                const reservedIntentFile = path.join(attemptDir, RESERVED_SWAP_INTENT_FILE)
                const reservedIntentStat = fs.lstatSync(reservedIntentFile, { throwIfNoEntry: false })
                if (reservedIntentStat && (reservedIntentStat.isSymbolicLink() || !reservedIntentStat.isFile())) {
                  throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', reservedIntentFile)
                }
                const swapEpochTxId = `${CONVERT_SWAP_EPOCH_TX_PREFIX}recover-${randomUUID().slice(0, 12)}`
                const curEvenEpoch = assertFilesBlobsTxEpochClean(realWorkflowDir)
                const updatedIntent = {
                  schema: 1,
                  ...(intent && typeof intent === 'object' ? intent : {}),
                  format: SWAP_INTENT_FORMAT,
                  live: 'continuation',
                  staging: verifiedPendingStaging.stagingName,
                  backup: backupName,
                  stagingDev: stagingIdentity.dev,
                  stagingIno: stagingIdentity.ino,
                  backupDev: liveIdentity.dev,
                  backupIno: liveIdentity.ino,
                  expectedHeadChecksum: intent && Object.hasOwn(intent, 'expectedHeadChecksum')
                    ? intent.expectedHeadChecksum
                    : null,
                  swapEpochTxId,
                  swapEpochOddSeq: curEvenEpoch.seq + 1,
                  createdAt: typeof intent?.createdAt === 'string' && intent.createdAt
                    ? intent.createdAt
                    : new Date().toISOString(),
                }
                atomicWriteFile(reservedIntentFile, JSON.stringify(updatedIntent, null, 2) + '\n', 0o600)
                if (hasIntent && intentFile && path.basename(intentFile) === SWAP_INTENT_FILE) {
                  removeOwnedSwapIntent(attemptDir, intentFile, { expectedIdentity: intentIdentity })
                }
                activeIntentFile = reservedIntentFile
                activeSwapEpochToken = beginBlobsTxEpochWithLease(realWorkflowDir, swapEpochTxId, blobsTxLease)
              }
              if (fs.lstatSync(backupPath, { throwIfNoEntry: false })) {
                throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', backupPath)
              }
              writeArtifactOwnerMarker(attemptDir, {
                attempt: entry.name,
                kind: 'pre-convert',
                dirName: backupName,
                opId: effectiveBackupOpId,
                targetDev: liveIdentity.dev,
                targetIno: liveIdentity.ino,
              })
              atomicRename(liveDir, backupPath)
              syncDirectory(attemptDir)
              atomicRename(verifiedPendingStaging.stagingPath, liveDir)
              syncDirectory(attemptDir)
              removeArtifactOwnerMarker(attemptDir, verifiedPendingStaging.stagingName)
              syncDirectory(attemptDir)
              finishBlobsTxEpochWithLease(realWorkflowDir, activeSwapEpochToken, blobsTxLease)
              finishedOwnedSwapEpoch = true
              removeOwnedSwapIntent(attemptDir, activeIntentFile, {
                expectedIdentity: activeIntentFile === intentFile ? intentIdentity : null,
              })
              removeOwnedArtifactDir(attemptDir, backupName, { expectedIdentity: liveIdentity })
              for (const name of migratingNames) {
                if (name !== verifiedPendingStaging.stagingName) removeDiscoveredArtifactDir(name)
              }
              for (const name of preConvertNames) {
                if (name !== backupName) removeDiscoveredArtifactDir(name)
              }
              for (const name of brokenNames) removeDiscoveredArtifactDir(name)
              for (const orphan of orphanOwnerMarkers) fs.rmSync(orphan.markerPath, { force: true })
              syncDirectory(attemptDir)
              recovered.push({ attempt: entry.name, action: 'completed-from-staging', source: verifiedPendingStaging.stagingName })
              return
            }
            finishOwnedSwapEpochIfMatching()
            if (hasIntent) removeOwnedSwapIntent(attemptDir, intentFile, { expectedIdentity: intentIdentity })
            for (const name of migratingNames) removeDiscoveredArtifactDir(name)
            for (const name of preConvertNames) removeDiscoveredArtifactDir(name)
            for (const name of brokenNames) removeDiscoveredArtifactDir(name)
            for (const orphan of orphanOwnerMarkers) fs.rmSync(orphan.markerPath, { force: true })
            syncDirectory(attemptDir)
            recovered.push({ attempt: entry.name, action: 'cleaned-leftover-artifacts' })
            if (callerReleaseError) pendingReleaseError ??= callerReleaseError
            return
          }

          // Never delete an existing live continuation/ directory to install a migrating staging dir!
          if (migratingNames.length > 0) {
            throw fail(
              'WORKFLOW_CONVERSION_LIVE_DIVERGED',
              `${entry.name}: live continuation directory is invalid while migrating staging artifacts exist; refusing to overwrite or delete live continuation`,
            )
          }

          const chosenBackup = (intent?.backup && preConvertNames.includes(intent.backup))
            ? intent.backup
            : preConvertNames.at(-1)
          if (chosenBackup) {
            const backupPath = path.join(attemptDir, chosenBackup)
            if (isAttemptOwnedOddEpoch) {
              const backupSnapCheck = verifyArtifactMatchesSnapshot(backupPath, {
                hasSnapshotField: true,
                expectedSnapshot: intentLiveSnapshot,
                label: 'liveSnapshot',
                platform,
              })
              if (!backupSnapCheck.ok) {
                throw fail(
                  'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                  `${entry.name}: pre-convert backup failed integrity verification (${backupSnapCheck.reason}); refusing to replace corrupt live continuation with damaged backup`,
                )
              }
              const backupVerification = tryVerifyFilesContinuationDir(realWorkflowDir, entry.name, backupPath, liveDir, { platform })
              if (!backupVerification.ok) {
                throw fail('DIRECT_NO_SAFE_CHECKPOINT', `${entry.name}: both live and pre-convert continuation failed verification`)
              }
              rollbackCorruptLiveFromBackup(chosenBackup, backupPath)
              return
            }
            const backupVerification = tryVerifyFilesContinuationDir(realWorkflowDir, entry.name, backupPath, liveDir, { platform })
            if (!backupVerification.ok) {
              throw fail('DIRECT_NO_SAFE_CHECKPOINT', `${entry.name}: both live and pre-convert continuation failed verification`)
            }
            if (hasStagedSnapshotField && !intentStagedSnapshot) {
              throw fail(
                'WORKFLOW_CONVERSION_LIVE_DIVERGED',
                `${entry.name}: swap-intent stagedSnapshot is invalid; refusing to roll back or delete corrupt live continuation`,
              )
            }
            const ownedFilesCheck = resolveVerifiedJournalOwnedFiles({
              intent,
              backupAdapter: backupVerification.adapter,
              continuationPrefix: `${entry.name}/continuation`,
              backupVerified: backupVerification.verified,
            })
            if (!ownedFilesCheck.ok) {
              throw fail(
                'WORKFLOW_CONVERSION_LIVE_DIVERGED',
                `${entry.name}: ${ownedFilesCheck.reason}; refusing to roll back or delete corrupt live continuation`,
              )
            }
            const divergence = detectPostSwapLiveDivergence(liveDir, intentStagedSnapshot, backupPath, ownedFilesCheck.ownedSet, { platform })
            if (divergence) {
              throw fail(
                'WORKFLOW_CONVERSION_LIVE_DIVERGED',
                `${entry.name}: corrupt swapped live continuation has post-swap divergence (${divergence}); refusing to roll back or delete live continuation`,
              )
            }
            const backupSnapCheck = verifyArtifactMatchesSnapshot(backupPath, {
              hasSnapshotField: hasLiveSnapshotField,
              expectedSnapshot: intentLiveSnapshot,
              label: 'liveSnapshot',
              platform,
            })
            if (!backupSnapCheck.ok) {
              throw fail(
                'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
                `${entry.name}: pre-convert backup failed integrity verification (${backupSnapCheck.reason}); refusing to replace corrupt live continuation with damaged backup`,
              )
            }
            rollbackCorruptLiveFromBackup(chosenBackup, backupPath)
            return
          }
          if (callerReleaseError || stagingForbidden) {
            pendingReleaseError ??= (targetReleaseError ?? stagedReleaseError)
          }
        })
      },
    )
  }
  if (pendingReleaseError) throw pendingReleaseError
  assertFilesBlobsTxEpochClean(realWorkflowDir)
  return recovered
}

function stagedReplaceFilesContinuation({
  workflowDir,
  continuationPrefix,
  updates,
  expectedHeadChecksum,
  expectedPreStageEpoch = null,
  onStep = null,
  beforePublish = null,
  afterPublish = null,
  platform = process.platform,
}) {
  const realWorkflowDir = fs.realpathSync(path.resolve(workflowDir))
  const runPrefix = continuationPrefix.slice(0, -'/continuation'.length)
  const attemptDir = assertSafeFilesPath(realWorkflowDir, runPrefix, { expectDirectory: true, platform })
  const liveDir = assertSafeFilesPath(realWorkflowDir, continuationPrefix, { expectDirectory: true, platform })

  // Snapshot BOTH .blobs-tx.epoch AND the recursive structural fingerprint of liveDir
  // BEFORE reading/staging so any concurrent blob write or directory mutation completed
  // during or after staging is detected before swap.
  const preStageEpoch = assertFilesBlobsTxEpochClean(realWorkflowDir)
  if (expectedPreStageEpoch && !sameBlobsTxEpoch(expectedPreStageEpoch, preStageEpoch)) {
    throw fail(
      'DIRECT_EXECUTION_LEASE_HELD',
      `${continuationPrefix}: concurrent files blob write completed before staging (epoch ${expectedPreStageEpoch.seq} -> ${preStageEpoch.seq})`,
    )
  }
  const liveSnapshot = snapshotDirTree(liveDir, { platform })

  const opId = randomUUID().slice(0, 12)
  const stagingName = `${MIGRATING_PREFIX}${opId}`
  const backupName = `${PRE_CONVERT_PREFIX}${opId}`
  const stagingDir = path.join(attemptDir, stagingName)
  const backupOldDir = path.join(attemptDir, backupName)
  // Always persist new converter swap intents strictly at the reserved dot-prefixed
  // filename (.pending-convert-swap-intent.json), which public DshBlobStore rejects,
  // so new conversions NEVER touch or collide with public continuation.swap-intent.json.
  const intentFile = path.join(attemptDir, RESERVED_SWAP_INTENT_FILE)
  const initialIntentStat = fs.lstatSync(intentFile, { throwIfNoEntry: false })
  if (initialIntentStat && (initialIntentStat.isSymbolicLink() || !initialIntentStat.isFile())) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', intentFile)
  }

  let verifiedSnapshotState = null
  let journalOwnedFiles = null
  const liveDirMode = fs.lstatSync(liveDir).mode & 0o7777
  if (fs.lstatSync(stagingDir, { throwIfNoEntry: false })) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', stagingDir)
  }
  // 1. Create a reserved temporary staging directory, record its exact (dev, ino)
  //    in the converter ownership marker, rename it to continuation.migrating-<uuid>/,
  //    then recursively copy live continuation/ into it and apply updates.
  const tempStagingName = `${BROKEN_CONVERT_PREFIX}${randomUUID()}`
  const tempStagingDir = path.join(attemptDir, tempStagingName)
  if (fs.lstatSync(tempStagingDir, { throwIfNoEntry: false })) {
    throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', tempStagingDir)
  }
  fs.mkdirSync(tempStagingDir, { mode: 0o700 })
  let stagingIdentity = null
  try {
    stagingIdentity = statOwnedArtifactDirIdentity(tempStagingDir)
    writeArtifactOwnerMarker(attemptDir, {
      attempt: runPrefix,
      kind: 'staging',
      dirName: stagingName,
      opId,
      targetDev: stagingIdentity.dev,
      targetIno: stagingIdentity.ino,
    })
    atomicRename(tempStagingDir, stagingDir)
    syncDirectory(attemptDir)
  } catch (error) {
    try { removeOwnedArtifactDir(attemptDir, stagingName, { expectedIdentity: stagingIdentity }) } catch {}
    try { removeTreeForce(tempStagingDir) } catch {}
    try { syncDirectory(attemptDir) } catch {}
    throw error
  }
  try {
    const updateMap = new Map()
    for (const item of updates) {
      if (!item.key.startsWith(continuationPrefix + '/')) {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', item.key)
      }
      const base = item.key.slice(continuationPrefix.length + 1)
      if (!base || base.includes('/') || base.includes('\\') || base === '.' || base === '..') {
        throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', item.key)
      }
      updateMap.set(base, item.bytes)
    }

    copyLiveContinuationToStaging(liveDir, stagingDir, updateMap, { platform })
    syncDirectory(attemptDir)

    // 2. Full journal verification on staging dir BEFORE touching live continuation/
    const stagingAdapter = buildStagingVerifyAdapter({
      workflowDir: realWorkflowDir,
      runPrefix,
      stagingDir,
      liveDir,
      platform,
    })
    const verified = verifyContinuationJournal(stagingAdapter, continuationPrefix)
    if (expectedHeadChecksum && verified.head.record !== expectedHeadChecksum) {
      throw fail('VERIFY_STAGED_CONTINUATION_HEAD_MISMATCH', continuationPrefix)
    }
    verifiedSnapshotState = verified.snapshot?.state ?? null
    journalOwnedFiles = collectJournalOwnedFiles(stagingAdapter, continuationPrefix, verified)
    if (process.platform !== 'win32') {
      fs.chmodSync(stagingDir, liveDirMode)
    }
  } catch (error) {
    removeOwnedArtifactDir(attemptDir, stagingName, { expectedIdentity: stagingIdentity })
    syncDirectory(attemptDir)
    throw error
  }

  onStep?.('staged', { attemptDir, liveDir, stagingDir, backupOldDir, intentFile })

  let publishEntered = false
  try {
    withStorageLock(
      path.join(realWorkflowDir, '.workflow-open.lock'),
      false,
      3000,
      'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
      () => {
        withBlobsTxLease(realWorkflowDir, blobsTxLease => {
          // Re-verify blobs-tx epoch, unchanged live continuation/ tree, and release/marker
          // under BOTH .workflow-open.lock AND .blobs-tx.lock BEFORE writing swap intent or
          // publishing the staged continuation checkpoint.
          let postLockEpoch
          try {
            postLockEpoch = assertFilesBlobsTxEpochClean(realWorkflowDir)
            if (!sameBlobsTxEpoch(preStageEpoch, postLockEpoch)) {
              throw fail(
                'DIRECT_EXECUTION_LEASE_HELD',
                `${continuationPrefix}: concurrent files blob write completed during staging (epoch ${preStageEpoch.seq} -> ${postLockEpoch.seq})`,
              )
            }
            const postLockSnapshot = snapshotDirTree(liveDir, { allowMissing: true, platform })
            if (!sameDirTreeSnapshot(liveSnapshot, postLockSnapshot)) {
              throw fail(
                'DIRECT_EXECUTION_LEASE_HELD',
                `${continuationPrefix}: live continuation directory changed during staging`,
              )
            }
            beforePublish?.()
            blobsTxLease.check()
          } catch (error) {
            try {
              removeOwnedArtifactDir(attemptDir, stagingName, { expectedIdentity: stagingIdentity })
              syncDirectory(attemptDir)
            } catch {}
            throw error
          }

          publishEntered = true

          // 3. Write durable swap intent strictly to the reserved .pending-convert-swap-intent.json
          //    path (fsynced), recording verified target metadata, conversion-owned swap epoch
          //    identity, pre-stage epoch & liveDir tree snapshot, stagedDir tree snapshot, and
          //    exact journal-owned file set computed BEFORE the first rename so recovery can
          //    validate pending swaps, verify replacement trees, detect post-intent live writes,
          //    and protect post-swap ordinary blobs without ever touching public blob names.
          const lockedIntentStat = fs.lstatSync(intentFile, { throwIfNoEntry: false })
          if (lockedIntentStat && (lockedIntentStat.isSymbolicLink() || !lockedIntentStat.isFile())) {
            throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', intentFile)
          }
          const stagedSnapshot = snapshotDirTree(stagingDir, { platform })
          const liveIdentity = statOwnedArtifactDirIdentity(liveDir)
          const swapEpochTxId = `${CONVERT_SWAP_EPOCH_TX_PREFIX}${opId}-${randomUUID().slice(0, 8)}`
          const swapEpochOddSeq = postLockEpoch.seq + 1
          const intentPayload = JSON.stringify({
            schema: 1,
            format: SWAP_INTENT_FORMAT,
            live: 'continuation',
            staging: stagingName,
            backup: backupName,
            stagingDev: stagingIdentity.dev,
            stagingIno: stagingIdentity.ino,
            backupDev: liveIdentity.dev,
            backupIno: liveIdentity.ino,
            expectedHeadChecksum,
            targetConfigHash: verifiedSnapshotState?.configHash ?? null,
            targetEpoch: verifiedSnapshotState?.workflowCompatibilityEpoch ?? null,
            targetPluginVersions: verifiedSnapshotState?.pluginVersions ?? null,
            swapEpochTxId,
            swapEpochOddSeq,
            preStageEpoch: serializeBlobsTxEpoch(postLockEpoch),
            liveSnapshot: serializeDirTreeSnapshot(liveSnapshot),
            stagedSnapshot: serializeDirTreeSnapshot(stagedSnapshot),
            journalOwnedFiles,
            createdAt: new Date().toISOString(),
          }, null, 2) + '\n'
          atomicWriteFile(intentFile, intentPayload, 0o600)
          onStep?.('intent', { attemptDir, liveDir, stagingDir, backupOldDir, intentFile })

          // 4. Advance .blobs-tx.epoch to a conversion-owned ODD epoch before moving liveDir
          //    away so public blob/ledger callers fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
          //    instead of recreating liveDir if this process crashes during moved-live.
          const swapEpochToken = beginBlobsTxEpochWithLease(realWorkflowDir, swapEpochTxId, blobsTxLease)

          // 5. Write pre-convert ownership marker (bound to liveDir's exact dev/ino),
          //    then atomic rename: liveDir -> backupOldDir
          if (fs.lstatSync(backupOldDir, { throwIfNoEntry: false })) {
            throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', backupOldDir)
          }
          writeArtifactOwnerMarker(attemptDir, {
            attempt: runPrefix,
            kind: 'pre-convert',
            dirName: backupName,
            opId,
            targetDev: liveIdentity.dev,
            targetIno: liveIdentity.ino,
          })
          atomicRename(liveDir, backupOldDir)
          syncDirectory(attemptDir)
          onStep?.('moved-live', { attemptDir, liveDir, stagingDir, backupOldDir, intentFile })

          // 6. Atomic rename: stagingDir -> liveDir, unlink staging marker + syncDirectory,
          //    then advance .blobs-tx.epoch back to clean EVEN
          atomicRename(stagingDir, liveDir)
          syncDirectory(attemptDir)
          removeArtifactOwnerMarker(attemptDir, stagingName)
          syncDirectory(attemptDir)
          onStep?.('swapped-pre-epoch', { attemptDir, liveDir, stagingDir, backupOldDir, intentFile })
          finishBlobsTxEpochWithLease(realWorkflowDir, swapEpochToken, blobsTxLease)
          afterPublish?.()
          onStep?.('swapped', { attemptDir, liveDir, stagingDir, backupOldDir, intentFile })

          // 7. Remove swap intent marker and pre-convert backup + ownership marker
          removeOwnedSwapIntent(attemptDir, intentFile)
          removeOwnedArtifactDir(attemptDir, backupName, { expectedIdentity: liveIdentity })
          syncDirectory(attemptDir)
        })
      },
    )
  } catch (error) {
    if (!publishEntered) {
      try {
        removeOwnedArtifactDir(attemptDir, stagingName, { expectedIdentity: stagingIdentity })
        syncDirectory(attemptDir)
      } catch {}
    }
    throw error
  }
}

const MAX_CONCURRENT_JOURNAL_READ_RETRIES = 8
const ACTIVE_LEASE_HEAD_WAIT_MS = [2, 4, 8, 16, 32, 64, 64]
const UNLOCKED_CHAINED_HEAD_WAIT_MS = [2, 4, 8, 16, 32]

function isValidChainedNextRecord(adapter, nextRecordKey, expectedSeq, expectedPrevious, expectedIdentityCanonical) {
  try {
    const nextRec = decodeSealed(adapter.readBytes(nextRecordKey), nextRecordKey)
    return nextRec.sequence === expectedSeq
      && nextRec.previous === expectedPrevious
      && canonical(nextRec.identity) === expectedIdentityCanonical
  } catch (error) {
    if (
      error?.code === 'ENOENT'
      || error?.code === 'DIRECT_JOURNAL_INVALID_JSON'
      || error?.code === 'DIRECT_JOURNAL_CHECKSUM'
    ) {
      return false
    }
    throw error
  }
}

export function verifyContinuationJournal(adapter, continuationPrefix) {
  const checkActiveWriterLease = () => {
    if (typeof adapter.hasActiveWriterLease === 'function') {
      return Boolean(adapter.hasActiveWriterLease())
    }
    if (adapter.mode === 'files' && typeof adapter.workflowDir === 'string') {
      return hasActiveFilesWriterLease(adapter.workflowDir, { checkWorkflowLease: true })
    }
    return false
  }

  const verifyOnce = (allowConcurrentHeadRetry) => {
    const headKey = `${continuationPrefix}/head.json`
    if (!adapter.exists(headKey)) {
      if (allowConcurrentHeadRetry && adapter.exists(`${continuationPrefix}/record-1.json`) && checkActiveWriterLease()) {
        for (const delayMs of ACTIVE_LEASE_HEAD_WAIT_MS) {
          if (adapter.exists(headKey)) return null
          if (!checkActiveWriterLease()) {
            if (adapter.exists(headKey)) return null
            sleepSync(2)
            if (adapter.exists(headKey)) return null
            break
          }
          sleepSync(delayMs)
        }
        if (adapter.exists(headKey)) return null
        if (checkActiveWriterLease()) {
          throw fail(
            'DIRECT_EXECUTION_LEASE_HELD',
            `${continuationPrefix}: active writer lease held while initial journal append is in progress`,
          )
        }
        if (adapter.exists(headKey)) return null
      }
      throw fail('DIRECT_NO_SAFE_CHECKPOINT', continuationPrefix)
    }
    const head = decodeSealed(adapter.readBytes(headKey), headKey)
    if (!Number.isSafeInteger(head.sequence) || head.sequence < 1) {
      throw fail('DIRECT_JOURNAL_SEQUENCE', continuationPrefix)
    }
    let previous = null
    let identityCanonical = null
    let identity = null
    const records = []
    let checkpointRecord = null
    let checkpointSeq = -1
    for (let seq = 1; seq <= head.sequence; seq++) {
      const recKey = `${continuationPrefix}/record-${seq}.json`
      if (!adapter.exists(recKey)) throw fail('DIRECT_JOURNAL_CHAIN', recKey)
      const record = decodeSealed(adapter.readBytes(recKey), recKey)
      if (seq === 1) {
        identity = record.identity
        identityCanonical = canonical(identity)
      }
      if (record.sequence !== seq || record.previous !== previous || canonical(record.identity) !== identityCanonical) {
        throw fail('DIRECT_JOURNAL_CHAIN', recKey)
      }
      previous = record.checksum
      records.push(record)
      if (CHECKPOINT_PHASES.has(record.phase)) {
        checkpointRecord = record
        checkpointSeq = seq
      }
    }
    const lastRecord = records.at(-1)
    const nextRecordKey = `${continuationPrefix}/record-${head.sequence + 1}.json`
    const headMismatch = head.record !== lastRecord.checksum
    const hasNextRecord = adapter.exists(nextRecordKey)
    if (headMismatch || hasNextRecord) {
      if (allowConcurrentHeadRetry) {
        const headChanged = () => {
          if (!adapter.exists(headKey)) return false
          try {
            const latestHead = decodeSealed(adapter.readBytes(headKey), headKey)
            return Boolean(latestHead && (latestHead.sequence !== head.sequence || latestHead.record !== head.record))
          } catch (error) {
            if (
              error?.code === 'ENOENT'
              || error?.code === 'DIRECT_JOURNAL_INVALID_JSON'
              || error?.code === 'DIRECT_JOURNAL_CHECKSUM'
            ) {
              return false
            }
            throw error
          }
        }
        if (headChanged()) return null
        let sawActiveLease = checkActiveWriterLease()
        const validChainedNext = hasNextRecord
          && isValidChainedNextRecord(adapter, nextRecordKey, head.sequence + 1, lastRecord.checksum, identityCanonical)
        if (sawActiveLease || headMismatch || validChainedNext) {
          const waitSchedule = sawActiveLease ? ACTIVE_LEASE_HEAD_WAIT_MS : UNLOCKED_CHAINED_HEAD_WAIT_MS
          for (const delayMs of waitSchedule) {
            if (headChanged()) return null
            const currentlyActive = checkActiveWriterLease()
            if (currentlyActive) {
              sawActiveLease = true
            } else if (sawActiveLease) {
              if (headChanged()) return null
              sleepSync(2)
              if (headChanged()) return null
              break
            }
            sleepSync(delayMs)
          }
          if (headChanged()) return null
          if (checkActiveWriterLease()) {
            if (!sawActiveLease) {
              for (const delayMs of ACTIVE_LEASE_HEAD_WAIT_MS) {
                if (headChanged()) return null
                if (!checkActiveWriterLease()) {
                  if (headChanged()) return null
                  break
                }
                sleepSync(delayMs)
              }
              if (headChanged()) return null
            }
            if (checkActiveWriterLease()) {
              throw fail(
                'DIRECT_EXECUTION_LEASE_HELD',
                `${continuationPrefix}: active writer lease held while journal append is in progress`,
              )
            }
            if (headChanged()) return null
          }
        }
      }
      throw fail('DIRECT_JOURNAL_UNCOMMITTED_TAIL', continuationPrefix)
    }

    let snapshot = null
    let snapshotKey = null
    let snapshotBytes = null
    if (checkpointRecord) {
      const snapRef = checkpointRecord.data?.snapshot
      if (!snapRef || typeof snapRef.ref !== 'string' || !/^[a-f0-9]{64}$/.test(snapRef.sha256 ?? '')) {
        throw fail('DIRECT_JOURNAL_REFERENCE_INVALID', continuationPrefix)
      }
      snapshotKey = adapter.resolveSnapshotRelKey(continuationPrefix, snapRef.ref)
      snapshotBytes = adapter.readBytes(snapshotKey)
      if (sha256(snapshotBytes) !== snapRef.sha256) {
        throw fail('DIRECT_CHECKPOINT_HASH_MISMATCH', snapshotKey)
      }
      if (Object.hasOwn(snapRef, 'bytes') && snapRef.bytes !== snapshotBytes.length) {
        throw fail('DIRECT_CHECKPOINT_HASH_MISMATCH', `${snapshotKey} bytes mismatch`)
      }
      snapshot = decodeSealed(snapshotBytes, snapshotKey)
      if (canonical(snapshot.identity) !== identityCanonical) {
        throw fail('DIRECT_CHECKPOINT_SCOPE_MISMATCH', snapshotKey)
      }
    }

    const runPrefix = continuationPrefix.slice(0, -'/continuation'.length)
    const traceKey = `${runPrefix}/trace.json`
    let traceAligned = null
    if (snapshot && adapter.exists(traceKey)) {
      const trace = JSON.parse(adapter.readBytes(traceKey).toString('utf8'))
      const snapEvents = snapshot.state?.trace?.events
      if (Array.isArray(trace.events) && Array.isArray(snapEvents)) {
        if (trace.events.length < snapEvents.length
          || digest(trace.events.slice(0, snapEvents.length)) !== digest(snapEvents)) {
          throw fail('DIRECT_RECOVERY_TRACE_DIVERGED', traceKey)
        }
        traceAligned = true
      }
    }

    return {
      continuationPrefix,
      head,
      headRecord: lastRecord,
      identity,
      records,
      checkpointRecord,
      checkpointSeq,
      snapshotKey,
      snapshotBytes,
      snapshot,
      isInterrupted: !CHECKPOINT_PHASES.has(lastRecord.phase),
      traceAligned,
    }
  }

  if (typeof adapter.withReadSnapshot === 'function') {
    return adapter.withReadSnapshot(() => verifyOnce(false))
  }
  for (let attempt = 0; attempt < MAX_CONCURRENT_JOURNAL_READ_RETRIES; attempt++) {
    const result = verifyOnce(true)
    if (result !== null) return result
  }
  throw fail(
    'DIRECT_EXECUTION_LEASE_HELD',
    `${continuationPrefix}: journal actively changing during read-only inspection`,
  )
}

function selectActiveContinuationPrefixes(adapter, { allAttempts = false } = {}) {
  const discovered = adapter.listContinuationPrefixes()
  if (allAttempts) return discovered
  const graphState = adapter.readGraphState()
  if (graphState?.graph?.state) {
    const active = graphState.graph.state.active
    if (!active) return []
    const dirName = graphState.supervision?.correction
      ? `${active.attemptId}_${graphState.supervision.correction.id}`
      : active.attemptId
    const targetPrefix = `${dirName}/continuation`
    return discovered.includes(targetPrefix) ? [targetPrefix] : []
  }
  // Standalone continuation directory without graph state: migrate every non-RECONCILED journal.
  const activePrefixes = []
  for (const prefix of discovered) {
    const inspected = verifyContinuationJournal(adapter, prefix)
    if (inspected.headRecord.phase !== 'RECONCILED') activePrefixes.push(prefix)
  }
  return activePrefixes
}

function migrateSingleCheckpoint(adapter, continuationPrefix, {
  targetRelease,
  sourceExecutionConfig = null,
  targetExecutionConfig = null,
  executionConfig = null,
  meter = null,
  targetConfigHash = null,
  dryRun = false,
  _onFilesWriteStep = null,
  beforePublish = null,
  afterPublish = null,
}) {
  const preReadEpoch = (adapter.mode === 'files' && !dryRun && typeof adapter.workflowDir === 'string')
    ? assertFilesBlobsTxEpochClean(adapter.workflowDir)
    : null
  const inspected = verifyContinuationJournal(adapter, continuationPrefix)
  const interruptedSwapPending = Boolean(adapter.isInterruptedSwap?.(continuationPrefix))
  if (!inspected.checkpointRecord || !inspected.snapshot) {
    return {
      continuationPrefix,
      headPhase: inspected.headRecord.phase,
      isInterrupted: inspected.isInterrupted,
      changed: interruptedSwapPending,
      alreadyMigrated: !interruptedSwapPending,
      ...(interruptedSwapPending ? { interruptedSwapPending: true } : {}),
      skipped: true,
      reason: 'NO_CHECKPOINT_RECORD',
    }
  }

  if (targetConfigHash && !/^[a-f0-9]{64}$/.test(targetConfigHash)) {
    throw fail('INVALID_TARGET_CONFIG_HASH', targetConfigHash)
  }

  const sourceConfig = sourceExecutionConfig ?? executionConfig ?? null
  const targetConfig = targetExecutionConfig ?? executionConfig ?? null

  const state = inspected.snapshot.state
  const hadEpoch = Object.hasOwn(state, 'workflowCompatibilityEpoch')
  const hadVersions = Object.hasOwn(state, 'pluginVersions')
  if (hadVersions && isTargetFamilyRelease({ workflowCompatibilityEpoch: state.workflowCompatibilityEpoch, pluginVersions: state.pluginVersions })) {
    needsReleaseUpdate(
      { workflowCompatibilityEpoch: state.workflowCompatibilityEpoch, pluginVersions: state.pluginVersions },
      targetRelease,
    )
  } else if (hadEpoch && state.workflowCompatibilityEpoch !== targetRelease.workflowCompatibilityEpoch) {
    throw fail(
      'WORKFLOW_COMPATIBILITY_EPOCH_MISMATCH',
      `Checkpoint ${continuationPrefix} has incompatible epoch ${state.workflowCompatibilityEpoch}, expected ${targetRelease.workflowCompatibilityEpoch}`,
    )
  }

  const releaseMatchesTarget = hadEpoch && hadVersions
    && state.workflowCompatibilityEpoch === targetRelease.workflowCompatibilityEpoch
    && canonical(state.pluginVersions) === canonical(targetRelease.pluginVersions)

  const expectedTargetHash = targetConfigHash
    ?? (targetConfig ? computeDurableConfigHash(targetConfig, meter, targetRelease.pluginVersions) : null)

  // Idempotent retry check: if checkpoint ALREADY matches target epoch, target pluginVersions,
  // and expectedTargetHash (explicit targetConfigHash or computed from targetExecutionConfig),
  // return immediately without re-authenticating against legacy source config.
  if (
    releaseMatchesTarget
    && (
      (expectedTargetHash !== null && state.configHash === expectedTargetHash)
      || (!sourceConfig && !targetConfig && !targetConfigHash)
    )
  ) {
    return {
      continuationPrefix,
      headPhase: inspected.headRecord.phase,
      checkpointSequence: inspected.checkpointSeq,
      headSequence: inspected.head.sequence,
      isInterrupted: inspected.isInterrupted,
      changed: interruptedSwapPending,
      alreadyMigrated: !interruptedSwapPending,
      ...(interruptedSwapPending ? { interruptedSwapPending: true } : {}),
      sourceProvenance: {
        kind: 'tagged',
        workflowCompatibilityEpoch: state.workflowCompatibilityEpoch,
        pluginVersions: structuredClone(state.pluginVersions),
        authenticated: true,
        matchKind: 'already-target-release',
      },
      configHashSource: targetConfigHash ? 'explicit' : 'preserved',
      previousConfigHash: state.configHash,
      nextConfigHash: state.configHash,
      headChecksumBefore: inspected.head.record,
      headChecksumAfter: inspected.head.record,
      traceEventsMutated: false,
    }
  }

  const tryVerifiedPendingSwap = () => {
    if (!interruptedSwapPending || typeof adapter.verifyPendingSwapStaging !== 'function') return null
    const verifiedStaging = adapter.verifyPendingSwapStaging(continuationPrefix)
    if (!verifiedStaging) return null
    const matchesTarget = pendingStagingMatchesTarget(verifiedStaging, {
      targetRelease,
      expectedTargetHash,
      hasExplicitConfig: Boolean(sourceConfig || targetConfig || targetConfigHash),
    })
    if (!matchesTarget) return null
    if (verifiedStaging.liveDivergenceReason) {
      throw fail(
        'WORKFLOW_CONVERSION_LIVE_DIVERGED',
        `${continuationPrefix}: ${verifiedStaging.liveDivergenceReason}; refusing to promote stale staging over diverged live continuation`,
      )
    }
    const stagingVerified = verifiedStaging.verified
    const stagingState = stagingVerified.snapshot.state
    return {
      continuationPrefix,
      headPhase: stagingVerified.headRecord.phase,
      checkpointSequence: stagingVerified.checkpointSeq,
      headSequence: stagingVerified.head.sequence,
      isInterrupted: stagingVerified.isInterrupted,
      changed: true,
      alreadyMigrated: false,
      interruptedSwapPending: true,
      pendingSwapCompletion: true,
      sourceProvenance: {
        kind: 'interrupted-swap-staging',
        workflowCompatibilityEpoch: stagingState.workflowCompatibilityEpoch,
        pluginVersions: structuredClone(stagingState.pluginVersions),
        authenticated: true,
        matchKind: 'verified-swap-intent-staging',
      },
      configHashSource: targetConfigHash ? 'explicit' : 'verified-swap-intent',
      previousConfigHash: state.configHash,
      nextConfigHash: stagingState.configHash,
      headChecksumBefore: inspected.head.record,
      headChecksumAfter: stagingVerified.head.record,
      traceEventsMutated: false,
      warnings: [],
    }
  }

  if (!sourceConfig) {
    const pendingSwapResult = tryVerifiedPendingSwap()
    if (pendingSwapResult) return pendingSwapResult
    throw fail(
      'CONVERT_CONFIG_REQUIRED_FOR_ACTIVE_CHECKPOINT',
      `Active continuation checkpoint ${continuationPrefix} requires the original execution config (--profile or executionConfig/config) to authenticate configHash before resealing.`,
      {
        continuationPrefix,
        savedConfigHash: state.configHash,
        hasPluginVersions: hadVersions,
      },
    )
  }

  let sourceProvenance
  if (hadVersions) {
    const auth = authenticateTaggedCheckpoint(state.configHash, sourceConfig, meter, state.pluginVersions)
    if (!auth.authenticated) {
      const pendingSwapResult = tryVerifiedPendingSwap()
      if (pendingSwapResult) return pendingSwapResult
      throw fail(
        'CONVERT_CHECKPOINT_CONFIG_MISMATCH',
        `Active checkpoint ${continuationPrefix} configHash (${state.configHash}) does not match the supplied execution config with saved pluginVersions (${JSON.stringify(state.pluginVersions)}). Refusing to re-sign with modified settings.`,
        {
          continuationPrefix,
          savedConfigHash: state.configHash,
          expectedSourceConfigHash: auth.expectedSourceConfigHash,
          savedPluginVersions: state.pluginVersions,
        },
      )
    }
    sourceProvenance = {
      kind: hadEpoch ? 'tagged' : 'versioned-pre-epoch',
      ...(hadEpoch ? { workflowCompatibilityEpoch: state.workflowCompatibilityEpoch } : {}),
      pluginVersions: structuredClone(state.pluginVersions),
      authenticated: true,
      matchKind: auth.matchKind,
    }
  } else {
    const auth = authenticateUntaggedCheckpoint(state.configHash, sourceConfig, meter)
    if (!auth.authenticated) {
      const pendingSwapResult = tryVerifiedPendingSwap()
      if (pendingSwapResult) return pendingSwapResult
      throw fail(
        'DIRECT_LEGACY_PROVENANCE_MISMATCH',
        `Untagged checkpoint ${continuationPrefix} did not match any known build in recovery-compatibility.json`,
        { savedConfigHash: state.configHash, continuationPrefix },
      )
    }
    sourceProvenance = {
      kind: 'untagged-pre-epoch',
      authenticated: true,
      matchKind: auth.matchKind,
      fallbackPluginVersions: auth.fallbackPluginVersions,
      ...(auth.permissionMigration ? { permissionMigration: auth.permissionMigration } : {}),
    }
  }

  let nextConfigHash
  let configHashSource
  if (targetConfigHash) {
    nextConfigHash = targetConfigHash
    configHashSource = 'explicit'
  } else {
    nextConfigHash = computeDurableConfigHash(targetConfig ?? sourceConfig, meter, targetRelease.pluginVersions)
    configHashSource = 'computed-from-config'
  }

  const alreadyMigrated = releaseMatchesTarget && state.configHash === nextConfigHash && !interruptedSwapPending

  if (alreadyMigrated) {
    return {
      continuationPrefix,
      headPhase: inspected.headRecord.phase,
      checkpointSequence: inspected.checkpointSeq,
      headSequence: inspected.head.sequence,
      isInterrupted: inspected.isInterrupted,
      changed: false,
      alreadyMigrated: true,
      sourceProvenance,
      configHashSource,
      previousConfigHash: state.configHash,
      nextConfigHash,
      headChecksumBefore: inspected.head.record,
      headChecksumAfter: inspected.head.record,
      traceEventsMutated: false,
    }
  }

  // CRITICAL INVARIANT:
  // Update ONLY state.configHash, state.pluginVersions, and state.workflowCompatibilityEpoch.
  // NEVER append a task/code-migration event to state.trace.events (doing so on an interrupted
  // attempt such as MODEL_PENDING or TOOL_PENDING causes recovery.mjs to throw
  // DIRECT_RECOVERY_TRACE_DIVERGED).
  const { checksum: _snapChecksum, ...snapBody } = structuredClone(inspected.snapshot)
  snapBody.state.workflowCompatibilityEpoch = targetRelease.workflowCompatibilityEpoch
  snapBody.state.pluginVersions = { ...targetRelease.pluginVersions }
  snapBody.state.configHash = nextConfigHash

  const newSnapshotBytes = encodeSealed(snapBody)
  const newSnapshotSha256 = sha256(newSnapshotBytes)

  // Re-chain records from checkpointSeq .. head.sequence
  const updatedRecords = []
  let prevChecksum = inspected.checkpointSeq === 1
    ? null
    : inspected.records[inspected.checkpointSeq - 2].checksum

  for (let seq = inspected.checkpointSeq; seq <= inspected.head.sequence; seq++) {
    const original = inspected.records[seq - 1]
    const { checksum: _recChecksum, ...recBody } = structuredClone(original)
    recBody.previous = prevChecksum
    if (seq === inspected.checkpointSeq) {
      recBody.data = {
        ...recBody.data,
        snapshot: {
          ...recBody.data.snapshot,
          sha256: newSnapshotSha256,
          ...(Object.hasOwn(recBody.data.snapshot, 'bytes') ? { bytes: newSnapshotBytes.length } : {}),
        },
      }
    }
    const sealedRec = seal(recBody)
    prevChecksum = sealedRec.checksum
    updatedRecords.push({
      seq,
      key: `${continuationPrefix}/record-${seq}.json`,
      bytes: Buffer.from(JSON.stringify(sealedRec) + '\n', 'utf8'),
      checksum: sealedRec.checksum,
    })
  }

  const newHeadBody = {
    schema: 1,
    sequence: inspected.head.sequence,
    record: prevChecksum,
  }
  const newHeadBytes = encodeSealed(newHeadBody)

  if (!dryRun) {
    if (adapter.mode === 'files' && typeof adapter.atomicReplaceContinuation === 'function') {
      adapter.atomicReplaceContinuation({
        continuationPrefix,
        updates: [
          { key: inspected.snapshotKey, bytes: newSnapshotBytes },
          ...updatedRecords.map(rec => ({ key: rec.key, bytes: rec.bytes })),
          { key: `${continuationPrefix}/head.json`, bytes: newHeadBytes },
        ],
        expectedHeadChecksum: prevChecksum,
        expectedPreStageEpoch: preReadEpoch,
        onStep: _onFilesWriteStep,
        beforePublish,
        afterPublish,
      })
    } else {
      const publishTx = () => {
        adapter.tx(() => {
          beforePublish?.()
          adapter.writeBytes(inspected.snapshotKey, newSnapshotBytes)
          for (const rec of updatedRecords) {
            adapter.writeBytes(rec.key, rec.bytes)
          }
          adapter.writeBytes(`${continuationPrefix}/head.json`, newHeadBytes)
          afterPublish?.()
        })
      }
      if (typeof adapter.withPublishLock === 'function') {
        adapter.withPublishLock(publishTx)
      } else {
        publishTx()
      }
    }
  }

  const warnings = []
  if (inspected.headRecord.phase === 'BLOCKED' && Boolean(inspected.headRecord.data?.toolErrorBlock)) {
    warnings.push(
      `Re-chained BLOCKED continuation head (${continuationPrefix}) contains a toolErrorBlock; operators must re-acknowledge the updated head checksum (${prevChecksum}) before resuming.`,
    )
  }

  return {
    continuationPrefix,
    headPhase: inspected.headRecord.phase,
    checkpointSequence: inspected.checkpointSeq,
    headSequence: inspected.head.sequence,
    isInterrupted: inspected.isInterrupted,
    changed: true,
    alreadyMigrated: false,
    ...(interruptedSwapPending ? { interruptedSwapPending: true } : {}),
    sourceProvenance,
    configHashSource,
    previousConfigHash: state.configHash,
    nextConfigHash,
    snapshotKey: inspected.snapshotKey,
    snapshotSha256Before: inspected.checkpointRecord.data.snapshot.sha256,
    snapshotSha256After: newSnapshotSha256,
    rechainedRecords: updatedRecords.map(r => r.seq),
    headChecksumBefore: inspected.head.record,
    headChecksumAfter: prevChecksum,
    traceEventsMutated: false,
    warnings,
  }
}

function readReleaseFromWorkflow({ mode, workflowDir, db }) {
  if (mode === 'sqlite') {
    const userVersion = db.q('PRAGMA user_version').get().user_version
    if (userVersion === 1) return { userVersion, release: null }
    const row = db.q('SELECT workflow_release AS release FROM instance WHERE id=1').get()
    return { userVersion, release: row?.release ? JSON.parse(row.release) : null }
  }
  const markerPath = path.join(workflowDir, STORAGE_MARKER)
  if (!fs.lstatSync(markerPath, { throwIfNoEntry: false })) return { userVersion: null, release: null, binding: null }
  const parsed = readFilesMarker(markerPath)
  return { userVersion: null, release: parsed.release, binding: parsed.binding }
}

function buildMigratedRelease(previousRelease, targetRelease, migratedAt) {
  return {
    workflowCompatibilityEpoch: targetRelease.workflowCompatibilityEpoch,
    pluginVersions: { ...targetRelease.pluginVersions },
    ...(previousRelease ? {
      migratedFrom: {
        workflowCompatibilityEpoch: previousRelease.workflowCompatibilityEpoch ?? null,
        pluginVersions: previousRelease.pluginVersions ?? null,
        migratedAt,
      },
    } : {}),
  }
}

function checkReleaseNeedsUpdate(priorRelease, targetRelease) {
  if (!priorRelease) return true
  if (isTargetFamilyRelease(priorRelease)) {
    return needsReleaseUpdate(priorRelease, targetRelease)
  }
  if (
    Object.hasOwn(priorRelease, 'workflowCompatibilityEpoch')
    && priorRelease.workflowCompatibilityEpoch !== targetRelease.workflowCompatibilityEpoch
  ) {
    throw fail(
      'WORKFLOW_COMPATIBILITY_EPOCH_MISMATCH',
      `Frozen release has incompatible epoch ${priorRelease.workflowCompatibilityEpoch}, expected ${targetRelease.workflowCompatibilityEpoch}`,
    )
  }
  return true
}

function acquireWorkflowLease(workflowDir) {
  return acquireFileLease(path.join(workflowDir, WORKFLOW_LEASE_FILE), WORKFLOW_LEASE_CODES)
}

export function convertWorkflowInstance(workflowDirInput, {
  projectRoot = null,
  storageRoot = null,
  backupDir = null,
  dryRun = false,
  targetRelease: targetReleaseOverride = null,
  sourceExecutionConfig = null,
  targetExecutionConfig = null,
  executionConfig = null,
  config = null,
  meter = null,
  targetConfigHash = null,
  allAttempts = false,
  _heldLease = null,
  _onFilesWriteStep = null,
  _onRecoveryStep = null,
  _platform = process.platform,
} = {}) {
  const resolvedWorkflowInput = path.resolve(workflowDirInput)
  assertRegularDirNotSymlink(resolvedWorkflowInput)
  const workflowDir = fs.realpathSync(resolvedWorkflowInput)
  assertBackupDirOutside(backupDir, workflowDir)
  assertNoSymlinksInTree(workflowDir)

  const rawSourceConfig = sourceExecutionConfig ?? executionConfig ?? config ?? null
  const rawTargetConfig = targetExecutionConfig ?? executionConfig ?? config ?? null
  const normalizedSourceConfig = rawSourceConfig ? normalizeSourceExecutionConfig(rawSourceConfig) : null
  const normalizedTargetConfig = rawTargetConfig ? normalizeExecutionConfig(rawTargetConfig) : null

  const sqliteFile = path.join(workflowDir, 'workflow.sqlite')
  const markerPath = path.join(workflowDir, STORAGE_MARKER)
  const hasSqlite = fs.existsSync(sqliteFile)
  const mode = hasSqlite ? 'sqlite' : 'files'
  const hadWalSidecarsBefore = mode === 'sqlite'
    && (fs.existsSync(sqliteFile + '-wal') || fs.existsSync(sqliteFile + '-shm') || fs.existsSync(sqliteFile + '-journal'))

  const rawRootInput = storageRoot || projectRoot || null
  const resolvedRootInput = rawRootInput ? path.resolve(rawRootInput) : null
  const effectiveRoot = resolvedRootInput ? fs.realpathSync(resolvedRootInput) : null
  const computedBinding = effectiveRoot ? storageBinding(effectiveRoot, workflowDir, _platform) : null
  const acceptedLegacyList = computeAcceptedLegacyBindings(effectiveRoot, workflowDir, _platform, {
    rawRootInput,
    resolvedRootInput,
    workflowDirInput,
    resolvedWorkflowInput,
  })
  const acceptedLegacyBindings = new Set(acceptedLegacyList)

  let ownedLease = null
  let roDb = null
  let db = null
  let backup = null
  try {
    let binding = null
    let bindingNeedsUpgrade = false
    let sqliteMarkerNeedsUpgrade = false
    let sqliteMarkerMissing = false
    const legacyExternalIdentityPaths = []
    if (mode === 'sqlite') {
      const dbBinding = readSqliteBinding(sqliteFile)
      const dbMatchesCanonical = !computedBinding || dbBinding === computedBinding
      const dbMatchesLegacy = Boolean(computedBinding && acceptedLegacyBindings.has(dbBinding))
      if (!dbMatchesCanonical && !dbMatchesLegacy) {
        throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', `Expected binding ${computedBinding}, database has ${dbBinding}`)
      }
      if (fs.lstatSync(markerPath, { throwIfNoEntry: false })) {
        privateFile(markerPath)
        const markerBody = fs.readFileSync(markerPath, 'utf8')
        if (markerBody.startsWith(FILE_RELEASE_TAG)) {
          throw fail('WORKFLOW_STORAGE_FORMAT_CONFLICT', workflowDir)
        }
        if (!markerBody.endsWith('\n')) {
          throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', markerPath)
        }
        const markerBinding = markerBody.slice(0, -1)
        if (computedBinding) {
          const markerMatchesCanonical = markerBinding === computedBinding
          const markerMatchesLegacy = acceptedLegacyBindings.has(markerBinding)
          if (!markerMatchesCanonical && !markerMatchesLegacy) {
            throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', markerPath)
          }
          if (markerMatchesLegacy) sqliteMarkerNeedsUpgrade = true
        } else if (markerBinding !== dbBinding) {
          throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', markerPath)
        }
      } else {
        if (fs.lstatSync(path.join(workflowDir, '.workflow-init-v1'), { throwIfNoEntry: false })) {
          throw fail('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE', workflowDir)
        }
        sqliteMarkerMissing = true
      }
      if (effectiveRoot && computedBinding) {
        const extRoot = path.join(effectiveRoot, '.dsh', 'workflow-sqlite-v1')
        const canonicalExt = path.join(extRoot, computedBinding)
        if (fs.lstatSync(canonicalExt, { throwIfNoEntry: false })) {
          if (!isRealPath(canonicalExt)) throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', canonicalExt)
          privateFile(canonicalExt)
          if (fs.readFileSync(canonicalExt, 'utf8') !== computedBinding + '\n') {
            throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', canonicalExt)
          }
        }
        for (const lb of acceptedLegacyList) {
          const legacyExt = path.join(extRoot, lb)
          if (fs.lstatSync(legacyExt, { throwIfNoEntry: false })) {
            if (!isRealPath(legacyExt)) throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', legacyExt)
            privateFile(legacyExt)
            if (fs.readFileSync(legacyExt, 'utf8') !== lb + '\n') {
              throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', legacyExt)
            }
            legacyExternalIdentityPaths.push(legacyExt)
          }
        }
      }
      binding = computedBinding ?? dbBinding
      bindingNeedsUpgrade = dbMatchesLegacy || sqliteMarkerNeedsUpgrade || sqliteMarkerMissing || legacyExternalIdentityPaths.length > 0
    } else {
      if (dryRun) {
        checkFilesBlobsTxEpochReadOnly(workflowDir, { allowActiveWriter: true, allowConversionSwap: true })
      } else {
        drainPendingFileLease(path.join(workflowDir, BLOBS_TX_LEASE_FILE))
        assertFilesBlobsTxEpochClean(workflowDir, { allowConversionSwap: true })
      }
      if (fs.lstatSync(markerPath, { throwIfNoEntry: false })) {
        const parsed = readFilesMarker(markerPath)
        const markerMatchesCanonical = !computedBinding || parsed.binding === computedBinding
        const markerMatchesLegacy = Boolean(computedBinding && acceptedLegacyBindings.has(parsed.binding))
        if (!markerMatchesCanonical && !markerMatchesLegacy) {
          throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', `Expected binding ${computedBinding}, marker has ${parsed.binding}`)
        }
        binding = computedBinding ?? parsed.binding
        bindingNeedsUpgrade = markerMatchesLegacy
      } else if (computedBinding) {
        binding = computedBinding
      } else {
        throw fail('EXPLICIT_STORAGE_ROOT_REQUIRED', 'Legacy unfrozen files workflow requires --storage-root or --project-root to derive binding')
      }
    }

    const targetRelease = resolveTargetRelease(targetReleaseOverride)
    const migratedAt = new Date().toISOString()

    // Acquire the exclusive workflow lease before mutating any workflow files or database.
    // Never acquire/create lockfiles during --dry-run (100% read-only).
    if (!dryRun && !_heldLease) {
      ownedLease = acquireWorkflowLease(workflowDir)
    }

    // Recover any interrupted files-mode generational swap before pre-flight inspection or backup.
    // Release freshness is re-verified inside .workflow-open.lock inside recoverInterruptedFilesConversions().
    let interruptedRecovery = []
    if (!dryRun && mode === 'files') {
      assertFilesBlobsTxEpochClean(workflowDir, { allowConversionSwap: true })
      const expectedTargetHashForRecovery = targetConfigHash
        ?? (normalizedTargetConfig ? computeDurableConfigHash(normalizedTargetConfig, meter, targetRelease.pluginVersions) : null)
      interruptedRecovery = recoverInterruptedFilesConversions(workflowDir, {
        targetRelease,
        expectedTargetHash: expectedTargetHashForRecovery,
        sourceConfig: normalizedSourceConfig,
        meter,
        hasExplicitConfig: Boolean(normalizedSourceConfig || normalizedTargetConfig || targetConfigHash),
        platform: _platform,
        _onRecoveryStep,
      })
    }

    // Read-only pre-flight inspection (used for ALL of --dry-run and BEFORE taking any backup).
    if (mode === 'sqlite') {
      roDb = new WorkflowDatabase(workflowDir, binding, {
        readOnly: true,
        legacyBindings: acceptedLegacyList,
        storageRoot: effectiveRoot,
        platform: _platform,
      })
    }
    const inspectReadOnly = () => {
      const priorInfo = readReleaseFromWorkflow({ mode, workflowDir, db: roDb })
      const releaseNeedsUpdate = checkReleaseNeedsUpdate(priorInfo.release, targetRelease)

      const roAdapter = buildJournalAdapter({
        mode,
        workflowDir,
        db: roDb,
        allowInterruptedFallback: dryRun,
        checkWorkflowLease: dryRun && !_heldLease,
        platform: _platform,
      })
      const activePrefixes = selectActiveContinuationPrefixes(roAdapter, { allAttempts })
      const interruptedSwaps = roAdapter.getInterruptedSwaps?.() ?? []
      const interruptedSwapPending = interruptedSwaps.length > 0

      const previewCheckpoints = activePrefixes.map(prefix =>
        migrateSingleCheckpoint(roAdapter, prefix, {
          targetRelease,
          sourceExecutionConfig: normalizedSourceConfig,
          targetExecutionConfig: normalizedTargetConfig,
          meter,
          targetConfigHash,
          dryRun: true,
        }))
      return {
        priorInfo,
        releaseNeedsUpdate,
        roAdapter,
        activePrefixes,
        interruptedSwaps,
        interruptedSwapPending,
        previewCheckpoints,
      }
    }
    let inspectResult = null
    if (roDb) {
      inspectResult = roDb.withReadSnapshot(inspectReadOnly)
    } else if (dryRun) {
      for (let attempt = 0; attempt < MAX_CONCURRENT_JOURNAL_READ_RETRIES; attempt++) {
        const epochBefore = checkFilesBlobsTxEpochReadOnly(workflowDir, { allowActiveWriter: true, allowConversionSwap: true })
        const candidate = inspectReadOnly()
        const { epochChanged } = finalizeDryRunFilesBlobsTxEpoch(workflowDir, epochBefore, { allowConversionSwap: true })
        if (!epochChanged) {
          inspectResult = candidate
          break
        }
      }
      if (!inspectResult) {
        throw fail(
          'DIRECT_EXECUTION_LEASE_HELD',
          `${workflowDir}: files blob transaction actively changing during read-only inspection`,
        )
      }
    } else {
      assertFilesBlobsTxEpochClean(workflowDir)
      inspectResult = inspectReadOnly()
      assertFilesBlobsTxEpochClean(workflowDir)
    }
    const {
      priorInfo,
      releaseNeedsUpdate,
      roAdapter,
      activePrefixes,
      interruptedSwaps,
      interruptedSwapPending,
      previewCheckpoints,
    } = inspectResult

    const anyCheckpointChange = previewCheckpoints.some(row => row.changed)
    const needsAnyWrite = releaseNeedsUpdate || anyCheckpointChange || interruptedSwapPending || bindingNeedsUpgrade

    const nextRelease = buildMigratedRelease(priorInfo.release, targetRelease, migratedAt)

    const buildWarnings = rows => [...new Set(rows.flatMap(row => row.warnings ?? []))]

    if (dryRun) {
      return {
        ok: true,
        workflowDir,
        mode,
        binding,
        dryRun: true,
        changed: needsAnyWrite,
        alreadyMigrated: !needsAnyWrite,
        ...(sqliteMarkerMissing ? { missingLocalMarker: true } : {}),
        ...(interruptedSwapPending
          ? {
              interruptedSwapPending: true,
              interruptedSwaps: interruptedSwaps.map(([, info]) => ({
                attempt: info.attempt,
                liveExists: info.liveExists,
                hasIntent: info.hasIntent,
                sourceKind: info.sourceKind,
              })),
            }
          : {}),
        backup: null,
        release: releaseNeedsUpdate
          ? { mode, changed: true, alreadyMigrated: false, previousRelease: priorInfo.release, release: nextRelease }
          : { mode, changed: false, alreadyMigrated: true, previousRelease: priorInfo.release, release: priorInfo.release },
        checkpoints: previewCheckpoints,
        sqliteBackup: null,
        verification: null,
        warnings: buildWarnings(previewCheckpoints),
        sessionRecordsNote: SESSION_RECORDS_NOTE,
      }
    }

    let releasePhase
    let checkpointResults
    let sqliteBackupResult = null
    let verifyDb = roDb
    let verifyAdapter = roAdapter
    let filesBindingUpgraded = false
    let sqliteDbBindingUpgraded = false
    let sqliteMarkerWritten = false
    let sqliteExternalIdentityUpgraded = false

    if (needsAnyWrite) {
      // Close read-only DB handle BEFORE taking the pre-mutation atomic backup,
      // and NEVER open a writable WorkflowDatabase until the backup succeeds.
      roDb?.close()
      roDb = null

      backup = createAtomicBackup({
        backupDir,
        anchorPath: workflowDir,
        label: `workflow-${path.basename(workflowDir)}`,
        targets: [{ name: path.basename(workflowDir), path: workflowDir }],
      })

      if (mode === 'sqlite') {
        const preOpenDbBinding = readSqliteBinding(sqliteFile)
        db = new WorkflowDatabase(workflowDir, binding, {
          legacyBindings: acceptedLegacyList,
          storageRoot: effectiveRoot,
          platform: _platform,
        })
        if (preOpenDbBinding !== binding) {
          sqliteDbBindingUpgraded = true
        }
      }
      const rwAdapter = buildJournalAdapter({ mode, workflowDir, db, checkWorkflowLease: false, platform: _platform })
      verifyDb = db
      verifyAdapter = rwAdapter

      const syncFilesMarkerLocked = ({ allowWrite = true } = {}) => {
        assertFilesBlobsTxEpochClean(workflowDir)
        if (
          fs.lstatSync(path.join(workflowDir, 'workflow.sqlite'), { throwIfNoEntry: false })
          || fs.lstatSync(path.join(workflowDir, '.workflow-init-v1'), { throwIfNoEntry: false })
        ) {
          throw fail('WORKFLOW_STORAGE_FORMAT_CONFLICT', workflowDir)
        }
        const freshMarkerExists = Boolean(fs.lstatSync(markerPath, { throwIfNoEntry: false }))
        if (!freshMarkerExists) {
          if (priorInfo.release !== null || !allowWrite) {
            throw fail('WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING', markerPath)
          }
          const freshNextRelease = buildMigratedRelease(null, targetRelease, migratedAt)
          const payload = FILE_RELEASE_TAG + JSON.stringify({ binding, release: freshNextRelease }) + '\n'
          atomicWriteFile(markerPath, payload, 0o600)
          return {
            changed: true,
            previousRelease: null,
            release: freshNextRelease,
            bindingUpgraded: false,
          }
        }
        const fresh = readFilesMarker(markerPath)
        const freshMatchesCanonical = fresh.binding === binding
        const freshMatchesLegacy = !freshMatchesCanonical && acceptedLegacyBindings.has(fresh.binding)
        if (!freshMatchesCanonical && !freshMatchesLegacy) {
          throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', `Expected binding ${binding}, marker has ${fresh.binding}`)
        }
        const freshNeedsReleaseUpdate = checkReleaseNeedsUpdate(fresh.release, targetRelease)
        if (!allowWrite) {
          return {
            changed: false,
            previousRelease: fresh.release,
            release: fresh.release,
            bindingUpgraded: false,
          }
        }
        if (freshNeedsReleaseUpdate) {
          const freshNextRelease = buildMigratedRelease(fresh.release, targetRelease, migratedAt)
          const payload = FILE_RELEASE_TAG + JSON.stringify({ binding, release: freshNextRelease }) + '\n'
          atomicWriteFile(markerPath, payload, 0o600)
          return {
            changed: true,
            previousRelease: fresh.release,
            release: freshNextRelease,
            bindingUpgraded: freshMatchesLegacy,
          }
        }
        if (freshMatchesLegacy) {
          const payload = FILE_RELEASE_TAG + JSON.stringify({ binding, release: fresh.release }) + '\n'
          atomicWriteFile(markerPath, payload, 0o600)
          return {
            changed: false,
            previousRelease: fresh.release,
            release: fresh.release,
            bindingUpgraded: true,
          }
        }
        // Already canonical with an up-to-date release: leave untouched.
        return {
          changed: false,
          previousRelease: fresh.release,
          release: fresh.release,
          bindingUpgraded: false,
        }
      }

      // Phase 2 — Frozen release metadata migration (& legacy binding upgrade / marker repair)
      if (mode === 'files') {
        if (releaseNeedsUpdate || bindingNeedsUpgrade) {
          let markerResult = null
          withStorageLock(
            path.join(workflowDir, '.workflow-open.lock'),
            false,
            3000,
            'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
            () => {
              markerResult = syncFilesMarkerLocked({ allowWrite: true })
            },
          )
          if (markerResult.bindingUpgraded) filesBindingUpgraded = true
          releasePhase = {
            mode,
            changed: markerResult.changed,
            alreadyMigrated: !markerResult.changed,
            previousRelease: markerResult.previousRelease,
            release: markerResult.release,
          }
        } else {
          releasePhase = {
            mode,
            changed: false,
            alreadyMigrated: true,
            previousRelease: priorInfo.release,
            release: priorInfo.release,
          }
        }
      } else if (!releaseNeedsUpdate) {
        releasePhase = {
          mode,
          changed: false,
          alreadyMigrated: true,
          previousRelease: priorInfo.release,
          release: priorInfo.release,
        }
      } else {
        let sqliteReleaseChanged = false
        let sqlitePreviousRelease = priorInfo.release
        let sqliteFinalRelease = priorInfo.release
        db.transaction(() => {
          const freshInfo = readReleaseFromWorkflow({ mode: 'sqlite', workflowDir, db })
          const freshNeedsReleaseUpdate = checkReleaseNeedsUpdate(freshInfo.release, targetRelease)
          sqlitePreviousRelease = freshInfo.release
          if (!freshNeedsReleaseUpdate) {
            sqliteFinalRelease = freshInfo.release
            sqliteReleaseChanged = false
            return
          }
          const freshNextRelease = buildMigratedRelease(freshInfo.release, targetRelease, migratedAt)
          if (freshInfo.userVersion === 1) {
            db.db.exec('ALTER TABLE instance ADD COLUMN workflow_release TEXT; PRAGMA user_version=2')
          }
          db.q('UPDATE instance SET workflow_release=? WHERE id=1').run(JSON.stringify(freshNextRelease))
          sqliteFinalRelease = freshNextRelease
          sqliteReleaseChanged = true
        })
        releasePhase = {
          mode,
          changed: sqliteReleaseChanged,
          alreadyMigrated: !sqliteReleaseChanged,
          previousRelease: sqlitePreviousRelease,
          release: sqliteFinalRelease,
        }
      }

      if (mode === 'sqlite' && (sqliteMarkerNeedsUpgrade || sqliteMarkerMissing || legacyExternalIdentityPaths.length > 0)) {
        withStorageLock(
          path.join(workflowDir, '.workflow-open.lock'),
          false,
          3000,
          'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
          () => {
            if (sqliteMarkerNeedsUpgrade || sqliteMarkerMissing) {
              const freshMarkerStat = fs.lstatSync(markerPath, { throwIfNoEntry: false })
              if (!freshMarkerStat) {
                if (fs.lstatSync(path.join(workflowDir, '.workflow-init-v1'), { throwIfNoEntry: false })) {
                  throw fail('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE', workflowDir)
                }
                atomicWriteFile(markerPath, binding + '\n', 0o600)
                sqliteMarkerWritten = true
              } else {
                privateFile(markerPath)
                const freshBody = fs.readFileSync(markerPath, 'utf8')
                if (freshBody.startsWith(FILE_RELEASE_TAG)) {
                  throw fail('WORKFLOW_STORAGE_FORMAT_CONFLICT', workflowDir)
                }
                if (freshBody === binding + '\n') {
                  // Already canonical on disk; leave untouched.
                } else if (freshBody.endsWith('\n') && acceptedLegacyBindings.has(freshBody.slice(0, -1))) {
                  atomicWriteFile(markerPath, binding + '\n', 0o600)
                  sqliteMarkerWritten = true
                } else {
                  throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', markerPath)
                }
              }
            }
            if (legacyExternalIdentityPaths.length > 0 && effectiveRoot) {
              const extRoot = path.join(effectiveRoot, '.dsh', 'workflow-sqlite-v1')
              const canonicalExt = path.join(extRoot, binding)
              if (fs.lstatSync(canonicalExt, { throwIfNoEntry: false })) {
                if (!isRealPath(canonicalExt)) throw fail('WORKFLOW_STORAGE_UNSAFE_FILE', canonicalExt)
                privateFile(canonicalExt)
                if (fs.readFileSync(canonicalExt, 'utf8') !== binding + '\n') {
                  throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', canonicalExt)
                }
              } else {
                atomicWriteFile(canonicalExt, binding + '\n', 0o600)
                sqliteExternalIdentityUpgraded = true
              }
              for (const legacyExt of legacyExternalIdentityPaths) {
                try {
                  fs.unlinkSync(legacyExt)
                  sqliteExternalIdentityUpgraded = true
                } catch (err) {
                  if (err?.code !== 'ENOENT') throw err
                }
              }
              syncDirectory(extRoot)
            }
          },
        )
      }

      // Phase 3 — Active continuation checkpoint migration
      // Re-verify persisted release (& files blobs-tx epoch) under .workflow-open.lock
      // (and SQLite write transaction) immediately BEFORE publishing any staged checkpoint,
      // and hold the lock across checkpoint publication + marker sync.
      const beforeCheckpointPublish = mode === 'files'
        ? () => {
            syncFilesMarkerLocked({ allowWrite: false })
          }
        : () => {
            const freshInfo = readReleaseFromWorkflow({ mode: 'sqlite', workflowDir, db })
            const freshNeedsReleaseUpdate = checkReleaseNeedsUpdate(freshInfo.release, targetRelease)
            const freshMarkerStat = fs.lstatSync(markerPath, { throwIfNoEntry: false })
            if (!freshMarkerStat) {
              throw fail('WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING', markerPath)
            }
            privateFile(markerPath)
            const freshBody = fs.readFileSync(markerPath, 'utf8')
            if (freshBody.startsWith(FILE_RELEASE_TAG)) {
              throw fail('WORKFLOW_STORAGE_FORMAT_CONFLICT', workflowDir)
            }
            if (freshBody !== binding + '\n') {
              throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', markerPath)
            }
            if (freshNeedsReleaseUpdate) {
              const freshNextRelease = buildMigratedRelease(freshInfo.release, targetRelease, migratedAt)
              if (freshInfo.userVersion === 1) {
                db.db.exec('ALTER TABLE instance ADD COLUMN workflow_release TEXT; PRAGMA user_version=2')
              }
              db.q('UPDATE instance SET workflow_release=? WHERE id=1').run(JSON.stringify(freshNextRelease))
              releasePhase = {
                mode,
                changed: true,
                alreadyMigrated: false,
                previousRelease: releasePhase?.previousRelease ?? freshInfo.release,
                release: freshNextRelease,
              }
            }
          }
      const afterCheckpointPublish = mode === 'files'
        ? () => {
            const synced = syncFilesMarkerLocked({ allowWrite: true })
            if (synced.bindingUpgraded) filesBindingUpgraded = true
            if (synced.changed) {
              releasePhase = {
                mode,
                changed: true,
                alreadyMigrated: false,
                previousRelease: releasePhase?.previousRelease ?? synced.previousRelease,
                release: synced.release,
              }
            }
          }
        : null

      checkpointResults = activePrefixes.map(prefix =>
        migrateSingleCheckpoint(rwAdapter, prefix, {
          targetRelease,
          sourceExecutionConfig: normalizedSourceConfig,
          targetExecutionConfig: normalizedTargetConfig,
          meter,
          targetConfigHash,
          dryRun: false,
          _onFilesWriteStep,
          beforePublish: beforeCheckpointPublish,
          afterPublish: afterCheckpointPublish,
        }))

      // Sync SQLite encrypted/zstd block backup after writes.
      if (mode === 'sqlite') {
        sqliteBackupResult = backupWorkflow(db)
      }
    } else {
      releasePhase = {
        mode,
        changed: false,
        alreadyMigrated: true,
        previousRelease: priorInfo.release,
        release: priorInfo.release,
      }
      checkpointResults = previewCheckpoints
    }

    // Phase 4 — Post-migration verification (re-read from persistent store)
    if (mode === 'files') {
      assertFilesBlobsTxEpochClean(workflowDir)
    }
    const persistedInfo = readReleaseFromWorkflow({ mode, workflowDir, db: verifyDb })
    const persistedRelease = persistedInfo.release
    validateFrozenRelease(persistedRelease, Object.keys(targetRelease.pluginVersions))
    const updateStillNeeded = needsReleaseUpdate(persistedRelease, targetRelease)
    if (updateStillNeeded) {
      throw fail('VERIFY_RELEASE_NOT_CURRENT', 'Migrated release still reports needsReleaseUpdate=true')
    }
    if (mode === 'sqlite') {
      const persistedDbBinding = verifyDb.q('SELECT binding FROM instance WHERE id=1').get()?.binding
      if (persistedDbBinding !== binding) {
        throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', `Expected migrated SQLite binding ${binding}, found ${persistedDbBinding}`)
      }
      if (!fs.lstatSync(markerPath, { throwIfNoEntry: false })) {
        throw fail('WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING', markerPath)
      }
      privateFile(markerPath)
      if (fs.readFileSync(markerPath, 'utf8') !== binding + '\n') {
        throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', markerPath)
      }
    } else {
      if (!fs.lstatSync(markerPath, { throwIfNoEntry: false })) {
        throw fail('WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING', markerPath)
      }
      if (persistedInfo.binding !== binding) {
        throw fail('WORKFLOW_STORAGE_IDENTITY_MISMATCH', `Expected migrated marker binding ${binding}, found ${persistedInfo.binding}`)
      }
    }
    const verifiedJournals = []
    for (const prefix of activePrefixes) {
      const rechecked = verifyContinuationJournal(verifyAdapter, prefix)
      if (rechecked.snapshot) {
        const st = rechecked.snapshot.state
        if (st.workflowCompatibilityEpoch !== targetRelease.workflowCompatibilityEpoch
          || canonical(st.pluginVersions) !== canonical(targetRelease.pluginVersions)) {
          throw fail('VERIFY_CHECKPOINT_RELEASE_MISMATCH', prefix)
        }
        if (targetConfigHash && st.configHash !== targetConfigHash) {
          throw fail('VERIFY_CHECKPOINT_CONFIG_HASH_MISMATCH', prefix)
        }
      }
      verifiedJournals.push({
        continuationPrefix: prefix,
        headPhase: rechecked.headRecord.phase,
        headChecksum: rechecked.head.record,
        headSequence: rechecked.head.sequence,
        traceAligned: rechecked.traceAligned,
        verified: true,
      })
    }
    if (mode === 'files') {
      assertFilesBlobsTxEpochClean(workflowDir)
    }
    let backupManifestVerified = null
    if (mode === 'sqlite' && sqliteBackupResult) {
      const manifestFile = path.join(workflowDir, 'recovery', 'manifest.json')
      const rawManifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'))
      if (sha256(JSON.stringify(rawManifest.content)) !== rawManifest.checksum) {
        throw fail('VERIFY_SQLITE_BACKUP_MANIFEST_INVALID', manifestFile)
      }
      backupManifestVerified = true
    }
    const verification = {
      ok: true,
      releaseVerified: true,
      verifiedJournals,
      backupManifestVerified,
    }

    const anyCheckpointWritten = checkpointResults.some(row => row.changed)
    const anyChanged = releasePhase.changed
      || filesBindingUpgraded
      || sqliteDbBindingUpgraded
      || sqliteMarkerWritten
      || sqliteExternalIdentityUpgraded
      || anyCheckpointWritten
      || interruptedRecovery.length > 0
    return {
      ok: true,
      workflowDir,
      mode,
      binding,
      dryRun: false,
      changed: anyChanged,
      alreadyMigrated: !anyChanged,
      ...(interruptedRecovery.length ? { interruptedRecovery } : {}),
      backup,
      release: releasePhase,
      checkpoints: checkpointResults,
      sqliteBackup: sqliteBackupResult,
      verification,
      warnings: buildWarnings(checkpointResults),
      sessionRecordsNote: SESSION_RECORDS_NOTE,
    }
  } finally {
    try { roDb?.close() } catch {}
    try { db?.close() } catch {}
    if (!db && mode === 'sqlite' && !hadWalSidecarsBefore) {
      releaseEmptyDryRunSidecars(sqliteFile)
    }
    ownedLease?.release()
  }
}

export function convertAll({
  profile = null,
  cordisPatch = null,
  workflowDir = null,
  projectRoot = null,
  storageRoot = null,
  backupDir = null,
  dryRun = false,
  targetRelease = null,
  sourceExecutionConfig = null,
  targetExecutionConfig = null,
  executionConfig = null,
  config = null,
  meter = null,
  targetConfigHash = null,
  allAttempts = false,
  _onFilesWriteStep = null,
  _platform = process.platform,
} = {}) {
  const report = {
    ok: true,
    dryRun,
    phases: {
      profile: null,
      cordisPatch: null,
      workflow: null,
    },
    changed: false,
    alreadyMigrated: true,
    warnings: [],
    sessionRecordsNote: SESSION_RECORDS_NOTE,
  }

  // Step 1: Dry-preview Phase 1 (profile / cordis.patch.yml) first without writing anything.
  // Capture BOTH the original unmutated legacy config (pre-Phase-1, preserving legacy
  // transaction_graph_* allowedTools) for source checkpoint authentication AND the
  // post-Phase-1 migrated config for target configHash calculation.
  let derivedSourceConfig = null
  let derivedTargetConfig = null
  const previewProfile = profile ? convertProfile(profile, { dryRun: true, backupDir }) : null
  if (previewProfile?.originalConfig) derivedSourceConfig = previewProfile.originalConfig
  if (previewProfile?.migratedConfig) derivedTargetConfig = previewProfile.migratedConfig
  const previewPatch = cordisPatch ? convertCordisPatch(cordisPatch, { dryRun: true, backupDir }) : null
  if (!derivedSourceConfig && previewPatch?.originalConfig) derivedSourceConfig = previewPatch.originalConfig
  if (!derivedTargetConfig && previewPatch?.migratedConfig) derivedTargetConfig = previewPatch.migratedConfig

  // Resolve validated source & target execution configs independently for Phase 2-4:
  // - sourceExecutionConfig = options.sourceExecutionConfig ?? profilePreview?.originalConfig ?? options.executionConfig ?? options.config
  // - targetExecutionConfig = options.targetExecutionConfig ?? profilePreview?.migratedConfig ?? options.executionConfig ?? options.config
  const explicitConfig = executionConfig ?? config ?? null
  const withRoots = raw => ({
    ...raw,
    ...(projectRoot ? { projectRoot } : {}),
    ...(storageRoot ? { storageRoot } : {}),
  })
  let workflowSourceConfig = null
  let workflowTargetConfig = null
  let profileConfigValidationError = null

  if (sourceExecutionConfig) {
    workflowSourceConfig = normalizeSourceExecutionConfig(withRoots(sourceExecutionConfig))
  } else if (derivedSourceConfig) {
    try {
      workflowSourceConfig = normalizeSourceExecutionConfig(withRoots(derivedSourceConfig))
    } catch (error) {
      if (explicitConfig) {
        workflowSourceConfig = normalizeSourceExecutionConfig(withRoots(explicitConfig))
      } else {
        profileConfigValidationError ??= error
      }
    }
  } else if (explicitConfig) {
    workflowSourceConfig = normalizeSourceExecutionConfig(withRoots(explicitConfig))
  }

  if (targetExecutionConfig) {
    workflowTargetConfig = normalizeExecutionConfig(withRoots(targetExecutionConfig))
  } else if (derivedTargetConfig) {
    try {
      workflowTargetConfig = normalizeExecutionConfig(withRoots(derivedTargetConfig))
    } catch (error) {
      if (explicitConfig) {
        workflowTargetConfig = normalizeExecutionConfig(withRoots(explicitConfig))
      } else {
        profileConfigValidationError ??= error
      }
    }
  } else if (explicitConfig) {
    workflowTargetConfig = normalizeExecutionConfig(withRoots(explicitConfig))
  }

  const workflowOptions = workflowDir ? {
    projectRoot: projectRoot ?? workflowTargetConfig?.projectRoot ?? workflowSourceConfig?.projectRoot ?? derivedTargetConfig?.projectRoot ?? derivedSourceConfig?.projectRoot ?? null,
    storageRoot: storageRoot ?? workflowTargetConfig?.storageRoot ?? workflowSourceConfig?.storageRoot ?? derivedTargetConfig?.storageRoot ?? derivedSourceConfig?.storageRoot ?? null,
    backupDir,
    targetRelease,
    sourceExecutionConfig: workflowSourceConfig,
    targetExecutionConfig: workflowTargetConfig,
    meter,
    targetConfigHash,
    allAttempts,
    _onFilesWriteStep,
    _platform,
  } : null

  let workflowLease = null
  try {
    // Step 2: Run Phase 2-4 workflow pre-flight validation (and acquire live workflow lease
    // when not in --dry-run) BEFORE mutating any workflow files or Phase 1 profile/cordis.patch.yml!
    let previewWorkflow = null
    if (workflowDir) {
      const resolvedWorkflowInput = path.resolve(workflowDir)
      assertRegularDirNotSymlink(resolvedWorkflowInput)
      const realWorkflowDir = fs.realpathSync(resolvedWorkflowInput)
      assertBackupDirOutside(backupDir, realWorkflowDir)
      assertNoSymlinksInTree(realWorkflowDir)
      if (!dryRun) {
        if (!fs.existsSync(path.join(realWorkflowDir, 'workflow.sqlite'))) {
          assertFilesBlobsTxEpochClean(realWorkflowDir, { allowConversionSwap: true })
        }
        workflowLease = acquireWorkflowLease(realWorkflowDir)
      }
      previewWorkflow = convertWorkflowInstance(workflowDir, {
        ...workflowOptions,
        dryRun: true,
      })
      if (profileConfigValidationError && !targetConfigHash && (previewWorkflow.interruptedSwapPending || previewWorkflow.checkpoints.some(row => !row.skipped && !row.alreadyMigrated))) {
        throw profileConfigValidationError
      }
    }

    if (dryRun) {
      report.phases.profile = previewProfile
      report.phases.cordisPatch = previewPatch
      report.phases.workflow = previewWorkflow
      if (previewWorkflow?.interruptedSwapPending) report.interruptedSwapPending = true
      for (const phase of [previewProfile, previewPatch, previewWorkflow]) {
        if (!phase) continue
        if (phase.changed) report.changed = true
        if (!phase.alreadyMigrated) report.alreadyMigrated = false
        if (Array.isArray(phase.warnings)) report.warnings.push(...phase.warnings)
      }
      report.warnings = [...new Set(report.warnings)]
      return report
    }

    // Step 3: All pre-flight checks passed and workflow lease is held —
    // execute Phase 2-4 (workflow migration & atomic swap) FIRST, and ONLY AFTER
    // Phase 2-4 completes cleanly write Phase 1 (profile & cordis.patch.yml).
    // If Phase 3 crashes at ANY boundary, the original legacy profile on disk remains unmutated!
    if (workflowDir) {
      report.phases.workflow = convertWorkflowInstance(workflowDir, {
        ...workflowOptions,
        dryRun: false,
        _heldLease: workflowLease,
      })
      if (report.phases.workflow.changed) report.changed = true
      if (!report.phases.workflow.alreadyMigrated) report.alreadyMigrated = false
      if (Array.isArray(report.phases.workflow.warnings)) report.warnings.push(...report.phases.workflow.warnings)
    }

    if (profile) {
      report.phases.profile = convertProfile(profile, { dryRun: false, backupDir })
      if (report.phases.profile.changed) report.changed = true
      if (!report.phases.profile.alreadyMigrated) report.alreadyMigrated = false
      if (Array.isArray(report.phases.profile.warnings)) report.warnings.push(...report.phases.profile.warnings)
    }

    if (cordisPatch) {
      report.phases.cordisPatch = convertCordisPatch(cordisPatch, { dryRun: false, backupDir })
      if (report.phases.cordisPatch.changed) report.changed = true
      if (!report.phases.cordisPatch.alreadyMigrated) report.alreadyMigrated = false
      if (Array.isArray(report.phases.cordisPatch.warnings)) report.warnings.push(...report.phases.cordisPatch.warnings)
    }

    report.warnings = [...new Set(report.warnings)]
    return report
  } finally {
    workflowLease?.release()
  }
}

// ---------------------------------------------------------------------------
// CLI entry point
// ---------------------------------------------------------------------------

function usage() {
  return [
    'Usage: dsh-unitflow-convert [options]',
    '',
    'Offline migration tool from legacy dsh-better-task-grapth + dsh-dynamic-context',
    'to unified dsh-unitflow + unitflow-core.',
    '',
    'Phases:',
    '  1. Profile & cordis.patch.yml migration (preserves storageRoot & directory)',
    '  2. Frozen release metadata migration (workflow.sqlite & .workflow-storage-v1)',
    '  3. Active in-flight continuation checkpoint re-sealing & hash re-chaining',
    '  4. Post-migration integrity & chain verification (+ SQLite backup sync)',
    '',
    'NOTE:',
    '  Cross-host session JSONL records (plugin:dsh-dynamic-context/*) are',
    '  intentionally preserved untouched. Stop DSH before running offline migration.',
    '',
    'Options:',
    '  --profile <path>               DSH YAML/JSON profile file to migrate',
    '  --cordis-patch <path>          cordis.patch.yml file to migrate',
    '  --workflow-dir <path>          Workflow instance directory (files or sqlite mode)',
    '  --project-root <path>          Project root path (for binding/policy verification)',
    '  --storage-root <path>          Storage root path (defaults to projectRoot)',
    '  --backup-dir <path>            Directory for timestamped pre-write backups',
    '  --target-config-hash <sha256>  Explicit target configHash for checkpoint migration',
    '  --dry-run                      Plan and validate without modifying any files',
    '  --yes                          Apply changes non-interactively',
    '  --json                         Emit machine-readable JSON summary',
    '  --help                         Show this help message',
  ].join('\n')
}

function parseArgs(argv) {
  const opts = {
    profile: null,
    cordisPatch: null,
    workflowDir: null,
    projectRoot: null,
    storageRoot: null,
    backupDir: null,
    targetConfigHash: null,
    dryRun: false,
    yes: false,
    json: false,
    help: false,
  }
  const readValue = (arg, name, idx) => (arg === name ? argv[idx + 1] : arg.slice(name.length + 1))
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--help' || arg === '-h') opts.help = true
    else if (arg === '--dry-run') opts.dryRun = true
    else if (arg === '--yes' || arg === '-y') opts.yes = true
    else if (arg === '--json') opts.json = true
    else if (arg === '--profile' || arg.startsWith('--profile=')) {
      opts.profile = readValue(arg, '--profile', i); if (arg === '--profile') i++
    } else if (arg === '--cordis-patch' || arg.startsWith('--cordis-patch=')) {
      opts.cordisPatch = readValue(arg, '--cordis-patch', i); if (arg === '--cordis-patch') i++
    } else if (arg === '--workflow-dir' || arg.startsWith('--workflow-dir=')) {
      opts.workflowDir = readValue(arg, '--workflow-dir', i); if (arg === '--workflow-dir') i++
    } else if (arg === '--project-root' || arg.startsWith('--project-root=')) {
      opts.projectRoot = readValue(arg, '--project-root', i); if (arg === '--project-root') i++
    } else if (arg === '--storage-root' || arg.startsWith('--storage-root=')) {
      opts.storageRoot = readValue(arg, '--storage-root', i); if (arg === '--storage-root') i++
    } else if (arg === '--backup-dir' || arg.startsWith('--backup-dir=')) {
      opts.backupDir = readValue(arg, '--backup-dir', i); if (arg === '--backup-dir') i++
    } else if (arg === '--target-config-hash' || arg.startsWith('--target-config-hash=')) {
      opts.targetConfigHash = readValue(arg, '--target-config-hash', i); if (arg === '--target-config-hash') i++
    } else {
      throw fail('INVALID_ARGUMENT', arg)
    }
  }
  return opts
}

async function confirmInteractive() {
  if (!process.stdin.isTTY) {
    throw fail('CONFIRMATION_REQUIRED', 'Pass --yes to apply migration non-interactively, or --dry-run to preview.')
  }
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr })
  try {
    const answer = await rl.question('Proceed with offline migration (backups will be written first)? [y/N] ')
    return /^y(?:es)?$/i.test(answer.trim())
  } finally {
    rl.close()
  }
}

async function main(argv) {
  const opts = parseArgs(argv)
  if (opts.help || (!opts.profile && !opts.cordisPatch && !opts.workflowDir)) {
    process.stdout.write(usage() + '\n')
    return opts.help ? 0 : 1
  }
  if (!opts.dryRun && !opts.yes) {
    const confirmed = await confirmInteractive()
    if (!confirmed) {
      process.stderr.write('Migration aborted by user.\n')
      return 1
    }
  }
  const report = convertAll(opts)
  if (opts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n')
  } else {
    process.stdout.write(`[dsh-unitflow-convert] ok=${report.ok} dryRun=${report.dryRun} changed=${report.changed} alreadyMigrated=${report.alreadyMigrated}\n`)
    if (report.phases.profile) {
      const p = report.phases.profile
      process.stdout.write(`  profile: ${p.file} changed=${p.changed} alreadyMigrated=${p.alreadyMigrated}\n`)
    }
    if (report.phases.cordisPatch) {
      const c = report.phases.cordisPatch
      process.stdout.write(`  cordis-patch: ${c.file} changed=${c.changed} alreadyMigrated=${c.alreadyMigrated}\n`)
    }
    if (report.phases.workflow) {
      const w = report.phases.workflow
      process.stdout.write(`  workflow (${w.mode}): ${w.workflowDir} releaseChanged=${w.release.changed} checkpoints=${w.checkpoints.length}\n`)
    }
    for (const warning of report.warnings ?? []) {
      process.stdout.write(`  warning: ${warning}\n`)
    }
    process.stdout.write(`  note: ${report.sessionRecordsNote}\n`)
  }
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then(
    code => { process.exitCode = code },
    error => {
      process.stderr.write((error?.message ?? String(error)) + '\n')
      process.exitCode = error?.code === 'CONFIRMATION_REQUIRED' ? 2 : 1
    },
  )
}
