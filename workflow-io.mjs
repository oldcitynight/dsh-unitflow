// SPDX-License-Identifier: GPL-3.0-only
import { needsReleaseUpdate } from 'unitflow-core/compatibility'
import { randomUUID } from 'node:crypto'
import { Worker } from 'node:worker_threads'
import { setTimeout as delay } from 'node:timers/promises'
import { isRealPath, openNoFollow, syncDirectory as syncDir, atomicRename, logicalKey, ordinaryPath, relativeWithin, resolveDiskCanonicalCase } from './platform/fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import {
  WorkflowDatabase,
  privateFile,
  reconcileStrandedRestoreHardLinks,
  sha256,
  storageError,
  withStorageLock,
} from './workflow-database.mjs'
import { backupWorkflow } from './workflow-backup.mjs'
import { isManagedRecord } from './workflow-record-paths.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  BLOBS_TX_PIN_DIR_RE,
  WORKFLOW_FORMAT_FILE,
  expandDarwinVerifiedPathSpellings,
  isReservedPhysicalStorageKey,
  legacyWitnessDirectoryBindings,
  storePathKey,
  windowsRootDirSpellingPairs,
  witnessDirectoryBinding,
} from './platform/store.mjs'
export {
  registerReservedLedgerFile,
  isReservedLedgerKey,
  isReservedPhysicalStorageKey,
  storePathKey,
} from './platform/store.mjs'

const instances = new Map()
const instancesByDirId = new Map()
const markerName = '.workflow-storage-v1'
const formatMarkerName = WORKFLOW_FORMAT_FILE

function directoryIdentityKey(directory) {
  if (typeof directory !== 'string' || !directory) return null
  try {
    const st = fs.lstatSync(directory, { throwIfNoEntry: false, bigint: true })
    if (st && !st.isSymbolicLink() && st.isDirectory()) return `${st.dev}:${st.ino}`
  } catch {}
  return null
}

export function storageBinding(root, directory, platform = process.platform) {
  const normalizedRoot = platform === 'win32' || platform === 'darwin' ? storePathKey(root, platform) : root
  const normalizedDirectory = platform === 'win32' || platform === 'darwin' ? storePathKey(directory, platform) : directory
  return sha256(JSON.stringify([normalizedRoot, normalizedDirectory]))
}
export function legacyStorageBinding(root, directory) {
  return sha256(JSON.stringify([root, directory]))
}
export function legacyStorageBindings(root, directory, platform = process.platform) {
  const canonical = storageBinding(root, directory, platform)
  const bindings = new Set()
  if (platform === 'win32') {
    for (const [r, d] of windowsRootDirSpellingPairs(root, directory, 'win32')) {
      const candidate = sha256(JSON.stringify([r, d]))
      if (candidate !== canonical) bindings.add(candidate)
    }
  } else if (platform === 'darwin') {
    const rootSpellings = expandDarwinVerifiedPathSpellings(root)
    const dirSpellings = expandDarwinVerifiedPathSpellings(directory)
    for (const r of rootSpellings) {
      for (const d of dirSpellings) {
        const candidate = sha256(JSON.stringify([r, d]))
        if (candidate !== canonical) bindings.add(candidate)
      }
    }
  }
  return [...bindings]
}
function verifyDeepestExistingDir(targetPath, api) {
  let cursor = targetPath
  while (true) {
    let info
    try {
      info = fs.lstatSync(cursor, { throwIfNoEntry: false })
    } catch (error) {
      if (error?.code === 'ENOTDIR') {
        const parent = api.dirname(cursor)
        if (parent === cursor) return false
        cursor = parent
        continue
      }
      throw error
    }
    if (info) {
      return !info.isSymbolicLink() && info.isDirectory() && isRealPath(cursor)
    }
    const parent = api.dirname(cursor)
    if (parent === cursor) return false
    cursor = parent
  }
}
function checkDir(root, directory, { readOnly = false, platform = process.platform } = {}) {
  const useWin32Api = platform === 'win32' && typeof root === 'string' && !root.startsWith('/')
  const api = useWin32Api ? path.win32 : path
  if (!api.isAbsolute(root) || !api.isAbsolute(directory))
    storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
  if (readOnly) {
    let rootInfo
    try {
      rootInfo = fs.lstatSync(root, { throwIfNoEntry: false })
    } catch (error) {
      if (error?.code === 'ENOTDIR') storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
      throw error
    }
    if (!rootInfo) {
      if (!verifyDeepestExistingDir(root, api)) storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
      const rel = relativeWithin(root, directory, platform)
      if (!rel || rel === '..' || rel.startsWith('..' + api.sep) || api.isAbsolute(rel))
        storageError('STORE_OUTSIDE_PROJECT')
      return { exists: false }
    }
    if (rootInfo.isSymbolicLink() || !rootInfo.isDirectory() || !isRealPath(root))
      storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
  } else if (!isRealPath(root)) {
    storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
  }
  const rel = relativeWithin(root, directory, platform)
  if (!rel || rel === '..' || rel.startsWith('..' + api.sep) || api.isAbsolute(rel))
    storageError('STORE_OUTSIDE_PROJECT')
  let current = root
  for (const part of rel.split(api.sep)) {
    current = api.join(current, part)
    if (readOnly) {
      const info = fs.lstatSync(current, { throwIfNoEntry: false })
      if (!info) return { exists: false }
      if (info.isSymbolicLink() || !info.isDirectory()) storageError('INVALID_STORE_DIRECTORY')
      continue
    }
    try {
      fs.mkdirSync(current, { mode: 0o700 })
      syncDir(api.dirname(current))
    } catch (error) {
      if (error.code !== 'EEXIST') throw error
    }
    if (!fs.lstatSync(current).isDirectory()) storageError('INVALID_STORE_DIRECTORY')
  }
  return { exists: true }
}
function nativeLookup(home) {
  const originals = path.join(home, 'attachments/v1/objects'),
    cache = path.join(home, 'cache/attachments/request-images')
  let cached = new Map(),
    refreshed = 0
  return (hash, size) => {
    const orig = path.join(originals, hash.slice(0, 2), hash)
    if (fs.existsSync(orig) && isRealPath(orig)) return orig
    if (!fs.existsSync(cache) || !isRealPath(cache)) return
    if (Date.now() - refreshed > 30000) {
      cached = new Map()
      refreshed = Date.now()
      for (const prefix of fs.readdirSync(cache, { withFileTypes: true }))
        if (prefix.isDirectory() && /^[0-9a-f]{2}$/.test(prefix.name)) {
          const folder = path.join(cache, prefix.name)
          for (const ent of fs.readdirSync(folder, { withFileTypes: true }))
            if (ent.isFile() && /^[a-f0-9]{64}(?:\.[a-z]+)?$/.test(ent.name)) {
              const file = path.join(folder, ent.name),
                stat = fs.statSync(file, { throwIfNoEntry: false })
              if (!stat) continue
              const bucket = cached.get(stat.size) ?? []
              bucket.push(file)
              cached.set(stat.size, bucket)
            }
        }
    }
    return cached.get(size)?.find((file) => {
      try {
        return isRealPath(file) && sha256(fs.readFileSync(file)) === hash
      } catch (error) {
        if (error.code !== 'ENOENT') throw error
        return false
      }
    })
  }
}
const exists = (file) => Boolean(fs.lstatSync(file, { throwIfNoEntry: false }))

// Prior file-store readers expect a bare SQLite binding in this marker and reject the
// tagged form. A pre-epoch reader therefore cannot silently resume a frozen file graph.
const fileReleaseTag = 'files-compatibility-v1\n'
function readStorageMarker(marker, binding, legacyBindings = []) {
  privateFile(marker)
  const body = fs.readFileSync(marker, 'utf8')
  const legacySet = new Set(legacyBindings)
  legacySet.delete(binding)
  if (body === binding + '\n') {
    return { kind: 'sqlite', release: null, matchedLegacy: false, storedBinding: binding }
  }
  if (body.endsWith('\n') && legacySet.has(body.slice(0, -1))) {
    return { kind: 'sqlite', release: null, matchedLegacy: true, storedBinding: body.slice(0, -1) }
  }
  if (!body.startsWith(fileReleaseTag)) storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
  const value = JSON.parse(body.slice(fileReleaseTag.length))
  const matchesPrimary = value?.binding === binding
  const matchesLegacy = !matchesPrimary && legacySet.has(value?.binding)
  if ((!matchesPrimary && !matchesLegacy) || !value.release) storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
  return { kind: 'files', release: value.release, matchedLegacy: matchesLegacy, storedBinding: value.binding }
}
function rewriteStorageMarker(directory, marker, content) {
  const pending = path.join(directory, '.workflow-file-release-pending')
  if (exists(pending)) { privateFile(pending); fs.unlinkSync(pending) }
  const fd = fs.openSync(pending, 'wx', 0o600)
  try {
    fs.writeFileSync(fd, content)
    fs.fsyncSync(fd)
  } finally { fs.closeSync(fd) }
  atomicRename(pending, marker)
  syncDir(directory)
}
function fileRelease(marker, binding, legacyBindings = []) {
  return readStorageMarker(marker, binding, legacyBindings).release
}

export function hasFrozenWorkflow({ directory }, storage) {
  return storage ? storage.db.q('PRAGMA user_version').get().user_version === 2 : exists(path.join(directory, markerName))
}

export function admitWorkflowRelease({ projectRoot, storageRoot = projectRoot, directory, platform = process.platform }, storage, installed, { checkOnly = false, readOnly = false, beforeFirstFreeze } = {}) {
  const isReadOnly = Boolean(readOnly || storage?.readOnly || storage?.db?.readOnly)
  if (isReadOnly && !checkOnly) {
    storageError('WORKFLOW_STORAGE_READ_ONLY')
  }
  if (storage) {
    const db = storage.db
    db.check()
    const read = () => {
      if (db.q('PRAGMA user_version').get().user_version === 1) return undefined
      const value = db.q('SELECT workflow_release AS release FROM instance WHERE id=1').get()?.release
      if (!value) storageError('WORKFLOW_FROZEN_RELEASE_MISSING')
      return JSON.parse(value)
    }
    if (!needsReleaseUpdate(read(), installed) || checkOnly) return
    // Recheck under the writer lock. The schema flag also fences pre-epoch readers.
    return db.transaction(() => {
      const saved = read()
      if (!needsReleaseUpdate(saved, installed)) return
      if (!saved) {
        beforeFirstFreeze?.()
        db.db.exec('ALTER TABLE instance ADD COLUMN workflow_release TEXT; PRAGMA user_version=2')
      }
      db.q('UPDATE instance SET workflow_release=? WHERE id=1').run(JSON.stringify(installed))
    })
  }
  const marker = path.join(directory, markerName)
  const binding = storageBinding(storageRoot, directory, platform)
  const legacyBindings = legacyStorageBindings(storageRoot, directory, platform)
  const inspectFilesMarker = () => {
    const markerInfo = exists(marker) ? readStorageMarker(marker, binding, legacyBindings) : null
    const saved = markerInfo ? markerInfo.release : undefined
    if (saved === null || exists(path.join(directory, 'workflow.sqlite')) || exists(path.join(directory, '.workflow-init-v1')))
      storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    const needsUpdate = needsReleaseUpdate(saved, installed)
    return { markerInfo, saved, needsUpdate }
  }
  if (checkOnly) {
    inspectFilesMarker()
    return
  }
  return withStorageLock(path.join(directory, '.workflow-open.lock'), false, 3000, 'WORKFLOW_STORAGE_INITIALIZATION_BUSY', () => {
    const { markerInfo, saved, needsUpdate } = inspectFilesMarker()
    if (!needsUpdate && !markerInfo?.matchedLegacy) return
    if (needsUpdate && !saved) beforeFirstFreeze?.()
    const nextRelease = needsUpdate ? installed : saved
    rewriteStorageMarker(directory, marker, fileReleaseTag + JSON.stringify({ binding, release: nextRelease }) + '\n')
  })
}

const LEGACY_WORKFLOW_FILES = new Set([
  'dynamic-context.json',
  'transaction-graph.json',
  'graph.json',
  'lifecycle.json',
  'ledger.json',
  'planning-rules.json',
  'blockage-control.json',
  '.workflow-file-release-pending',
  '.workflow-ledgers.json',
  WORKFLOW_FORMAT_FILE,
  BLOBS_TX_EPOCH_FILE,
])

const LEGACY_WORKFLOW_DIRS = new Set([
  'revisions',
  'execution-view-v1',
  'planning-history',
  'context-material',
  'flow-proposals',
  'suspensions',
  'directory-snapshots',
  'blockage',
  'attempts',
  'plans',
  'runs',
])

function isLegacyDirName(name) {
  return (
    LEGACY_WORKFLOW_DIRS.has(name)
    || name.startsWith('attempt_')
    || name.startsWith('.unitflow-probe-')
    || BLOBS_TX_PIN_DIR_RE.test(name.toLowerCase())
  )
}

function isLegacyFileName(name) {
  if (LEGACY_WORKFLOW_FILES.has(name)) return true
  if (/^unit-rules-[a-f0-9]{48}\.json$/.test(name)) return true
  if (/^\.?damaged-graph-[a-f0-9-]{36}\.json$/.test(name)) return true
  if (name === 'flow-journal.sqlite' || name.startsWith('flow-journal.sqlite-')) return true
  if (
    name.startsWith('.direct-execution.lock')
    || name.startsWith('.transaction-graph.lock')
    || name.startsWith('.blobs-tx.lock')
    || name.startsWith(BLOBS_TX_EPOCH_FILE)
    || /^\.transaction-graph-.*\.tmp$/.test(name)
    || /^\.workflow(?:-.*)?\.lease(?:\.|$)/.test(name)
    || name.startsWith('.private-empty')
    || name.startsWith('.exclusive-publish')
  ) {
    return true
  }
  return false
}

function isLegacyArtifactEntry(directory, entry) {
  const { name } = entry
  if (name === 'native-sessions') {
    const isDir = entry.isDirectory()
      || (!entry.isFile() && !entry.isSymbolicLink()
        && Boolean(fs.lstatSync(path.join(directory, name), { throwIfNoEntry: false })?.isDirectory()))
    if (!isDir) return false
    return fs.readdirSync(path.join(directory, name)).length > 0
  }
  if (isLegacyDirName(name)) {
    if (entry.isDirectory()) return true
    if (entry.isFile() || entry.isSymbolicLink()) return false
    return Boolean(fs.lstatSync(path.join(directory, name), { throwIfNoEntry: false })?.isDirectory())
  }
  if (isLegacyFileName(name)) {
    if (entry.isFile()) return true
    if (entry.isDirectory() || entry.isSymbolicLink()) return false
    return Boolean(fs.lstatSync(path.join(directory, name), { throwIfNoEntry: false })?.isFile())
  }
  return false
}

const DEFAULT_WITNESS_FILES = ['dynamic-context.json', 'task-graph.json', 'transaction-graph.json']

function lstatOrNullIfEnoent(target) {
  try {
    return fs.lstatSync(target)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

function readWitnessScope(scopePath) {
  let fd
  try {
    fd = openNoFollow(scopePath, fs.constants.O_RDONLY)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
  let raw
  try {
    const stat = fs.fstatSync(fd)
    if (!stat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    raw = fs.readFileSync(fd, 'utf8')
  } finally {
    fs.closeSync(fd)
  }
  const parsed = JSON.parse(raw)
  if (
    !parsed
    || typeof parsed !== 'object'
    || Array.isArray(parsed)
    || parsed.version !== 1
    || typeof parsed.directoryBinding !== 'string'
  ) {
    storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  }
  return parsed
}

function selectDatabase(
  directory,
  storageRoot,
  storageFormat,
  binding,
  { platform = process.platform, legacyBindings = [], stampFilesFormat = false, readOnly = false } = {},
) {
  const marker = path.join(directory, markerName)
  const file = path.join(directory, 'workflow.sqlite')
  const staging = path.join(directory, '.workflow-init-v1')
  const openLock = path.join(directory, '.workflow-open.lock')
  const legacySet = new Set(legacyBindings)
  legacySet.delete(binding)
  const options = {
    mediaLookup: nativeLookup(storageRoot),
    legacyBindings: [...legacySet],
    storageRoot,
    platform,
    readOnly: Boolean(readOnly),
    preservePosixBackslash: platform !== 'win32',
  }
  function upgradeFilesMarker(locked) {
    const upgrade = () => {
      if (!exists(marker)) return
      const fresh = readStorageMarker(marker, binding, [...legacySet])
      if (fresh.kind !== 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      if (!fresh.matchedLegacy) return
      rewriteStorageMarker(directory, marker, fileReleaseTag + JSON.stringify({ binding, release: fresh.release }) + '\n')
    }
    if (locked) upgrade()
    else withStorageLock(openLock, false, 3000, 'WORKFLOW_STORAGE_INITIALIZATION_BUSY', upgrade)
  }
  function upgradeSqliteMarker(locked) {
    const upgrade = () => {
      if (!exists(marker)) return
      const fresh = readStorageMarker(marker, binding, [...legacySet])
      if (fresh.kind !== 'sqlite') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      if (!fresh.matchedLegacy) return
      rewriteStorageMarker(directory, marker, binding + '\n')
    }
    if (locked) upgrade()
    else withStorageLock(openLock, false, 3000, 'WORKFLOW_STORAGE_INITIALIZATION_BUSY', upgrade)
  }
  function openMarked(locked = false) {
    const markerInfo = readStorageMarker(marker, binding, [...legacySet])
    if (markerInfo.kind === 'files') {
      if (storageFormat === 'sqlite' || exists(file) || exists(staging)) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      if (!readOnly && markerInfo.matchedLegacy) {
        upgradeFilesMarker(locked)
      }
      return null
    }
    if (!exists(file)) storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
    if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    if (!readOnly) reconcileStrandedRestoreHardLinks(directory, file)
    const db = new WorkflowDatabase(directory, binding, options)
    if (!readOnly && markerInfo.matchedLegacy) {
      try {
        upgradeSqliteMarker(locked)
      } catch (error) {
        try { db.close() } catch {}
        throw error
      }
    }
    return db
  }
  if (exists(marker) && !exists(staging)) return openMarked(false)
  const resolvedRoot = platform === 'win32' ? storageRoot : path.resolve(storageRoot)
  const resolvedDir = platform === 'win32' ? directory : path.resolve(directory)
  const normWitnessRoot = platform === 'win32' || platform === 'darwin' ? storePathKey(storageRoot, platform) : resolvedRoot
  const normWitnessDir = platform === 'win32' || platform === 'darwin' ? storePathKey(directory, platform) : resolvedDir
  const witnessBindingForFile = (rootStr, dirStr, fileName) => sha256(
    JSON.stringify({ directory: dirStr, file: fileName, projectRoot: rootStr }),
  )
  const graphBinding = witnessBindingForFile(normWitnessRoot, normWitnessDir, 'dynamic-context.json')
  const legacyGraphBindings = new Set()
  const defaultWitnessBindings = new Set()
  const winPairs = platform === 'win32' ? windowsRootDirSpellingPairs(storageRoot, directory, 'win32') : null
  const darwinRoots = platform === 'darwin' ? expandDarwinVerifiedPathSpellings(storageRoot) : null
  const darwinDirs = platform === 'darwin' ? expandDarwinVerifiedPathSpellings(directory) : null
  for (const defaultFile of DEFAULT_WITNESS_FILES) {
    const canonicalHash = witnessBindingForFile(normWitnessRoot, normWitnessDir, defaultFile)
    defaultWitnessBindings.add(canonicalHash)
    const rawHash = witnessBindingForFile(storageRoot, directory, defaultFile)
    defaultWitnessBindings.add(rawHash)
    if (defaultFile === 'dynamic-context.json' && rawHash !== graphBinding) {
      legacyGraphBindings.add(rawHash)
    }
    if (winPairs) {
      for (const [r, d] of winPairs) {
        const candidate = witnessBindingForFile(r, d, defaultFile)
        defaultWitnessBindings.add(candidate)
        if (defaultFile === 'dynamic-context.json' && candidate !== graphBinding) {
          legacyGraphBindings.add(candidate)
        }
      }
    } else if (darwinRoots && darwinDirs) {
      for (const r of darwinRoots) {
        for (const d of darwinDirs) {
          const candidate = witnessBindingForFile(r, d, defaultFile)
          defaultWitnessBindings.add(candidate)
          if (defaultFile === 'dynamic-context.json' && candidate !== graphBinding) {
            legacyGraphBindings.add(candidate)
          }
        }
      }
    }
  }
  const thisDirBindings = new Set([
    witnessDirectoryBinding(directory, platform),
    ...legacyWitnessDirectoryBindings(directory, platform),
  ])
  const witnessRoot = path.join(storageRoot, '.dsh/workflow-witnesses-v1')
  const witness = path.join(witnessRoot, graphBinding, 'witness.json')
  function computeKnownUnscopedHashes() {
    const hashes = new Set()
    let dirEntries
    try {
      dirEntries = fs.readdirSync(directory)
    } catch (error) {
      if (error?.code === 'ENOENT') return hashes
      throw error
    }
    const names = new Set()
    for (const name of dirEntries) {
      names.add(name)
      const lower = name.toLowerCase()
      if (lower !== name) names.add(lower)
    }
    for (const fileName of names) {
      hashes.add(witnessBindingForFile(normWitnessRoot, normWitnessDir, fileName))
      hashes.add(witnessBindingForFile(storageRoot, directory, fileName))
      if (winPairs) {
        for (const [r, d] of winPairs) {
          hashes.add(witnessBindingForFile(r, d, fileName))
        }
      }
    }
    return hashes
  }
  function hasAnySurvivingFilesWitness() {
    const rootStat = lstatOrNullIfEnoent(witnessRoot)
    if (!rootStat) return false
    if (rootStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (!rootStat.isDirectory()) return false
    let entries
    try {
      entries = fs.readdirSync(witnessRoot, { withFileTypes: true })
    } catch (error) {
      if (error?.code === 'ENOENT') return false
      throw error
    }
    let knownUnscopedHashes = null
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const subDir = path.join(witnessRoot, entry.name)
      let isDir = entry.isDirectory()
      if (!isDir && !entry.isFile()) {
        const subStat = lstatOrNullIfEnoent(subDir)
        if (!subStat) continue
        if (subStat.isSymbolicLink()) continue
        isDir = subStat.isDirectory()
      }
      if (!isDir) continue
      const candidate = path.join(subDir, 'witness.json')
      const st = lstatOrNullIfEnoent(candidate)
      if (!st) continue
      if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (!st.isFile()) continue
      // (1) Witness hash matches THIS directory's default witness binding (or legacy Windows default binding)
      if (defaultWitnessBindings.has(entry.name)) return true
      // (2) Sibling scope.json matches THIS directory's directoryBinding (canonical or legacy)
      const scope = readWitnessScope(path.join(subDir, 'scope.json'))
      if (scope) {
        if (
          thisDirBindings.has(scope.directoryBinding)
          || (Array.isArray(scope.legacyDirectoryBindings)
            && scope.legacyDirectoryBindings.some(b => typeof b === 'string' && thisDirBindings.has(b)))
        ) {
          return true
        }
        continue
      }
      // (3) scope.json is absent (pre-R9 witness): match ONLY if <hash> matches a known filename in THIS directory
      knownUnscopedHashes ??= computeKnownUnscopedHashes()
      if (knownUnscopedHashes.has(entry.name)) return true
    }
    return false
  }
  const formatMarker = path.join(directory, formatMarkerName)
  function verifyFilesFormatMarker() {
    privateFile(formatMarker)
    const raw = fs.readFileSync(formatMarker, 'utf8')
    let parsed
    try {
      parsed = JSON.parse(raw)
    } catch {
      storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
    }
    if (
      !parsed
      || typeof parsed !== 'object'
      || Array.isArray(parsed)
      || parsed.version !== 1
      || parsed.format !== 'files'
    ) {
      storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
    }
    if (typeof parsed.binding === 'string' && parsed.binding !== binding && !legacySet.has(parsed.binding)) {
      storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
    }
    return parsed
  }
  function ensureFilesFormatMarker() {
    const st = lstatOrNullIfEnoent(formatMarker)
    if (st) {
      if (st.isSymbolicLink() || !st.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      verifyFilesFormatMarker()
      return
    }
    const tmp = path.join(directory, `${formatMarkerName}.tmp-${process.pid}-${randomUUID()}`)
    let fd = openNoFollow(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
    let renamed = false
    try {
      try {
        fs.writeFileSync(fd, JSON.stringify({ version: 1, format: 'files', binding }) + '\n')
        fs.fsyncSync(fd)
      } finally {
        const cur = fd
        fd = undefined
        fs.closeSync(cur)
      }
      atomicRename(tmp, formatMarker)
      renamed = true
      syncDir(directory)
    } finally {
      if (fd !== undefined) {
        try { fs.closeSync(fd) } catch {}
      }
      if (!renamed) {
        try { fs.unlinkSync(tmp) } catch {}
      }
    }
  }
  function hasLegacy() {
    const formatStat = lstatOrNullIfEnoent(formatMarker)
    if (formatStat) {
      if (formatStat.isSymbolicLink() || !formatStat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      return true
    }
    const defaultWitnessStat = lstatOrNullIfEnoent(witness)
    if (defaultWitnessStat) {
      if (defaultWitnessStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      return true
    }
    for (const lb of legacyGraphBindings) {
      const lbStat = lstatOrNullIfEnoent(path.join(witnessRoot, lb, 'witness.json'))
      if (lbStat) {
        if (lbStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        return true
      }
    }
    if (hasAnySurvivingFilesWitness()) return true
    // Recognize only genuine legacy workflow records, directories, leases, and
    // privacy probes with matching file/directory entry types — never arbitrary
    // unrelated files (such as README.txt or a plain regular file named `runs`).
    return fs.readdirSync(directory, { withFileTypes: true }).some(entry => isLegacyArtifactEntry(directory, entry))
  }
  if (readOnly) {
    if (exists(staging)) storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
    if (!exists(marker) && exists(file)) {
      if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
    }
    if (storageFormat === 'sqlite') {
      if (hasLegacy()) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
    }
    const formatStat = lstatOrNullIfEnoent(formatMarker)
    if (formatStat) {
      if (formatStat.isSymbolicLink() || !formatStat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      verifyFilesFormatMarker()
    }
    return null
  }
  const shouldStampFiles = storageFormat === 'files' || (storageFormat === 'auto' && stampFilesFormat)
  if (!exists(file) && !exists(staging) && !exists(marker)) {
    if (shouldStampFiles) {
      const formatStat = lstatOrNullIfEnoent(formatMarker)
      if (formatStat) {
        if (formatStat.isSymbolicLink() || !formatStat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        verifyFilesFormatMarker()
        return null
      }
    } else if (hasLegacy()) {
      if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      return null
    }
  }
  // Two processes may mount a conversation at once. The lock releases on process exit.
  // Never swallow EACCES/EPERM/EROFS/EIO/ENOSPC on writable opens: failing to lock
  // or stamp `.workflow-format-v1` must fail closed instead of admitting an unstamped
  // writable files handle.
  return withStorageLock(
    openLock,
    false,
    3000,
    'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
    () => {
      const staged = exists(staging)
      if (staged && !fs.lstatSync(staging).isDirectory()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (!exists(marker) && exists(file) && !staged) {
        if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
      }
      if (!exists(marker) && !staged) {
        if (storageFormat === 'files') {
          ensureFilesFormatMarker()
          return null
        }
        if (hasLegacy()) {
          if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
          if (stampFilesFormat) ensureFilesFormatMarker()
          return null
        }
      }
      if (exists(marker) && !staged) return openMarked(true)
      if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      if (!staged) {
        fs.mkdirSync(staging, { mode: 0o700 })
        syncDir(directory)
      }
      // Only the unpublished files produced by this exact initialization protocol can be discarded.
      const pending = path.join(staging, 'binding')
      for (const name of fs.readdirSync(staging)) {
        if (
          ![
            'binding',
            'workflow.sqlite',
            'workflow.sqlite-wal',
            'workflow.sqlite-shm',
            'workflow.sqlite-journal'
          ].includes(name)
        )
          storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
        privateFile(path.join(staging, name))
      }
      if (!exists(marker)) {
        if (exists(file)) {
          // The main DB is already visible. Verify its identity before repairing the unpublished marker.
          const pendingBody = exists(pending) ? fs.readFileSync(pending, 'utf8') : ''
          const pendingMatches = pendingBody === binding + '\n'
            || (pendingBody.endsWith('\n') && legacySet.has(pendingBody.slice(0, -1)))
          if (!pendingMatches) storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
          reconcileStrandedRestoreHardLinks(directory, file)
          const check = new WorkflowDatabase(directory, binding, { legacyBindings: [...legacySet], storageRoot, platform })
          check.close()
        } else {
          if (hasLegacy()) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
          for (const name of fs.readdirSync(staging)) fs.unlinkSync(path.join(staging, name))
          const pf = fs.openSync(pending, 'wx', 0o600)
          try {
            fs.writeFileSync(pf, binding + '\n')
            fs.fsyncSync(pf)
          } finally {
            fs.closeSync(pf)
          }
          const prepared = new WorkflowDatabase(staging, binding, { create: true })
          prepared.close()
          syncDir(staging)
          atomicRename(path.join(staging, 'workflow.sqlite'), file)
          syncDir(directory)
        }
        atomicRename(pending, marker)
        syncDir(directory)
      }
      const db = openMarked(true)
      try {
        fs.rmdirSync(staging)
        syncDir(directory)
        return db
      } catch (error) {
        try { db?.close() } catch {}
        throw error
      }
    }
  )
}

function externalIdentity(storageRoot, binding) {
  return path.join(storageRoot, '.dsh', 'workflow-sqlite-v1', binding)
}
function verifyIdentityFile(file, binding) {
  if (!isRealPath(file)) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  privateFile(file)
  if (fs.readFileSync(file, 'utf8') !== binding + '\n') storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
}
function ensureExternalIdentity(storageRoot, directory, file, binding, platform = process.platform) {
  if (exists(file)) {
    verifyIdentityFile(file, binding)
    return
  }
  const parent = path.dirname(file)
  checkDir(storageRoot, parent, { platform })
  withStorageLock(
    path.join(directory, '.workflow-open.lock'),
    false,
    3000,
    'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
    () => {
      if (exists(file)) {
        verifyIdentityFile(file, binding)
        return
      }
      const pending = path.join(parent, '.pending-' + binding)
      if (exists(pending)) {
        privateFile(pending)
        fs.unlinkSync(pending)
      }
      const fd = fs.openSync(pending, 'wx', 0o600)
      try {
        fs.writeFileSync(fd, binding + '\n')
        fs.fsyncSync(fd)
      } finally {
        fs.closeSync(fd)
      }
      atomicRename(pending, file)
      syncDir(parent)
    }
  )
}
export function openWorkflowStorage({
  projectRoot,
  storageRoot = projectRoot,
  directory,
  storageFormat = 'auto',
  platform = process.platform,
  stampFilesFormat = false,
  readOnly = false,
}) {
  const isReadOnly = Boolean(readOnly)
  const dirState = checkDir(storageRoot, directory, { readOnly: isReadOnly, platform })
  const binding = storageBinding(storageRoot, directory, platform)
  const legacyBindings = legacyStorageBindings(storageRoot, directory, platform)
  const registryKey = storePathKey(directory, platform)
  const dirId = dirState.exists ? directoryIdentityKey(directory) : null
  if (!isReadOnly) {
    const existingById = dirId ? instancesByDirId.get(dirId) : undefined
    const existingByKey = instances.get(registryKey)
    const existing = existingById
      ?? (existingByKey && (!dirId || !existingByKey.dirId || existingByKey.dirId === dirId)
        ? existingByKey
        : undefined)
    if (existing) {
      if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      if (existing.binding !== binding) storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
      existing.db.check()
      existing.users++
      return existing
    }
  }
  const identity = externalIdentity(storageRoot, binding)
  const knownIdentity = exists(identity)
  if (knownIdentity) {
    verifyIdentityFile(identity, binding)
    if (!dirState.exists || !exists(path.join(directory, 'workflow.sqlite'))) storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
    if (!exists(path.join(directory, markerName))) storageError('WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING')
  }
  const knownLegacyIdentities = []
  for (const lb of legacyBindings) {
    const legacyIdPath = externalIdentity(storageRoot, lb)
    if (exists(legacyIdPath)) {
      verifyIdentityFile(legacyIdPath, lb)
      if (!dirState.exists || !exists(path.join(directory, 'workflow.sqlite'))) storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
      if (!exists(path.join(directory, markerName))) storageError('WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING')
      knownLegacyIdentities.push(legacyIdPath)
    }
  }
  if (isReadOnly && !dirState.exists) {
    if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
    return null
  }
  const db = selectDatabase(directory, storageRoot, storageFormat, binding, {
    platform,
    legacyBindings,
    stampFilesFormat: isReadOnly ? false : stampFilesFormat,
    readOnly: isReadOnly,
  })
  if (!db) return null
  if (isReadOnly) {
    return {
      db,
      binding,
      directory: path.resolve(directory),
      dirId,
      readOnly: true,
      users: 1,
      backup() { storageError('WORKFLOW_STORAGE_READ_ONLY') },
      async backupAtBoundary() { storageError('WORKFLOW_STORAGE_READ_ONLY') },
      async flushBackup() {},
      close() {
        if (--this.users === 0) db.close()
      },
    }
  }
  try {
    if (!knownIdentity) ensureExternalIdentity(storageRoot, directory, identity, binding, platform)
    let cleanedLegacyIdentity = false
    for (const legacyIdPath of knownLegacyIdentities) {
      try {
        fs.unlinkSync(legacyIdPath)
        cleanedLegacyIdentity = true
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err
      }
    }
    if (cleanedLegacyIdentity) {
      try { syncDir(path.dirname(identity)) } catch {}
    }
    function hasDurableRecords() {
      if (
        db.q('SELECT 1 FROM files LIMIT 1').get()
        || db.q('SELECT 1 FROM streams LIMIT 1').get()
        || db.q('SELECT 1 FROM state_history LIMIT 1').get()
        || (db.hasTombstonesTable && db.q('SELECT 1 FROM blob_tombstones LIMIT 1').get())
        || db.q('PRAGMA user_version').get().user_version === 2
      ) {
        return true
      }
      const flowTables = db.q("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'flow_%'").all()
      for (const { name } of flowTables) {
        if (/^flow_[a-z_]+$/.test(name) && db.q(`SELECT 1 FROM "${name}" LIMIT 1`).get()) return true
      }
      return false
    }
    function sampleInitialBackupWatermark() {
      db.db.exec('BEGIN')
      try {
        // Acquire a single consistent WAL read snapshot so changeWatermark() and
        // hasDurableRecords() observe the exact same commit boundary.
        db.q('SELECT 1 FROM instance LIMIT 1').get()
        const wm = db.changeWatermark()
        return hasDurableRecords() ? null : wm
      } finally {
        if (db.db.isTransaction) db.db.exec('ROLLBACK')
      }
    }
    let current,
      backedUp = sampleInitialBackupWatermark()
    const retryable = error => ['WORKFLOW_BACKUP_CHECKPOINT_BUSY', 'WORKFLOW_BACKUP_SNAPSHOT_CHANGED'].includes(error.code)
    function capture(closing) {
      return new Promise((resolve, reject) => {
        const worker = new Worker(new URL('./workflow-backup-worker.mjs', import.meta.url), {
          workerData: { directory, binding, closing, keepWalOnClose: true }, execArgv: []
        })
        let result
        worker.once('message', value => { result = value })
        worker.once('error', reject)
        worker.once('exit', code => {
          if (code || !result || result.error)
            reject(Object.assign(Error(result?.message ?? 'Backup worker exited'), { code: result?.error ?? 'WORKFLOW_BACKUP_FAILED' }))
          else resolve(result.result)
        })
      })
    }
    async function drain(closing) {
      let result, retries = 0
      while (backedUp !== db.changeWatermark()) {
        const target = db.changeWatermark()
        try {
          result = await capture(closing)
          backedUp = target
          retries = 0
        } catch (error) {
          if (!retryable(error) || ++retries >= 4) throw error
          await delay(20 * retries)
        }
      }
      return result
    }
    const handle = {
      db,
      binding,
      directory: path.resolve(directory),
      dirId,
      users: 1,
      backup: () => {
        const target = db.changeWatermark()
        const result = backupWorkflow(db)
        backedUp = target
        return result
      },
      async backupAtBoundary() {
        let result
        while (current || backedUp !== db.changeWatermark()) {
          current ??= drain().finally(() => { current = null })
          result = await current
        }
        return result
      },
      async flushBackup() {
        // A background pass may have used its retries during active graph writes.
        // Retry under the longer SQLite wait once the caller has drained its work.
        try { await current } catch (error) { if (!retryable(error)) throw error }
        while (current || backedUp !== db.changeWatermark()) {
          current ??= drain(true).finally(() => { current = null })
          await current
        }
      },
      close() {
        if (--this.users === 0) {
          if (instances.get(registryKey) === this) instances.delete(registryKey)
          if (dirId && instancesByDirId.get(dirId) === this) instancesByDirId.delete(dirId)
          db.close({ switchToDeleteMode: true })
        }
      }
    }
    instances.set(registryKey, handle)
    if (dirId) instancesByDirId.set(dirId, handle)
    return handle
  } catch (error) {
    try { db.close() } catch {}
    throw error
  }
}
export function assertLogicalStorageKey(rawKey, platform = process.platform) {
  if (isReservedPhysicalStorageKey(rawKey, platform)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
  return rawKey
}

function assertNoSymlinkPathComponents(rootDir, rawFile, resolvedFile, pathApi = path, platform = process.platform) {
  const rel = relativeWithin(rootDir, resolvedFile, platform)
  if (rel && rel !== '..' && !rel.startsWith('..' + pathApi.sep) && !pathApi.isAbsolute(rel)) {
    let cursor = rootDir
    for (const part of rel.split(pathApi.sep)) {
      cursor = pathApi.join(cursor, part)
      const st = fs.lstatSync(cursor, { throwIfNoEntry: false })
      if (!st) break
      if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (!st.isDirectory()) break
    }
  }
  const prefix = rootDir.endsWith(pathApi.sep) ? rootDir : rootDir + pathApi.sep
  const resolvedMatchesPrefix = platform === 'win32'
    ? resolvedFile.toLowerCase().startsWith(prefix.toLowerCase())
    : resolvedFile.startsWith(prefix)
  const walkComponentsFromCommon = targetPath => {
    const parsedTarget = pathApi.parse(targetPath)
    const parsedRoot = pathApi.parse(rootDir)
    const sepRe = platform === 'win32' ? /[\\/]+/ : '/'
    const sameDrive = platform === 'win32'
      ? parsedTarget.root.toLowerCase() === parsedRoot.root.toLowerCase()
      : parsedTarget.root === parsedRoot.root
    const targetSegs = targetPath.slice(parsedTarget.root.length).split(sepRe)
    let cursor = parsedTarget.root
    let startIdx = 0
    if (sameDrive) {
      const rootSegs = rootDir.slice(parsedRoot.root.length).split(sepRe).filter(Boolean)
      while (
        startIdx < rootSegs.length
        && startIdx < targetSegs.length
        && targetSegs[startIdx] !== '.'
        && targetSegs[startIdx] !== '..'
        && (platform === 'win32'
          ? rootSegs[startIdx].toLowerCase() === targetSegs[startIdx].toLowerCase()
          : rootSegs[startIdx] === targetSegs[startIdx])
      ) {
        cursor = pathApi.join(cursor, targetSegs[startIdx])
        startIdx++
      }
    }
    for (let i = startIdx; i < targetSegs.length; i++) {
      const seg = targetSegs[i]
      if (!seg || seg === '.') continue
      if (seg === '..') {
        cursor = pathApi.dirname(cursor)
        continue
      }
      cursor = pathApi.join(cursor, seg)
      let st
      try {
        st = fs.lstatSync(cursor, { throwIfNoEntry: false })
      } catch (err) {
        if (err?.code === 'ENOTDIR') break
        throw err
      }
      if (st?.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
  }
  if (!resolvedMatchesPrefix) {
    walkComponentsFromCommon(resolvedFile)
  }
  const sameResolved = platform === 'win32'
    ? rawFile.toLowerCase() === resolvedFile.toLowerCase()
    : rawFile === resolvedFile
  if (!sameResolved) {
    const matchesPrefix = platform === 'win32'
      ? rawFile.toLowerCase().startsWith(prefix.toLowerCase())
      : rawFile.startsWith(prefix)
    if (matchesPrefix) {
      let cursor = rootDir
      const rest = rawFile.slice(prefix.length)
      for (const seg of rest.split(platform === 'win32' ? /[\\/]+/ : '/')) {
        if (!seg || seg === '.') continue
        if (seg === '..') {
          cursor = pathApi.dirname(cursor)
          continue
        }
        cursor = pathApi.join(cursor, seg)
        let st
        try {
          st = fs.lstatSync(cursor, { throwIfNoEntry: false })
        } catch (err) {
          if (err?.code === 'ENOTDIR') break
          throw err
        }
        if (st?.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      }
    } else {
      walkComponentsFromCommon(rawFile)
    }
  }
}

function resolveExplicitDb(options) {
  if (!options || typeof options !== 'object') return null
  const candidate = options.db ?? options.storage?.db ?? options.storage ?? null
  if (candidate && typeof candidate.info === 'function') return candidate
  return null
}

export function workflowLocation(file, options = {}) {
  if (options?.filesOnly) return
  const { platform = process.platform, registry = instances } = options ?? {}
  const explicitDb = resolveExplicitDb(options)
  const isDefaultRegistry = registry === instances
  if (typeof file !== 'string' || !file || file.includes('\0')) return
  if (!explicitDb && !registry.size && (!isDefaultRegistry || !instancesByDirId.size)) return
  const effectivePlatform = options?.platform ?? explicitDb?.platform ?? platform
  const pathApi = effectivePlatform === 'win32' ? path.win32 : path.posix
  const normalizedInput = effectivePlatform === 'win32' ? ordinaryPath(file, 'win32') : file
  if (!pathApi.isAbsolute(normalizedInput)) return
  const resolved = effectivePlatform === 'win32'
    ? ordinaryPath(pathApi.resolve(normalizedInput), 'win32')
    : pathApi.resolve(normalizedInput)
  const checkSymlinks = effectivePlatform === process.platform
    || (effectivePlatform !== 'win32' && process.platform !== 'win32')
  if (explicitDb) {
    const rawDir = options?.storage?.directory ?? explicitDb.directory
    if (typeof rawDir !== 'string' || !rawDir) return
    const dbDir = effectivePlatform === 'win32'
      ? ordinaryPath(pathApi.resolve(ordinaryPath(rawDir, 'win32')), 'win32')
      : pathApi.resolve(rawDir)
    const dbDirKey = storePathKey(dbDir, effectivePlatform)
    const dbDirId = directoryIdentityKey(dbDir)
    let parent = pathApi.dirname(resolved)
    while (parent !== pathApi.dirname(parent)) {
      const parentId = directoryIdentityKey(parent)
      const matched = dbDirId && parentId
        ? parentId === dbDirId
        : storePathKey(parent, effectivePlatform) === dbDirKey
      if (matched) {
        if (checkSymlinks) {
          assertNoSymlinkPathComponents(dbDir, normalizedInput, resolved, pathApi, effectivePlatform)
        }
        const rel = relativeWithin(dbDir, resolved, effectivePlatform)
          ?? (dbDirId && parentId && parentId === dbDirId ? pathApi.relative(parent, resolved) : null)
        if (!rel) return
        const canonicalFile = pathApi.join(dbDir, rel)
        return {
          db: explicitDb,
          name: logicalKey(rel, explicitDb.preservePosixBackslash ? effectivePlatform : undefined),
          file: canonicalFile,
        }
      }
      parent = pathApi.dirname(parent)
    }
    return
  }
  let parent = pathApi.dirname(resolved)
  while (parent !== pathApi.dirname(parent)) {
    const parentId = isDefaultRegistry ? directoryIdentityKey(parent) : null
    let hit = (parentId ? instancesByDirId.get(parentId) : undefined)
      ?? registry.get(storePathKey(parent, effectivePlatform))
    if (hit && parentId && hit.dirId && hit.dirId !== parentId) {
      hit = undefined
    }
    if (hit) {
      const rootDir = hit.directory ?? parent
      if (checkSymlinks) {
        assertNoSymlinkPathComponents(rootDir, normalizedInput, resolved, pathApi, effectivePlatform)
      }
      const rel = relativeWithin(rootDir, resolved, effectivePlatform)
        ?? (parentId && hit.dirId && hit.dirId === parentId ? pathApi.relative(parent, resolved) : null)
      if (!rel) return
      const canonicalFile = hit.directory ? pathApi.join(rootDir, rel) : resolved
      return {
        db: hit.db,
        name: logicalKey(rel, hit.db.preservePosixBackslash ? effectivePlatform : undefined),
        file: canonicalFile,
      }
    }
    parent = pathApi.dirname(parent)
  }
}
function isTombstoned(db, name) {
  return Boolean(db?.hasTombstone?.(name) || db?.isPendingPhysicalDelete?.(name))
}
export function isLegacyLedgerRow(db, name) {
  if (!db || typeof db.info !== 'function') return false
  const info = db.info(name)
  return Boolean(info && info.origin !== 'public')
}
function record(file, options) {
  const entry = workflowLocation(file, options)
  if (!entry) return
  assertLogicalStorageKey(entry.name, options?.platform ?? entry.db?.platform ?? process.platform)
  const info = entry.db.info(entry.name, { publicOnly: true })
  if (!info && !isTombstoned(entry.db, entry.name) && isManagedRecord(entry.name) && exists(entry.file)) {
    storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
  }
  return info && { ...entry, info }
}
function unlinkShadowedPhysicalFile(file, name, { ignoreBusy = false } = {}) {
  assertLogicalStorageKey(name)
  const st = fs.lstatSync(file, { throwIfNoEntry: false })
  if (!st) return
  if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  if (!st.isFile()) return
  try {
    fs.unlinkSync(file)
    syncDir(path.dirname(file))
  } catch (error) {
    if (error.code === 'ENOENT') return
    if (ignoreBusy && ['EBUSY', 'EPERM', 'EACCES'].includes(error.code)) return
    throw error
  }
}
function assertPhysicalStorageKeyWritable(db, dbDir, fullPath, key, { exclusive = false } = {}) {
  if (!isRealPath(dbDir)) storageError('WORKFLOW_STORAGE_DIRECTORY_CHANGED')
  let hasTombstonedPhysicalAncestor = false
  for (let slash = key.indexOf('/'); slash !== -1; slash = key.indexOf('/', slash + 1)) {
    const ancestor = key.slice(0, slash)
    const ancestorPath = path.join(dbDir, ...ancestor.split('/'))
    let st = fs.lstatSync(ancestorPath, { throwIfNoEntry: false })
    if (
      st
      && !st.isSymbolicLink()
      && st.isFile()
      && !db?.info?.(ancestor, { publicOnly: true })
      && isTombstoned(db, ancestor)
    ) {
      if (db?.hasCommittedTombstone?.(ancestor)) {
        unlinkShadowedPhysicalFile(ancestorPath, ancestor, { ignoreBusy: true })
        st = fs.lstatSync(ancestorPath, { throwIfNoEntry: false })
      }
      if (st && !st.isSymbolicLink() && st.isFile()) {
        hasTombstonedPhysicalAncestor = true
        break
      }
    }
    if (!st) continue
    if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (!st.isDirectory()) {
      storageError(st.isFile() ? 'ENOTDIR' : 'WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    if (!isRealPath(ancestorPath)) storageError('WORKFLOW_STORAGE_DIRECTORY_CHANGED')
  }
  if (!hasTombstonedPhysicalAncestor) {
    const leaf = fs.lstatSync(fullPath, { throwIfNoEntry: false })
    if (leaf) {
      if (leaf.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (leaf.isDirectory()) storageError(exclusive ? 'EEXIST' : 'EISDIR')
      if (!leaf.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
  }
  return { hasTombstonedPhysicalAncestor }
}
export function writeStored(file, bytes, options) {
  const entry = workflowLocation(file, options)
  if (!entry) return null
  assertLogicalStorageKey(entry.name, options?.platform ?? entry.db?.platform ?? process.platform)
  const exclusive = Boolean(options?.exclusive)
  const { hasTombstonedPhysicalAncestor } = assertPhysicalStorageKeyWritable(
    entry.db,
    entry.db.directory,
    entry.file,
    entry.name,
    { exclusive },
  )
  const putOptions = { ...options, publicBlob: true }
  const result = entry.db.transaction(() => {
    const physical = hasTombstonedPhysicalAncestor
      ? null
      : fs.lstatSync(entry.file, { throwIfNoEntry: false })
    if (exclusive) {
      if (physical) {
        if (physical.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (physical.isDirectory() || !isTombstoned(entry.db, entry.name)) {
          storageError('EEXIST')
        }
      }
      const hasVirtualDir = typeof entry.db.hasVirtualDirectory === 'function'
        ? entry.db.hasVirtualDirectory(entry.name, { publicOnly: true })
        : Boolean(
            entry.db.q('SELECT 1 FROM files WHERE parent = ? OR (parent >= ? AND parent < ?) LIMIT 1')
              .get(entry.name, entry.name + '/', entry.name + '0')
          )
      if (hasVirtualDir) storageError('EEXIST')
    }
    const res = entry.db.put(entry.name, bytes, putOptions)
    if (!hasTombstonedPhysicalAncestor && (!exclusive || physical?.isFile())) {
      entry.db.onCommit(() => unlinkShadowedPhysicalFile(entry.file, entry.name, { ignoreBusy: true }))
    }
    return res
  })
  return { ref: entry.file, sha256: result.sha }
}
export function readStored(file, encodingOrOptions, options) {
  let encoding = encodingOrOptions
  let locOptions = options
  if (encodingOrOptions && typeof encodingOrOptions === 'object') {
    encoding = encodingOrOptions.encoding
    locOptions = encodingOrOptions
  }
  const entry = workflowLocation(file, locOptions)
  if (entry) {
    assertLogicalStorageKey(entry.name, locOptions?.platform ?? entry.db?.platform ?? process.platform)
    const snap = entry.db.withReadSnapshot(() => {
      const bytes = entry.db.readFileRange(entry.name, 0, undefined, undefined, { publicOnly: true })
      if (bytes !== null) return { bytes }
      return { bytes: null, tombstoned: isTombstoned(entry.db, entry.name) }
    })
    if (snap.bytes !== null) return encoding ? snap.bytes.toString(encoding) : snap.bytes
    if (snap.tombstoned) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, open '${file}'`), { code: 'ENOENT' })
    }
    if (isManagedRecord(entry.name) && exists(entry.file)) storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
  }
  return fs.readFileSync(file, encoding)
}
export function hasStored(file, options) {
  const entry = workflowLocation(file, options)
  if (entry) {
    assertLogicalStorageKey(entry.name, options?.platform ?? entry.db?.platform ?? process.platform)
    const snap = entry.db.withReadSnapshot(() => {
      const info = entry.db.info(entry.name, { publicOnly: true })
      if (info) return { exists: true }
      if (isTombstoned(entry.db, entry.name)) return { exists: false, tombstoned: true }
      return { exists: false, tombstoned: false }
    })
    if (snap.exists) return true
    if (snap.tombstoned) return false
    if (isManagedRecord(entry.name) && exists(entry.file)) storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
    return fs.existsSync(entry.file)
  }
  return fs.existsSync(file)
}
export function statStored(file, opts) {
  const loc = workflowLocation(file, opts)
  const fsOpts = opts && ('db' in opts || 'storage' in opts)
    ? {
        ...(opts.bigint !== undefined ? { bigint: opts.bigint } : {}),
        ...(opts.throwIfNoEntry !== undefined ? { throwIfNoEntry: opts.throwIfNoEntry } : {}),
      }
    : opts
  if (loc) {
    assertLogicalStorageKey(loc.name, opts?.platform ?? loc.db?.platform ?? process.platform)
    const snap = loc.db.withReadSnapshot(() => {
      const info = loc.db.info(loc.name, { publicOnly: true })
      if (info) return { info }
      return { info: null, tombstoned: isTombstoned(loc.db, loc.name) }
    })
    if (snap.info) {
      const { info } = snap,
        convert = opts?.bigint ? BigInt : Number,
        ino = convert(info.doc),
        stamp = convert(info.updated)
      const ns = BigInt(info.updated) * 1000000n + BigInt(info.generation)
      return {
        dev: convert(0),
        ino,
        size: convert(info.size),
        nlink: convert(1),
        mtimeMs: stamp,
        ctimeMs: stamp,
        mtimeNs: ns,
        ctimeNs: ns,
        isFile: () => true,
        isSymbolicLink: () => false,
        isDirectory: () => false
      }
    }
    if (snap.tombstoned) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, lstat '${file}'`), { code: 'ENOENT' })
    }
    if (isManagedRecord(loc.name) && exists(loc.file)) storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
    return fs.lstatSync(file, fsOpts)
  }
  return fs.lstatSync(file, fsOpts)
}
export function namesStored(dir, options) {
  const probe = typeof dir === 'string' && dir
    ? (dir.endsWith(path.sep) || dir.endsWith('/') ? dir + 'lookup' : dir + path.sep + 'lookup')
    : ''
  const entry = workflowLocation(probe, options)
  if (entry) {
    const effectivePlatform = options?.platform ?? entry.db?.platform ?? process.platform
    const parent = path.posix.dirname(entry.name)
    if (parent !== '.' && isReservedPhysicalStorageKey(parent, effectivePlatform)) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    const prefix = parent === '.' ? '' : parent + '/'
    const targetDir = path.dirname(entry.file)
    return entry.db.withReadSnapshot(() => {
      const targetStat = fs.lstatSync(targetDir, { throwIfNoEntry: false })
      if (targetStat?.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      const logical = entry.db.list(parent, { publicOnly: true }).filter(name => !isReservedPhysicalStorageKey(prefix + name, effectivePlatform))
      if (!targetStat) {
        if (logical.length > 0) return logical
        return fs.readdirSync(targetDir)
      }
      const native = fs.readdirSync(targetDir).filter(
        name => !isReservedPhysicalStorageKey(prefix + name, effectivePlatform) && !isTombstoned(entry.db, prefix + name)
      )
      return [...new Set([...native, ...logical])]
    })
  }
  return fs.readdirSync(dir)
}
export function unlinkStored(file, opts) {
  const loc = workflowLocation(file, opts)
  if (loc) {
    assertLogicalStorageKey(loc.name, opts?.platform ?? loc.db?.platform ?? process.platform)
    const info = loc.db.info(loc.name, { publicOnly: true })
    const st = fs.lstatSync(loc.file, { throwIfNoEntry: false })
    if (st?.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (info) {
      loc.db.transaction(() => {
        if (loc.db.info(loc.name, { publicOnly: true })) loc.db.remove(loc.name)
        loc.db.markTombstone?.(loc.name)
        loc.db.onCommit(() => unlinkShadowedPhysicalFile(loc.file, loc.name, { ignoreBusy: true }))
      })
      return
    }
    if (isTombstoned(loc.db, loc.name)) {
      if (st?.isFile() && loc.db.hasCommittedTombstone?.(loc.name)) {
        loc.db.onCommit(() => unlinkShadowedPhysicalFile(loc.file, loc.name, { ignoreBusy: true }))
      }
      throw Object.assign(new Error(`ENOENT: no such file or directory, unlink '${file}'`), { code: 'ENOENT' })
    }
    if (!st) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, unlink '${file}'`), { code: 'ENOENT' })
    }
    if (isManagedRecord(loc.name)) storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
    if (!st.isFile()) return fs.unlinkSync(loc.file)
    loc.db.transaction(() => {
      if (loc.db.info(loc.name, { publicOnly: true })) loc.db.remove(loc.name)
      loc.db.markTombstone?.(loc.name)
      loc.db.onCommit(() => unlinkShadowedPhysicalFile(loc.file, loc.name, { ignoreBusy: true }))
    })
    return
  }
  return fs.unlinkSync(file)
}
export function storedEntry(file, options) {
  return record(file, options)
}

const DEFAULT_LEDGER_FILE = 'dynamic-context.json'
function ledgerStorageKeys(raw, options) {
  const witness = options.isWitness === true || (options.isWitness === undefined && options.fileName === 'witness.json')
  const ledgerFileName = options.ledgerFileName
    ?? (!witness ? (options.fileName ?? (raw?.file ? path.basename(raw.file) : DEFAULT_LEDGER_FILE)) : DEFAULT_LEDGER_FILE)
  const isDefault = ledgerFileName === DEFAULT_LEDGER_FILE
  const role = witness ? 'witness' : 'state'
  const name = isDefault
    ? `.unitflow-ledger/${role}`
    : `.unitflow-ledger/by-name/f-${encodeURIComponent(ledgerFileName)}/${role}`
  const legacyName = isDefault ? (witness ? 'graph/witness' : 'graph/state') : null
  return { witness, ledgerFileName, name, legacyName, expectedKind: witness ? 'witness' : 'graph' }
}

export function hasSqliteLedgerRows(db, ledgerFileName = DEFAULT_LEDGER_FILE) {
  if (!db || typeof db.info !== 'function') return false
  const stateKeys = ledgerStorageKeys(null, { isWitness: false, ledgerFileName })
  const witnessKeys = ledgerStorageKeys(null, { isWitness: true, ledgerFileName })
  const check = () => {
    if (db.info(stateKeys.name) || db.info(witnessKeys.name)) return true
    if (stateKeys.legacyName) {
      const legacyState = db.info(stateKeys.legacyName)
      if (legacyState && legacyState.origin !== 'public') return true
    }
    if (witnessKeys.legacyName) {
      const legacyWitness = db.info(witnessKeys.legacyName)
      if (legacyWitness && legacyWitness.origin !== 'public') return true
    }
    return false
  }
  return typeof db.withReadSnapshot === 'function' ? db.withReadSnapshot(check) : check()
}

export function hasSurvivingExternalLedgerWitness({
  storageRoot,
  directory,
  fileName,
  platform = process.platform,
}) {
  if (typeof storageRoot !== 'string' || !storageRoot || typeof directory !== 'string' || !directory) return false
  if (typeof fileName !== 'string' || !fileName) return false
  const witnessRoot = path.join(storageRoot, '.dsh', 'workflow-witnesses-v1')
  const rootStat = lstatOrNullIfEnoent(witnessRoot)
  if (!rootStat) return false
  if (rootStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  if (!rootStat.isDirectory()) return false

  let presentEntries = null
  try {
    const rawEntries = fs.readdirSync(witnessRoot)
    if (rawEntries.length === 0) return false
    presentEntries = platform === 'win32'
      ? new Set(rawEntries.map(name => name.toLowerCase()))
      : new Set(rawEntries)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
    presentEntries = null
  }

  const probeCache = platform === 'win32' ? new Map() : null
  const witnessBindingForFile = (rootStr, dirStr, name) => sha256(
    JSON.stringify({ directory: dirStr, file: name, projectRoot: rootStr }),
  )
  const bindings = new Set()
  const addBinding = (rootStr, dirStr) => {
    bindings.add(witnessBindingForFile(rootStr, dirStr, fileName))
  }
  const normRoot = platform === 'win32' || platform === 'darwin' ? storePathKey(storageRoot, platform, probeCache) : path.resolve(storageRoot)
  const normDir = platform === 'win32' || platform === 'darwin' ? storePathKey(directory, platform, probeCache) : path.resolve(directory)
  addBinding(normRoot, normDir)
  addBinding(storageRoot, directory)
  if (platform === 'win32') {
    for (const [r, d] of windowsRootDirSpellingPairs(storageRoot, directory, 'win32', probeCache)) {
      addBinding(r, d)
      addBinding(storePathKey(r, 'win32', probeCache), storePathKey(d, 'win32', probeCache))
    }
  } else if (platform === 'darwin') {
    const rootVariants = [...new Set([normRoot, ...expandDarwinVerifiedPathSpellings(storageRoot)])]
    const dirVariants = [...new Set([normDir, ...expandDarwinVerifiedPathSpellings(directory)])]
    for (const r of rootVariants) {
      for (const d of dirVariants) addBinding(r, d)
    }
  } else {
    const rootVariants = [normRoot]
    const dirVariants = [normDir]
    try {
      const realRoot = fs.realpathSync(normRoot)
      if (realRoot && !rootVariants.includes(realRoot)) rootVariants.push(realRoot)
    } catch {}
    try {
      const realDir = fs.realpathSync(normDir)
      if (realDir && !dirVariants.includes(realDir)) dirVariants.push(realDir)
    } catch {}
    for (const r of rootVariants) {
      for (const d of dirVariants) addBinding(r, d)
    }
  }

  for (const binding of bindings) {
    if (presentEntries !== null && !presentEntries.has(binding)) continue
    const subDir = path.join(witnessRoot, binding)
    const subStat = lstatOrNullIfEnoent(subDir)
    if (!subStat) continue
    if (subStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (!subStat.isDirectory()) continue
    const witnessFile = path.join(subDir, 'witness.json')
    const fileStat = lstatOrNullIfEnoent(witnessFile)
    if (!fileStat) continue
    if (fileStat.isSymbolicLink() || !fileStat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    return true
  }
  return false
}

// The base graph plugin supplies path and policy validation. This adapter retains
// its synchronous CAS contract and stores the witness and graph in one transaction.
export function graphView(raw, options, db) {
  const { witness, ledgerFileName, name, legacyName } = ledgerStorageKeys(raw, options)
  if (
    !witness
    && raw?.projectRoot
    && raw?.directory
    && !hasSqliteLedgerRows(db, ledgerFileName)
    && hasSurvivingExternalLedgerWitness({
      storageRoot: raw.projectRoot,
      directory: raw.directory,
      fileName: ledgerFileName,
      platform: options.platform ?? db?.platform ?? process.platform,
    })
  ) {
    storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
  }
  let cache
  function readLegacyRow() {
    if (!legacyName) return null
    const legacy = db.info(legacyName)
    return legacy && legacy.origin !== 'public' ? legacy : null
  }
  const readOnly = Boolean(options?.readOnly || raw?.readOnly || db?.readOnly)
  const view = {
    file: raw.file,
    directory: raw.directory,

    projectRoot: raw.projectRoot,
    readOnly,
    db,
    read() {
      db.check()
      return db.withReadSnapshot(() => {
        const row = db.info(name) ?? readLegacyRow()
        if (!row) {
          cache = null
          return null
        }

        const version = db.q('PRAGMA data_version').get().data_version
        if (!cache || cache.doc !== row.doc || cache.sha !== row.sha || cache.version !== version) {
          const stored = JSON.parse(db.range(row))
          let value
          try {
            value = options.codec ? options.codec.decode(stored) : stored
            options.validator(value)
          } catch (error) {
            if (
              error
              && typeof error === 'object'
              && typeof error.errno !== 'number'
              && typeof error.syscall !== 'string'
              && !Number.isInteger(error.errcode)
              && !(typeof error.code === 'string' && /^E[A-Z][A-Z0-9]*$/.test(error.code))
              && !(typeof error.code === 'string' && (error.code.startsWith('ERR_') || error.code.startsWith('WORKFLOW_STORAGE_')))
            ) {
              try { error.deterministicDocumentCorruption = true } catch {}
            }
            throw error
          }
          cache = { doc: row.doc, sha: row.sha, version, value }
        }
        return structuredClone(cache.value)
      })
    },
    compareAndSwap(expected, update) {
      return this.compareAndSwapPrepared(expected, update)
    },
    compareAndSwapPrepared(expected, update, prepare, finalize) {
      if (readOnly) storageError('READ_ONLY_TRANSACTION_STORE')
      if (prepare !== undefined && typeof prepare !== 'function') {
        storageError('INVALID_STORE_COMMIT_PREPARATION')
      }
      if (finalize !== undefined && typeof finalize !== 'function') {
        storageError('INVALID_STORE_COMMIT_FINALIZATION')
      }
      return db.transaction(() => {
        const previous = this.read()
        if (!Number.isSafeInteger(expected) || expected < 0) storageError('INVALID_REVISION')
        if ((previous?.revision ?? 0) !== expected) storageError('CAS_CONFLICT')
        const next = update(previous ? structuredClone(previous) : null)
        if (next && typeof next.then === 'function') {
          try { next.then(() => {}, () => {}) } catch {}
          storageError('ASYNC_STORE_UPDATE_FORBIDDEN')
        }
        options.validator(next)
        options.updateValidator(previous, next)
        const bytes = Buffer.from(JSON.stringify(options.codec ? options.codec.encode(next) : next) + '\n')

        if (prepare) {
          const prepared = prepare(previous ? structuredClone(previous) : null, structuredClone(next))
          if (prepared && typeof prepared.then === 'function') {
            try { prepared.then(() => {}, () => {}) } catch {}
            storageError('ASYNC_STORE_COMMIT_PREPARATION')
          }
        }
        const hadLegacy = !db.info(name) && Boolean(readLegacyRow())
        db.put(name, bytes, witness ? {} : { revision: next.revision })
        if (hadLegacy) db.remove(legacyName)
        cache = null
        const committed = structuredClone(next)
        if (finalize) {
          const finalized = finalize(structuredClone(committed))
          if (finalized && typeof finalized.then === 'function') {
            try { finalized.then(() => {}, () => {}) } catch {}
            storageError('ASYNC_STORE_COMMIT_FINALIZATION')
          }
        }
        return committed
      })
    },
    restoreCommitted(state) {
      if (readOnly) storageError('READ_ONLY_TRANSACTION_STORE')
      options.validator(state)
      const bytes = Buffer.from(JSON.stringify(options.codec ? options.codec.encode(state) : state) + '\n')

      db.transaction(() => {
        const hadLegacy = !db.info(name) && Boolean(readLegacyRow())
        db.put(name, bytes)
        if (hadLegacy) db.remove(legacyName)
      })
      cache = null
    }
  }
  return view
}
