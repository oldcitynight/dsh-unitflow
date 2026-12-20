// SPDX-License-Identifier: GPL-3.0-only
import { unitSnapshotCodec, unitWitnessCodec } from 'unitflow-core/engine/unit-storage.mjs'
import { openNoFollow, syncDirectory as sync, atomicRename, ordinaryPath, resolveDiskCanonicalCase } from './platform/fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { digest, copy, GraphError } from 'unitflow-core/graph'
import {
  acquireBlobsTxLease,
  acquireFileLease,
  assertBlobsTxEpochClean,
  assertNoOtherSameThreadBlobsTx,
  beginBlobsTxEpoch,
  blobsTxOwnerKeys,
  drainPendingFileLease,
  expandDarwinVerifiedPathSpellings,
  FileGraphStore,
  findSameThreadBlobsTxOwner,
  finishBlobsTxEpoch,
  hasLiveBlobsTxWriter,
  legacyWitnessDirectoryBindings,
  markBlobsTxEpochRollbackFailed,
  readBlobsTxEpoch,
  registerSameThreadBlobsTxOwner,
  rollbackStrandedBeginEpoch,
  sameBlobsTxEpoch,
  unregisterSameThreadBlobsTxOwner,
  windowsRootDirSpellingPairs,
  witnessDirectoryBinding,
} from './platform/store.mjs'
import { storePathKey } from './workflow-io.mjs'

const fail = (code, presence) => { const error = new GraphError(code); error.presence = presence; throw error }
const RETRYABLE_WITNESS_BUSY = new Set(['CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL', 'DIRECT_EXECUTION_LEASE_HELD'])
const SQLITE_CONTENT_CORRUPTION_CODES = new Set([
  'WORKFLOW_STORAGE_CONTENT_CHANGED',
  'WORKFLOW_STORAGE_CONTENT_MISSING',
  'WORKFLOW_STORAGE_PIN_CONTENT_CHANGED',
])
const NON_CORRUPTION_GRAPH_ERRORS = new Set([
  'STORE_CHANGED_DURING_READ',
  'STORE_DIRECTORY_IDENTITY_CHANGED',
  'STORE_SYMLINK_OR_NOT_DIRECTORY',
  'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
  'CAS_LOCK_UNAVAILABLE',
  'LOCK_OWNERSHIP_CHANGED',
  'GRAPH_WITNESS_CONFLICT',
  'GRAPH_RECOVERY_UNSAFE_TARGET',
  'GRAPH_RECOVERY_REQUIRED',
  'GRAPH_RECOVERY_WITNESS_CHANGED',
  'READ_ONLY_TRANSACTION_STORE',
  'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
  'WORKFLOW_STORAGE_BUSY',
  'WORKFLOW_STORAGE_CLOSED',
  'WORKFLOW_STORAGE_READ_ONLY',
  'WORKFLOW_STORAGE_UNSAFE_FILE',
  'WORKFLOW_STORAGE_FORMAT_CONFLICT',
  'WORKFLOW_STORAGE_IDENTITY_CHANGED',
  'WORKFLOW_STORAGE_DIRECTORY_CHANGED',
  'WORKFLOW_STORAGE_UNSAFE_PIN',
])
function isDeterministicDocumentCorruptionError(error) {
  if (!error || typeof error !== 'object') return false
  if (error instanceof SyntaxError) return true
  if (Number.isInteger(error.errcode)) return false
  if (typeof error.errno === 'number' || typeof error.syscall === 'string') return false
  const code = typeof error.code === 'string' ? error.code : null
  if (code) {
    if (NON_CORRUPTION_GRAPH_ERRORS.has(code)) return false
    if (SQLITE_CONTENT_CORRUPTION_CODES.has(code)) return true
    if (code === 'INVALID_STORE_FILE') return true
    if (code === 'ERR_SQLITE_ERROR' || code.startsWith('ERR_')) return false
    if (code.startsWith('WORKFLOW_STORAGE_')) return false
    if (!(error instanceof GraphError) && /^E[A-Z][A-Z0-9]*$/.test(code)) return false
  }
  if (error instanceof GraphError) return true
  if (error.deterministicDocumentCorruption === true) return true
  return false
}
const WITNESS_FINALIZE_WAIT_MS = 5000
const SHA256_HEX = /^[a-f0-9]{64}$/
export const GRAPH_COMMIT_RECORD = 'plugin:dsh-dynamic-context/graphs-committed-v1'
const seal = value => ({ ...value, checksum: digest(value) })
const isInspectionResult = value =>
  Boolean(value && typeof value === 'object' && value.presence && typeof value.presence.state === 'string')

export function graphWitnessBinding(projectRoot, directory, fileName, platform = process.platform) {
  const normalizedRoot = platform === 'win32' || platform === 'darwin' ? storePathKey(projectRoot, platform) : projectRoot
  const normalizedDirectory = platform === 'win32' || platform === 'darwin' ? storePathKey(directory, platform) : directory
  return digest({ projectRoot: normalizedRoot, directory: normalizedDirectory, file: fileName })
}

export function legacyGraphWitnessBinding(projectRoot, directory, fileName) {
  return digest({ projectRoot, directory, file: fileName })
}

function isVerifiedUnitFlowGraph(value) {
  if (
    !value
    || typeof value !== 'object'
    || Array.isArray(value)
    || value.schema !== 1
    || !Number.isSafeInteger(value.revision)
    || value.revision < 1
    || !value.graph || typeof value.graph !== 'object' || Array.isArray(value.graph)
    || !value.graph.state || typeof value.graph.state !== 'object' || Array.isArray(value.graph.state)
    || !Array.isArray(value.graph.events)
    || typeof value.graph.checksum !== 'string' || !SHA256_HEX.test(value.graph.checksum)
    || !value.contexts || typeof value.contexts !== 'object' || Array.isArray(value.contexts)
    || typeof value.contexts.version !== 'string' || !SHA256_HEX.test(value.contexts.version)
    || !Array.isArray(value.reports)
    || typeof value.checksum !== 'string'
    || !SHA256_HEX.test(value.checksum)
  ) {
    return false
  }
  const { checksum, ...body } = value
  return digest(body) === checksum
}

export function documentChecksum(value) {
  if (!value || typeof value !== 'object') return null
  if (isVerifiedUnitFlowGraph(value)) return value.checksum
  return digest(value)
}

/** The extension's independent commit witness survives loss of its graph file.
 * The base supplies the same generic CAS store for both durable documents.
 * A PREPARED receipt is uncertainty, never proof that no graph existed.
 */
export class TrackedGraphStore {
  #verifiedWitnessState = null
  #witnessFactory = null
  #witnessOptions = null
  #witnessRootDir = null
  #pathApi = path
  #platform = process.platform
  #baseName = null
  #legacyBindings = new Set()
  #legacyWitnessDirs = []
  #legacyWitnessByDir = new Map()

  constructor(options, factory = config => new FileGraphStore(config)) {
    const rawCodec = options.codec === undefined ? unitSnapshotCodec : options.codec
    const witnessCodec = rawCodec
      ? (rawCodec === unitSnapshotCodec
        ? unitWitnessCodec
        : {
            encode(value) { return value?.committed ? { ...value, committed: rawCodec.encode(value.committed) } : value },
            decode(value) { return value?.committed ? { ...value, committed: rawCodec.decode(value.committed) } : value },
          })
      : null
    this.codec = rawCodec ?? null
    this.raw = factory({ ...options, isWitness: false, codec: rawCodec ?? undefined, reuseValidatedReads: true })
    this.readOnly = Boolean(options.readOnly || this.raw?.readOnly)
    for (const key of ['file', 'directory', 'projectRoot']) this[key] = this.raw[key]
    this.validate = options.validator; this.checkUpdate = options.updateValidator
    const platform = options.platform ?? process.platform
    const useWin32Path = platform === 'win32' && typeof this.projectRoot === 'string' && !this.projectRoot.startsWith('/')
    const pathApi = useWin32Path ? path.win32 : path
    const baseName = pathApi.basename(this.file)
    this.#platform = platform
    this.#pathApi = pathApi
    this.#baseName = baseName
    this.binding = graphWitnessBinding(this.projectRoot, this.directory, baseName, platform)
    this.#witnessRootDir = pathApi.join(this.projectRoot, '.dsh', 'workflow-witnesses-v1')
    const rawLegacyBinding = legacyGraphWitnessBinding(this.projectRoot, this.directory, baseName)
    this.#refreshLegacyBindingCandidates(options.legacyBindings)
    this.legacyBinding = rawLegacyBinding !== this.binding
      ? rawLegacyBinding
      : ([...this.#legacyBindings][0] ?? null)
    this.#witnessFactory = factory
    const witnessOptions = {
      projectRoot: this.projectRoot,
      directory: pathApi.join(this.#witnessRootDir, this.binding),
      fileName: 'witness.json',
      isWitness: true,
      sqliteBacked: Boolean(this.raw.db),
      readOnly: this.readOnly,
      ledgerFileName: baseName,
      codec: witnessCodec ?? undefined,
      reuseValidatedReads: true,
      validator: value => {
        const validBinding = value?.binding === this.binding
          || this.#legacyBindings.has(value?.binding)
        if (!value || !Number.isSafeInteger(value.revision) || value.revision < 1 || !validBinding
            || !['PREPARED', 'COMMITTED'].includes(value.phase)) fail('GRAPH_WITNESS_INVALID')
        if (value.digestVersion !== undefined && value.digestVersion !== 2) fail('GRAPH_WITNESS_INVALID')
        const { checksum, ...body } = value
        if (checksum !== digest(body) || !SHA256_HEX.test(value.candidateChecksum)) fail('GRAPH_WITNESS_INVALID')
        if (value.committed && value.committed !== this.#verifiedWitnessState) this.validate(value.committed)
        if (value.phase === 'COMMITTED') {
          if (!value.committed) fail('GRAPH_WITNESS_INVALID')
          if (value.digestVersion === 2) {
            if (this.#v2Checksum(value.committed) !== value.candidateChecksum) fail('GRAPH_WITNESS_INVALID')
          } else {
            const matchesV2 = this.#v2Checksum(value.committed) === value.candidateChecksum
              || documentChecksum(value.committed) === value.candidateChecksum
            const matchesLegacyV1 = typeof value.committed.checksum === 'string'
              && SHA256_HEX.test(value.committed.checksum)
              && value.committed.checksum === value.candidateChecksum
            if (!matchesV2 && !matchesLegacyV1) fail('GRAPH_WITNESS_INVALID')
          }
        }
      },
      updateValidator: (before, after) => {
        if (after.revision !== (before?.revision ?? 0) + 1) fail('GRAPH_WITNESS_REVISION')
      },
    }
    this.#witnessOptions = witnessOptions
    if (this.readOnly && !this.raw.db) {
      let boundWitness = null
      const tryBindReadOnlyWitness = () => {
        if (boundWitness) return boundWitness
        const witnessDirStat = fs.lstatSync(witnessOptions.directory, { throwIfNoEntry: false })
        if (!witnessDirStat) return null
        boundWitness = factory(witnessOptions)
        return boundWitness
      }
      try {
        boundWitness = tryBindReadOnlyWitness()
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err
        boundWitness = null
      }
      this.witness = boundWitness ?? {
        readOnly: true,
        projectRoot: witnessOptions.projectRoot,
        directory: witnessOptions.directory,
        file: pathApi.join(witnessOptions.directory, witnessOptions.fileName),
        read() {
          const store = tryBindReadOnlyWitness()
          return store ? store.read() : null
        },
        compareAndSwap() { fail('READ_ONLY_TRANSACTION_STORE') },
        compareAndSwapPrepared() { fail('READ_ONLY_TRANSACTION_STORE') },
      }
    } else {
      this.witness = factory(witnessOptions)
      let epochClean = true
      if (!this.raw.db) {
        try {
          epochClean = readBlobsTxEpoch(this.directory).seq % 2 === 0
        } catch {
          epochClean = false
        }
      }
      if (epochClean) this.#ensureWitnessScopeFile()
    }
  }
  #isSameThreadLedgerCommit() {
    if (this.raw.db) return false
    const ownerKeys = blobsTxOwnerKeys(this.directory, this.#platform)
    const selfOwner = this.raw.leaseOwner ?? this
    const activeSameThread = findSameThreadBlobsTxOwner(ownerKeys)
    return Boolean(activeSameThread && activeSameThread.owner === selfOwner && activeSameThread.kind === 'ledger-commit')
  }
  #drainPendingFilesLeases() {
    if (this.readOnly || this.raw.readOnly || this.raw.db || this.#isSameThreadLedgerCommit()) return
    if (this.raw.lock) drainPendingFileLease(this.raw.lock)
    drainPendingFileLease(path.join(this.directory, '.blobs-tx.lock'))
    if (this.witness?.lock) drainPendingFileLease(this.witness.lock)
  }
  #assertFilesBlobsTxEpochClean() {
    if (this.raw.db) return
    const ownerKeys = blobsTxOwnerKeys(this.directory, this.#platform)
    const selfOwner = this.raw.leaseOwner ?? this
    const checkSameThreadOwner = () => {
      const activeSameThread = findSameThreadBlobsTxOwner(ownerKeys)
      if (!activeSameThread) return 'none'
      if (activeSameThread.owner === selfOwner && activeSameThread.kind === 'ledger-commit') {
        return 'reentrant'
      }
      const current = readBlobsTxEpoch(this.directory)
      if (current.seq % 2 !== 0 && current.state === 'rollback_failed') {
        throw Object.assign(
          new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: rollback_failed blobs-tx epoch ${current.seq}`),
          { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
        )
      }
      fail('WORKFLOW_STORAGE_BUSY')
    }
    if (checkSameThreadOwner() === 'reentrant') return
    let epoch = readBlobsTxEpoch(this.directory)
    if (epoch.seq % 2 === 0) return
    const MAX_LIVE_WRITER_WAITS = 6
    let waitBuf = null
    for (let attempt = 0; attempt < MAX_LIVE_WRITER_WAITS; attempt++) {
      if (attempt > 0) {
        if (checkSameThreadOwner() === 'reentrant') return
        epoch = readBlobsTxEpoch(this.directory)
        if (epoch.seq % 2 === 0) return
      }
      if (epoch.state === 'rollback_failed') {
        throw Object.assign(
          new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd blobs-tx epoch ${epoch.seq}`),
          { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
        )
      }
      if (!hasLiveBlobsTxWriter(this.directory)) {
        // Guard against TOCTOU where the live writer finished committing and released
        // `.blobs-tx.lock.owner` right between our `readBlobsTxEpoch` and liveness check.
        const recheck = readBlobsTxEpoch(this.directory)
        if (recheck.seq % 2 === 0) return
        if (recheck.state === 'rollback_failed') {
          throw Object.assign(
            new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd blobs-tx epoch ${recheck.seq}`),
            { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
          )
        }
        if (!sameBlobsTxEpoch(epoch, recheck)) {
          epoch = recheck
          continue
        }
        if (!hasLiveBlobsTxWriter(this.directory)) {
          throw Object.assign(
            new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd blobs-tx epoch ${recheck.seq}`),
            { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
          )
        }
      }
      if (attempt + 1 < MAX_LIVE_WRITER_WAITS) {
        waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
        Atomics.wait(waitBuf, 0, 0, Math.min(25, 2 * (attempt + 1)))
      }
    }
    fail('WORKFLOW_STORAGE_BUSY')
  }
  #ensureWitnessScopeFile(targetDir = this.witness.directory) {
    if (this.raw.db || !(this.witness instanceof FileGraphStore) || this.raw.readOnly || this.witness.readOnly) return
    const witnessDir = targetDir ?? this.witness.directory
    const dirStat = fs.lstatSync(witnessDir, { throwIfNoEntry: false })
    if (!dirStat || dirStat.isSymbolicLink() || !dirStat.isDirectory()) return
    const scopePath = this.#pathApi.join(witnessDir, 'scope.json')
    const payload = JSON.stringify({
      version: 1,
      directoryBinding: witnessDirectoryBinding(this.directory, this.#platform),
      legacyDirectoryBindings: legacyWitnessDirectoryBindings(this.directory, this.#platform),
    }) + '\n'
    const existing = fs.lstatSync(scopePath, { throwIfNoEntry: false })
    if (existing) {
      if (existing.isSymbolicLink() || !existing.isFile()) fail('GRAPH_WITNESS_INVALID')
      try {
        if (fs.readFileSync(scopePath, 'utf8') === payload) return
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err
      }
    }
    const tmp = this.#pathApi.join(witnessDir, `.scope.json.tmp-${process.pid}-${randomUUID()}`)
    let fd = openNoFollow(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
    let renamed = false
    try {
      try {
        fs.writeFileSync(fd, payload)
        fs.fsyncSync(fd)
      } finally {
        const cur = fd
        fd = undefined
        fs.closeSync(cur)
      }
      atomicRename(tmp, scopePath)
      renamed = true
      sync(witnessDir)
    } finally {
      if (fd !== undefined) {
        try { fs.closeSync(fd) } catch {}
      }
      if (!renamed) {
        try { fs.unlinkSync(tmp) } catch {}
      }
    }
  }
  #backfillWitnessScopeOnInspect(witness) {
    if (
      this.raw.db
      || !(this.witness instanceof FileGraphStore)
      || this.raw.readOnly
      || this.witness.readOnly
      || !witness
      || witness.phase !== 'COMMITTED'
    ) {
      return
    }
    const targetDir = witness.binding === this.binding
      ? this.witness.directory
      : this.#pathApi.join(this.#witnessRootDir, witness.binding)
    try {
      this.#ensureWitnessScopeFile(targetDir)
    } catch (err) {
      if (!['EACCES', 'EPERM', 'EROFS'].includes(err?.code)) throw err
    }
  }
  #cleanupUnpublishedInitialPreparedWitness(prepared) {
    if (
      this.raw.db
      || !(this.witness instanceof FileGraphStore)
      || !prepared
      || prepared.revision !== 1
      || prepared.phase !== 'PREPARED'
      || prepared.committed !== null
    ) {
      return
    }
    const lease = acquireFileLease(this.witness.lock, {
      busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
      invalid: 'LOCK_OWNERSHIP_CHANGED',
      unavailable: 'CAS_LOCK_UNAVAILABLE',
    })
    try {
      this.witness.checkDirectory()
      const current = this.witness.read()
      if (
        !current
        || current.revision !== 1
        || current.phase !== 'PREPARED'
        || current.committed !== null
        || current.checksum !== prepared.checksum
        || current.binding !== this.binding
      ) {
        return
      }
      lease.check()
      try {
        fs.unlinkSync(this.witness.file)
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err
      }
      const scopePath = this.#pathApi.join(this.witness.directory, 'scope.json')
      try {
        const st = fs.lstatSync(scopePath, { throwIfNoEntry: false })
        if (st && !st.isSymbolicLink() && st.isFile()) fs.unlinkSync(scopePath)
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err
      }
      sync(this.witness.directory)
    } finally {
      lease.release()
    }
  }
  #restoreUnpublishedUpdatePreparedWitness(beforeWitness, prepared) {
    if (
      this.raw.db
      || !(this.witness instanceof FileGraphStore)
      || !beforeWitness
      || beforeWitness.phase !== 'COMMITTED'
      || !beforeWitness.committed
      || !prepared
      || prepared.phase !== 'PREPARED'
    ) {
      return
    }
    const lease = acquireFileLease(this.witness.lock, {
      busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
      invalid: 'LOCK_OWNERSHIP_CHANGED',
      unavailable: 'CAS_LOCK_UNAVAILABLE',
    })
    try {
      this.witness.checkDirectory()
      const current = this.witness.read()
      if (
        !current
        || current.revision !== prepared.revision
        || current.phase !== 'PREPARED'
        || current.checksum !== prepared.checksum
        || current.binding !== this.binding
      ) {
        return
      }
      // If `beforeWitness` was an unmigrated legacy witness and `prepared` is the
      // initial canonical rev-1 migration entry, remove the unpublished canonical
      // witness so the untouched legacy COMMITTED witness remains authoritative.
      if (beforeWitness.binding !== this.binding && prepared.revision === 1) {
        lease.check()
        try {
          fs.unlinkSync(this.witness.file)
        } catch (err) {
          if (err?.code !== 'ENOENT') throw err
        }
        const scopePath = this.#pathApi.join(this.witness.directory, 'scope.json')
        try {
          const st = fs.lstatSync(scopePath, { throwIfNoEntry: false })
          if (st && !st.isSymbolicLink() && st.isFile()) fs.unlinkSync(scopePath)
        } catch (err) {
          if (err?.code !== 'ENOENT') throw err
        }
        sync(this.witness.directory)
        return
      }
      const restored = copy(beforeWitness)
      const encoded = this.witness.codec ? this.witness.codec.encode(restored) : restored
      const content = JSON.stringify(encoded) + '\n'
      const tmp = this.#pathApi.join(this.witness.directory, '.transaction-graph-' + randomUUID() + '.tmp')
      let fd = openNoFollow(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
      let renamed = false
      try {
        try {
          fs.writeFileSync(fd, content)
          fs.fsyncSync(fd)
        } finally {
          const cur = fd
          fd = undefined
          fs.closeSync(cur)
        }
        this.witness.checkDirectory()
        lease.check()
        atomicRename(tmp, this.witness.file)
        renamed = true
        sync(this.witness.directory)
      } finally {
        if (fd !== undefined) {
          try { fs.closeSync(fd) } catch {}
        }
        if (!renamed) {
          try { fs.unlinkSync(tmp) } catch {}
        }
      }
    } finally {
      lease.release()
    }
  }
  #refreshLegacyBindingCandidates(explicitLegacyBindings = null) {
    const addCandidate = candidate => {
      if (typeof candidate !== 'string' || !candidate || candidate === this.binding) return
      if (this.#legacyBindings.has(candidate)) return
      this.#legacyBindings.add(candidate)
      this.#legacyWitnessDirs.push({
        binding: candidate,
        dir: this.#pathApi.join(this.#witnessRootDir, candidate),
      })
    }
    addCandidate(legacyGraphWitnessBinding(this.projectRoot, this.directory, this.#baseName))
    if (Array.isArray(explicitLegacyBindings)) {
      for (const b of explicitLegacyBindings) addCandidate(b)
    }
    if (this.#platform === 'win32') {
      for (const [r, d] of windowsRootDirSpellingPairs(this.projectRoot, this.directory, 'win32')) {
        addCandidate(legacyGraphWitnessBinding(r, d, this.#baseName))
      }
    } else if (this.#platform === 'darwin') {
      const rootSpellings = expandDarwinVerifiedPathSpellings(this.projectRoot)
      const dirSpellings = expandDarwinVerifiedPathSpellings(this.directory)
      for (const r of rootSpellings) {
        for (const d of dirSpellings) {
          addCandidate(legacyGraphWitnessBinding(r, d, this.#baseName))
        }
      }
    }
  }
  #readLegacyWitnessCandidates() {
    if (this.raw.db) return []
    let presentEntries = null
    if (this.raw instanceof FileGraphStore) {
      try {
        const rawEntries = fs.readdirSync(this.#witnessRootDir)
        const primaryLower = this.binding.toLowerCase()
        const otherEntries = rawEntries.filter(name =>
          this.#platform === 'win32'
            ? name.toLowerCase() !== primaryLower
            : name !== this.binding,
        )
        if (otherEntries.length === 0) return []
        presentEntries = this.#platform === 'win32'
          ? new Set(otherEntries.map(name => name.toLowerCase()))
          : new Set(otherEntries)
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return []
        // Unexpected error (e.g. EACCES): fall back to direct candidate probes so errors propagate identically.
        presentEntries = null
      }
    }
    if (this.#platform === 'win32' || this.#platform === 'darwin') {
      this.#refreshLegacyBindingCandidates()
    }
    if (!this.#legacyWitnessDirs.length) return []
    const probeOrder = presentEntries !== null
      ? this.#legacyWitnessDirs.filter(({ binding }) =>
          presentEntries.has(this.#platform === 'win32' ? binding.toLowerCase() : binding),
        )
      : [...this.#legacyWitnessDirs]
    if (!probeOrder.length) return []
    const candidates = []
    for (const { dir } of probeOrder) {
      if (this.raw instanceof FileGraphStore) {
        const witnessFile = this.#pathApi.join(dir, 'witness.json')
        if (!fs.lstatSync(witnessFile, { throwIfNoEntry: false })) continue
        let store = this.#legacyWitnessByDir.get(dir)
        if (!store) {
          store = this.#witnessFactory({
            ...this.#witnessOptions,
            directory: dir,
            readOnly: true,
          })
          this.#legacyWitnessByDir.set(dir, store)
        }
        const value = store.read()
        if (value) candidates.push(value)
        continue
      }
      let store = this.#legacyWitnessByDir.get(dir)
      if (store === undefined) {
        try {
          store = this.#witnessFactory({
            ...this.#witnessOptions,
            directory: dir,
            readOnly: true,
          })
        } catch (err) {
          if (err?.code !== 'ENOENT' && !isDeterministicDocumentCorruptionError(err)) throw err
          store = null
        }
        this.#legacyWitnessByDir.set(dir, store)
      }
      if (!store) continue
      const value = store.read()
      if (value) candidates.push(value)
    }
    return candidates
  }
  #selectAuthoritativeWitness(candidates) {
    if (candidates.length === 0) return null
    if (candidates.length === 1) return candidates[0]
    // Order-independent conflict detection & selection across BOTH primary and
    // legacy witnesses:
    // 1. Find the maximum committed graph revision across ALL valid witnesses.
    // 2. Collect ALL valid witnesses targeting that maximum graph revision.
    // 3. Compare the Set of distinct semantic snapshot digests across ALL of them:
    //    if > 1 distinct snapshot digest exists at maxGraphRev, ALWAYS report
    //    GRAPH_WITNESS_CONFLICT regardless of scan order.
    const graphRevOf = w => (Number.isSafeInteger(w.committed?.revision) ? w.committed.revision : 0)
    let maxGraphRev = 0
    for (const w of candidates) {
      const r = graphRevOf(w)
      if (r > maxGraphRev) maxGraphRev = r
    }
    const atMaxRev = candidates.filter(w => graphRevOf(w) === maxGraphRev)
    const distinctDigests = new Set()
    for (const w of atMaxRev) {
      distinctDigests.add(w.committed ? this.#v2Checksum(w.committed) : w.candidateChecksum)
    }
    if (distinctDigests.size > 1) {
      const err = new GraphError('GRAPH_WITNESS_CONFLICT')
      err.previouslyCommitted = atMaxRev.some(w => Boolean(w.committed))
      throw err
    }
    // All witnesses at maxGraphRev agree on the exact same snapshot digest.
    // Prefer canonical primary binding at equal maxGraphRev, then witnessRev DESC,
    // COMMITTED over PREPARED, and binding ASC.
    const sorted = [...atMaxRev].sort((a, b) => {
      const primaryDiff = (b.binding === this.binding ? 1 : 0) - (a.binding === this.binding ? 1 : 0)
      if (primaryDiff !== 0) return primaryDiff
      const revDiff = (Number.isSafeInteger(b.revision) ? b.revision : 0)
        - (Number.isSafeInteger(a.revision) ? a.revision : 0)
      if (revDiff !== 0) return revDiff
      const phaseDiff = (b.phase === 'COMMITTED' ? 1 : 0) - (a.phase === 'COMMITTED' ? 1 : 0)
      if (phaseDiff !== 0) return phaseDiff
      return String(a.binding ?? '').localeCompare(String(b.binding ?? ''))
    })
    const best = sorted[0]
    if (best.phase === 'PREPARED') {
      const distinctPreparedCandidates = new Set(
        atMaxRev.filter(w => w.phase === 'PREPARED').map(w => w.candidateChecksum),
      )
      if (distinctPreparedCandidates.size > 1) {
        const err = new GraphError('GRAPH_WITNESS_CONFLICT')
        err.previouslyCommitted = atMaxRev.some(w => Boolean(w.committed))
        throw err
      }
    }
    return best
  }
  #cleanupLegacyWitnesses(canonicalCommittedRev = null) {
    if (this.readOnly || this.raw.readOnly || this.witness.readOnly) return
    if (this.raw.db || !this.#legacyWitnessDirs.length) return
    for (const { dir } of this.#legacyWitnessDirs) {
      const store = this.#legacyWitnessByDir.get(dir)
      if (Number.isSafeInteger(canonicalCommittedRev)) {
        try {
          let checkStore = store
          if (!checkStore && fs.lstatSync(this.#pathApi.join(dir, 'witness.json'), { throwIfNoEntry: false })) {
            checkStore = this.#witnessFactory({ ...this.#witnessOptions, directory: dir, readOnly: true })
          }
          const existingLegacy = checkStore?.read?.()
          const legacyRev = existingLegacy?.committed?.revision
          if (Number.isSafeInteger(legacyRev) && legacyRev > canonicalCommittedRev) {
            continue
          }
        } catch {}
      }
      if (store && typeof store.remove === 'function') {
        try { store.remove() } catch {}
      }
      try {
        const st = fs.lstatSync(dir, { throwIfNoEntry: false })
        if (!st || st.isSymbolicLink() || !st.isDirectory()) continue
        for (const name of fs.readdirSync(dir)) {
          if (
            name === 'witness.json'
            || name === 'scope.json'
            || name.startsWith('.scope.json.tmp-')
            || name.startsWith('.transaction-graph.lock')
            || /^\.transaction-graph-.*\.tmp$/.test(name)
          ) {
            const target = this.#pathApi.join(dir, name)
            const entryStat = fs.lstatSync(target, { throwIfNoEntry: false })
            if (entryStat && !entryStat.isSymbolicLink() && entryStat.isFile()) {
              try { fs.unlinkSync(target) } catch (err) { if (err?.code !== 'ENOENT') throw err }
            }
          }
        }
        try { fs.rmdirSync(dir) } catch (err) { if (!['ENOENT', 'ENOTEMPTY'].includes(err?.code)) throw err }
        try { sync(this.#pathApi.dirname(dir)) } catch {}
      } catch {}
    }
    this.#legacyWitnessByDir.clear()
  }
  #isDowngradeWitness(witness, state) {
    if (!witness?.committed || !state) return false
    const committedRev = witness.committed.revision
    const liveRev = state.revision
    return Number.isSafeInteger(committedRev) && Number.isSafeInteger(liveRev) && committedRev < liveRev
  }
  #isStaleLegacyWitness(witness, state) {
    if (!witness || witness.binding === this.binding) return false
    if (!state || !Number.isSafeInteger(state.revision)) return false
    const committedRev = witness.committed?.revision
    if (Number.isSafeInteger(committedRev) && committedRev < state.revision) return true
    if (Number.isSafeInteger(witness.revision) && witness.revision < state.revision) return true
    return false
  }
  #readActiveWitness() {
    const primary = this.witness.read()
    if (this.raw.db) return primary
    const legacyCandidates = this.#readLegacyWitnessCandidates()
    if (legacyCandidates.length === 0) return primary
    const all = primary ? [primary, ...legacyCandidates] : legacyCandidates
    return this.#selectAuthoritativeWitness(all)
  }
  #v2Checksum(value) {
    if (!value || typeof value !== 'object') return null
    return digest(value)
  }
  #matchesPreparedCandidate(witness, state) {
    if (!state || typeof state !== 'object') return false
    if (witness.digestVersion === 2) {
      return this.#v2Checksum(state) === witness.candidateChecksum
    }
    if (this.#v2Checksum(state) === witness.candidateChecksum) return true
    return isVerifiedUnitFlowGraph(state) && state.checksum === witness.candidateChecksum
  }
  writeWitness(previous, phase, committed, candidateChecksum) {
    if (this.readOnly) fail('READ_ONLY_TRANSACTION_STORE')
    return this.#recordWitness(previous, phase, committed, candidateChecksum, false)
  }
  #recordWitness(previous, phase, committed, candidateChecksum, alreadyValidated, { onRenamed } = {}) {
    if (this.readOnly) fail('READ_ONLY_TRANSACTION_STORE')
    const snapshot = committed ? copy(committed) : null
    // This exemption applies only to this exact object inside the synchronous
    // CAS. Witnesses loaded from disk still go through the normal verifier.
    if (alreadyValidated) this.#verifiedWitnessState = snapshot
    try {
      const fromSeparateLegacy = Boolean(
        previous
        && !this.raw.db
        && this.#legacyBindings.has(previous.binding),
      )
      const existingCanonical = fromSeparateLegacy ? this.witness.read() : null
      const expected = fromSeparateLegacy
        ? (existingCanonical?.revision ?? 0)
        : (previous?.revision ?? 0)
      this.#ensureWitnessScopeFile()
      const buildWitness = () => seal({
        revision: expected + 1,
        binding: this.binding,
        phase,
        digestVersion: 2,
        committed: snapshot,
        candidateChecksum,
      })
      const recorded = typeof onRenamed === 'function'
        ? this.witness.compareAndSwap(expected, buildWitness, { onRenamed })
        : this.witness.compareAndSwap(expected, buildWitness)
      if (phase === 'COMMITTED' && recorded?.binding === this.binding) {
        this.#cleanupLegacyWitnesses(recorded.committed?.revision ?? null)
      }
      return recorded
    } finally { this.#verifiedWitnessState = null }
  }
  #finalizeCommittedWitness(prepared, committed, alreadyValidated, { allowPreparedSuccessor = false } = {}) {
    const committedChecksum = this.#v2Checksum(committed)
    const migratingLegacyPrepared = Boolean(
      !this.raw.db
      && this.#legacyBindings.has(prepared.binding),
    )
    const isReconciled = current => {
      if (!current || !current.committed) return false
      const currentChecksum = this.#v2Checksum(current.committed)
      if (
        current.phase === 'COMMITTED'
        && (
          current.revision === prepared.revision + 1
          || (migratingLegacyPrepared && current.binding === this.binding && current.revision >= 1)
        )
        && current.candidateChecksum === committedChecksum
        && currentChecksum === committedChecksum
        && current.committed.revision === committed.revision
      ) {
        return true
      }
      if (
        current.phase === 'COMMITTED'
        && (current.revision > prepared.revision + 1 || (migratingLegacyPrepared && current.binding === this.binding))
        && Number.isSafeInteger(current.committed.revision)
        && Number.isSafeInteger(committed.revision)
        && current.committed.revision > committed.revision
      ) {
        return true
      }
      if (
        allowPreparedSuccessor
        && current.phase === 'PREPARED'
        && current.revision > prepared.revision + 1
        && Number.isSafeInteger(current.committed.revision)
        && Number.isSafeInteger(committed.revision)
        && (
          current.committed.revision > committed.revision
          || (current.committed.revision === committed.revision && currentChecksum === committedChecksum)
        )
      ) {
        return true
      }
      return false
    }
    const safeReadWitness = () => {
      try {
        return this.#readActiveWitness()
      } catch (readError) {
        if (readError?.code === 'STORE_CHANGED_DURING_READ') return null
        throw readError
      }
    }
    const finishReconciled = current => {
      if (current?.binding === this.binding && current?.phase === 'COMMITTED') {
        this.#cleanupLegacyWitnesses(current.committed?.revision ?? null)
      }
      return current
    }
    const deadline = Date.now() + WITNESS_FINALIZE_WAIT_MS
    let waitBuf = null
    for (let attempt = 0; ; attempt++) {
      if (attempt > 0) {
        const current = safeReadWitness()
        if (isReconciled(current)) return finishReconciled(current)
      }
      try {
        return this.#recordWitness(prepared, 'COMMITTED', committed, committedChecksum, alreadyValidated)
      } catch (error) {
        if (error?.code === 'CAS_CONFLICT') {
          const current = safeReadWitness()
          if (isReconciled(current)) return finishReconciled(current)
          if (current === null && Date.now() < deadline) {
            waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
            Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
            continue
          }
          throw error
        }
        if (RETRYABLE_WITNESS_BUSY.has(error?.code)) {
          const current = safeReadWitness()
          if (isReconciled(current)) return finishReconciled(current)
          if (Date.now() >= deadline) throw error
          waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
          Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
          continue
        }
        throw error
      }
    }
  }
  #acquireReadLease() {
    if (this.raw.db || this.readOnly || this.raw.readOnly || !this.raw.lock) return null
    const deadline = Date.now() + WITNESS_FINALIZE_WAIT_MS
    let waitBuf = null
    for (let attempt = 0; ; attempt++) {
      try {
        this.raw.checkDirectory?.()
        return acquireFileLease(this.raw.lock, {
          busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
          invalid: 'LOCK_OWNERSHIP_CHANGED',
          unavailable: 'CAS_LOCK_UNAVAILABLE',
        })
      } catch (error) {
        if (error?.code !== 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL') return null
        if (Date.now() >= deadline) return null
        waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
        Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
      }
    }
  }
  inspect(options) {
    this.#drainPendingFilesLeases()
    const reconcilePrepared = this.readOnly ? false : (options?.reconcilePrepared ?? true)
    return this.#inspect({ reconcilePrepared })
  }
  #inspect({ reconcilePrepared = true, backfillScope = true, readState = () => this.raw.read(), locked = false } = {}) {
    this.#assertFilesBlobsTxEpochClean()
    const MAX_INSPECT_ATTEMPTS = 5
    const trackFilesEpoch = !this.raw.db && !this.#isSameThreadLedgerCommit()
    const witnessKey = w => (w ? `${w.revision}:${w.phase}:${w.checksum}` : 'NULL')
    const witnessChanged = priorWitness => {
      try {
        const latest = this.#readActiveWitness()
        return witnessKey(latest) !== witnessKey(priorWitness)
      } catch (error) {
        if (error?.code === 'STORE_CHANGED_DURING_READ') return true
        if (!isDeterministicDocumentCorruptionError(error)) throw error
        return false
      }
    }
    const readObservation = () => {
      const readPair = () => {
        let epochBefore = null
        if (trackFilesEpoch) {
          epochBefore = readBlobsTxEpoch(this.directory)
          if (epochBefore.seq % 2 !== 0 && epochBefore.state === 'rollback_failed') {
            throw Object.assign(
              new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd blobs-tx epoch ${epochBefore.seq}`),
              { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
            )
          }
        }
        let witness, witnessError, state, readError
        try { witness = this.#readActiveWitness() } catch (error) { witnessError = error }
        if (!witnessError) {
          try { state = readState() } catch (error) { readError = error }
        }
        let epochChanged = false
        if (trackFilesEpoch) {
          const epochAfter = readBlobsTxEpoch(this.directory)
          if (epochAfter.seq % 2 !== 0 && epochAfter.state === 'rollback_failed') {
            throw Object.assign(
              new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd blobs-tx epoch ${epochAfter.seq}`),
              { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
            )
          }
          epochChanged = !sameBlobsTxEpoch(epochBefore, epochAfter) || epochBefore.seq % 2 !== 0 || epochAfter.seq % 2 !== 0
        }
        return { witness, witnessError, state, readError, epochChanged }
      }
      const db = this.raw.db
      if (db && !db.inTransaction && typeof db.withReadSnapshot === 'function') {
        return db.withReadSnapshot(readPair)
      }
      return readPair()
    }

    const evaluateObservation = ({ witness, witnessError, state, readError, epochChanged }) => {
      if (witnessError) {
        if (witnessError?.code === 'STORE_CHANGED_DURING_READ') return { retry: true, reason: 'witness' }
        if (witnessError?.code === 'GRAPH_WITNESS_CONFLICT') {
          if (epochChanged) return { retry: true, reason: 'epoch' }
          return {
            result: {
              presence: {
                state: 'GRAPH_WITNESS_CONFLICT',
                previouslyCommitted: Boolean(witnessError.previouslyCommitted ?? true),
                code: 'GRAPH_WITNESS_CONFLICT',
              },
            },
          }
        }
        if (!isDeterministicDocumentCorruptionError(witnessError)) throw witnessError
        if (epochChanged) return { retry: true, reason: 'epoch' }
        return { result: { presence: { state: 'WITNESS_INVALID', previouslyCommitted: null, code: witnessError.code ?? witnessError.name } } }
      }
      const prior = Boolean(witness?.committed)
      if (readError) {
        if (readError?.code === 'STORE_CHANGED_DURING_READ') return { retry: true, reason: 'witness' }
        if (!isDeterministicDocumentCorruptionError(readError)) throw readError
        if (witnessChanged(witness)) return { retry: true, reason: 'witness' }
        if (epochChanged) return { retry: true, reason: 'epoch' }
        let kind = prior ? 'INVALID_AFTER_COMMIT' : 'UNVERIFIED_GRAPH_DATA'
        // This observation classifies damage only; it never authorizes a commit.
        try {
          const fd = openNoFollow(this.file, fs.constants.O_RDONLY)
          let raw
          try {
            raw = JSON.parse(fs.readFileSync(fd, 'utf8'))
          } finally {
            fs.closeSync(fd)
          }
          if (raw && typeof raw === 'object') {
            if (prior && !raw.graph && raw.contexts) kind = 'TASK_GRAPH_LOST'
            if (prior && raw.graph && !raw.contexts) kind = 'CONTEXT_GRAPH_LOST'
          }
        } catch (inspectErr) {
          if (
            inspectErr?.code !== 'ENOENT'
            && !(inspectErr instanceof SyntaxError)
            && !isDeterministicDocumentCorruptionError(inspectErr)
          ) {
            throw inspectErr
          }
        }
        return { result: { witness, presence: { state: kind, previouslyCommitted: prior, code: readError.code ?? readError.name } } }
      }
      if (!witness) {
        if (state && witnessChanged(witness)) return { retry: true, reason: 'witness' }
        if (epochChanged) return { retry: true, reason: 'epoch' }
        return { result: { state, presence: { state: state ? 'COMMIT_WITNESS_MISSING' : 'NEVER_CREATED', previouslyCommitted: state ? null : false } } }
      }
      if (witness.phase === 'PREPARED') {
        if (reconcilePrepared && state && this.#matchesPreparedCandidate(witness, state)) {
          if (epochChanged) return { retry: true, reason: 'epoch' }
          // The atomic graph publication is observable and matches its intent.
          try {
            witness = this.#finalizeCommittedWitness(witness, state, false)
          } catch (finalizeError) {
            if (finalizeError?.code === 'CAS_CONFLICT' || finalizeError?.code === 'STORE_CHANGED_DURING_READ' || witnessChanged(witness)) {
              return { retry: true, reason: 'witness' }
            }
            throw finalizeError
          }
          if (witness.phase !== 'COMMITTED' || !state || this.#v2Checksum(state) !== this.#v2Checksum(witness.committed)) {
            return { retry: true, reason: 'witness' }
          }
        } else if (this.#isStaleLegacyWitness(witness, state)) {
          if (witnessChanged(witness)) return { retry: true, reason: 'witness' }
          if (epochChanged) return { retry: true, reason: 'epoch' }
          return { result: { state, presence: { state: 'COMMIT_WITNESS_MISSING', previouslyCommitted: true } } }
        } else {
          if (witnessChanged(witness)) return { retry: true, reason: 'witness' }
          if (epochChanged) return { retry: true, reason: 'epoch' }
          return { result: { witness, state, presence: { state: 'COMMIT_REQUIRES_RECONCILIATION', previouslyCommitted: prior } } }
        }
      }
      if (this.#isStaleLegacyWitness(witness, state)) {
        if (witnessChanged(witness)) return { retry: true, reason: 'witness' }
        if (epochChanged) return { retry: true, reason: 'epoch' }
        return { result: { state, presence: { state: 'COMMIT_WITNESS_MISSING', previouslyCommitted: true } } }
      }
      if (!state) {
        if (witnessChanged(witness)) return { retry: true, reason: 'witness' }
        if (epochChanged) return { retry: true, reason: 'epoch' }
        if (backfillScope) this.#backfillWitnessScopeOnInspect(witness)
        return { result: { witness, presence: { state: 'BOTH_GRAPHS_LOST', previouslyCommitted: true,
          lastRevision: witness.committed.revision, witnessChecksum: witness.checksum } } }
      }
      if (this.#v2Checksum(state) !== this.#v2Checksum(witness.committed)) {
        if (witnessChanged(witness)) return { retry: true, reason: 'witness' }
        if (epochChanged) return { retry: true, reason: 'epoch' }
        return { result: { witness, state, presence: { state: 'GRAPH_WITNESS_CONFLICT', previouslyCommitted: true } } }
      }
      if (epochChanged) return { retry: true, reason: 'epoch' }
      if (backfillScope) this.#backfillWitnessScopeOnInspect(witness)
      return { result: { witness, state, presence: { state: 'READY', previouslyCommitted: true, revision: state.revision, witnessChecksum: witness.checksum } } }
    }

    let lastRetryReason = 'witness'
    for (let attempt = 0; attempt < MAX_INSPECT_ATTEMPTS; attempt++) {
      const outcome = evaluateObservation(readObservation())
      if (!outcome.retry) return outcome.result
      lastRetryReason = outcome.reason ?? 'witness'
    }
    // Optimistic retries were exhausted under live concurrent commits. Never
    // misclassify live contention as GRAPH_WITNESS_CONFLICT / COMMIT_WITNESS_MISSING:
    // fall back to a serialized read under the file-store lease when available,
    // or fail with transient WORKFLOW_STORAGE_BUSY / STORE_CHANGED_DURING_READ.
    if (!locked) {
      const lease = this.#acquireReadLease()
      if (lease) {
        try {
          lease.check()
          const observation = readObservation()
          lease.check()
          const outcome = evaluateObservation(observation)
          if (!outcome.retry) return outcome.result
          lastRetryReason = outcome.reason ?? lastRetryReason
        } finally {
          lease.release()
        }
      }
    }
    if (lastRetryReason === 'epoch') {
      if (trackFilesEpoch) {
        const latest = readBlobsTxEpoch(this.directory)
        if (latest.seq % 2 !== 0) {
          if (latest.state === 'rollback_failed') {
            throw Object.assign(
              new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd blobs-tx epoch ${latest.seq}`),
              { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
            )
          }
          const ownerKeys = blobsTxOwnerKeys(this.directory, this.#platform)
          if (!findSameThreadBlobsTxOwner(ownerKeys) && !hasLiveBlobsTxWriter(this.directory)) {
            const recheck = readBlobsTxEpoch(this.directory)
            if (
              recheck.seq % 2 !== 0
              && (recheck.state === 'rollback_failed' || sameBlobsTxEpoch(latest, recheck))
              && !hasLiveBlobsTxWriter(this.directory)
            ) {
              throw Object.assign(
                new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd blobs-tx epoch ${recheck.seq}`),
                { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
              )
            }
          }
        }
      }
      fail('WORKFLOW_STORAGE_BUSY')
    }
    fail('STORE_CHANGED_DURING_READ')
  }
  presence() { return this.inspect().presence }
  read(input) {
    this.#drainPendingFilesLeases()
    const result = isInspectionResult(input)
      ? input
      : this.inspect(input && typeof input === 'object' ? input : undefined)
    if (!['NEVER_CREATED', 'READY'].includes(result.presence.state)) fail('GRAPH_RECOVERY_REQUIRED', result.presence)
    return result.state ?? null
  }
  compareAndSwap(expectedRevision, update) {
    if (this.readOnly) fail('READ_ONLY_TRANSACTION_STORE')
    this.#drainPendingFilesLeases()
    return this.compareAndSwapPrepared(expectedRevision, update)
  }
  compareAndSwapPrepared(expectedRevision, update, prepareCommit) {
    if (this.readOnly) fail('READ_ONLY_TRANSACTION_STORE')
    if (prepareCommit !== undefined && typeof prepareCommit !== 'function') fail('INVALID_STORE_COMMIT_PREPARATION')
    this.#drainPendingFilesLeases()
    const db = this.raw.db
    if (db && !db.inTransaction) return db.transaction(() => this.compareAndSwapPrepared(expectedRevision, update, prepareCommit))
    this.read()
    let witness
    let prepared
    const inspectAndUpdate = previous => {
      const before = this.#inspect({ readState: () => previous, locked: !db })
      if (!['NEVER_CREATED', 'READY'].includes(before.presence.state)) fail('GRAPH_RECOVERY_REQUIRED', before.presence)
      witness = before.witness
      return update(previous)
    }
    const prepare = (previous, candidate) => {
      if (prepareCommit) {
        const result = prepareCommit(previous ? copy(previous) : null, copy(candidate))
        if (result && typeof result.then === 'function') {
          try { result.then(() => {}, () => {}) } catch {}
          fail('ASYNC_STORE_COMMIT_PREPARATION')
        }
      }
      prepared = this.#recordWitness(
        witness,
        'PREPARED',
        previous,
        this.#v2Checksum(candidate),
        true,
        {
          onRenamed: renamedWitness => {
            prepared = renamedWitness
          },
        },
      )
    }
    let finalized = false
    const finalize = committed => {
      if (finalized) return
      finalized = true
      this.#finalizeCommittedWitness(prepared, committed, true, { allowPreparedSuccessor: true })
    }
    const onPrePublishAbort = () => {
      if (db || !prepared || prepared.phase !== 'PREPARED') return
      if (!witness && prepared.revision === 1 && prepared.committed === null) {
        this.#cleanupUnpublishedInitialPreparedWitness(prepared)
        prepared = null
        return
      }
      if (witness && witness.phase === 'COMMITTED' && witness.committed) {
        this.#restoreUnpublishedUpdatePreparedWitness(witness, prepared)
        prepared = null
      }
    }
    let next
    if (typeof this.raw.compareAndSwapPrepared === 'function') {
      next = this.raw.compareAndSwapPrepared(expectedRevision, inspectAndUpdate, prepare, finalize, { onPrePublishAbort })
    } else next = this.raw.compareAndSwap(expectedRevision, previous => {
      const candidate = inspectAndUpdate(previous)
      if (candidate && typeof candidate.then === 'function') {
        try { candidate.then(() => {}, () => {}) } catch {}
        fail('ASYNC_STORE_UPDATE_FORBIDDEN')
      }
      this.validate(candidate); this.checkUpdate(previous, candidate)

      try {
        prepare(previous, candidate)
      } catch (error) {
        try { onPrePublishAbort(error) } catch {}
        throw error
      }
      return candidate
    })
    if (!finalized) finalize(next)
    return next
  }
  recoveryPlan(input) {
    this.#drainPendingFilesLeases()
    this.#assertFilesBlobsTxEpochClean()
    const { witness, state, presence } = isInspectionResult(input)
      ? input
      : this.inspect(input && typeof input === 'object' ? input : undefined)
    const canRestore = witness?.phase === 'COMMITTED'
      && Boolean(witness.committed)
      && !this.#isDowngradeWitness(witness, state)
      && !this.#isStaleLegacyWitness(witness, state)
    return { ...presence, recoveryRequired: !['READY', 'NEVER_CREATED'].includes(presence.state),
      canRestore,
      ...(canRestore ? { expectedWitnessChecksum: witness.checksum, restoreRevision: witness.committed.revision,
        activeAttemptPreserved: Boolean(witness.committed?.graph?.state?.active) } : {}),
      instruction: 'Never create a replacement graph or downgrade a previously committed workflow because files are missing. Restore an exact verified snapshot or investigate; restoration does not resume execution or clear an active/unknown attempt.' }
  }
  restore(expectedWitnessChecksum) {
    if (this.readOnly) fail('READ_ONLY_TRANSACTION_STORE')
    this.#drainPendingFilesLeases()
    if (this.raw.restoreCommitted) {
      const before = this.inspect(), witness = before.witness
      if (
        !witness
        || witness.phase !== 'COMMITTED'
        || witness.checksum !== expectedWitnessChecksum
        || this.#isDowngradeWitness(witness, before.state)
        || this.#isStaleLegacyWitness(witness, before.state)
      ) {
        fail('GRAPH_RECOVERY_WITNESS_CHANGED')
      }
      this.validate(witness.committed)
      if (before.presence.state === 'READY') return { restored: false, revision: witness.committed.revision }
      return this.raw.db.transaction(() => {
        const active = this.#readActiveWitness()
        let live
        try {
          live = this.raw.read()
        } catch (readError) {
          if (!isDeterministicDocumentCorruptionError(readError)) throw readError
          live = null
        }
        if (
          !active
          || active.phase !== 'COMMITTED'
          || active.checksum !== expectedWitnessChecksum
          || this.#isDowngradeWitness(active, live)
          || this.#isStaleLegacyWitness(active, live)
        ) {
          fail('GRAPH_RECOVERY_WITNESS_CHANGED')
        }
        this.raw.restoreCommitted(active.committed)
        const restored = this.read()
        return { restored: true, revision: restored.revision, activeAttemptPreserved: Boolean(restored?.graph?.state?.active), executionResumed: false }
      })
    }
    if (typeof this.raw.checkDirectory !== 'function' || !this.raw.lock) {
      const before = this.#inspect({ reconcilePrepared: false, backfillScope: false })
      const witness = before.witness
      if (
        !witness
        || witness.phase !== 'COMMITTED'
        || witness.checksum !== expectedWitnessChecksum
        || this.#isDowngradeWitness(witness, before.state)
        || this.#isStaleLegacyWitness(witness, before.state)
      ) {
        fail('GRAPH_RECOVERY_WITNESS_CHANGED')
      }
      this.validate(witness.committed)
      if (before.presence.state === 'READY') return { restored: false, revision: witness.committed.revision }
      fail('GRAPH_RECOVERY_UNSAFE_TARGET')
    }
    this.raw.checkDirectory()
    const lease = acquireFileLease(this.raw.lock, { busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
      invalid: 'LOCK_OWNERSHIP_CHANGED', unavailable: 'CAS_LOCK_UNAVAILABLE' })
    const temporary = path.join(this.directory, '.restore-' + randomUUID() + '.tmp')
    let damaged
    let alreadyReadyRevision = null
    try {
      const blobsOwnerKeys = blobsTxOwnerKeys(this.directory, this.#platform)
      const blobsOwner = this.raw.leaseOwner ?? this
      assertNoOtherSameThreadBlobsTx(blobsOwner, blobsOwnerKeys, this.directory, { allowSameOwnerKind: '__none__' })
      const blobsLease = acquireBlobsTxLease(this.directory)
      const blobsOwnerEntry = registerSameThreadBlobsTxOwner(blobsOwnerKeys, blobsOwner, 'ledger-commit')
      let epoch = null
      let strandedBeginToken = null
      let restoreError = null
      let quarantined = false
      let restoredPublished = false
      let rollbackFailed = false
      let quarantineDir = null
      try {
        blobsLease.check()
        assertBlobsTxEpochClean(this.directory)
        const sqliteStat = fs.lstatSync(path.join(this.directory, 'workflow.sqlite'), { throwIfNoEntry: false })
        const initStat = fs.lstatSync(path.join(this.directory, '.workflow-init-v1'), { throwIfNoEntry: false })
        if (sqliteStat || initStat) fail('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        const before = this.#inspect({ reconcilePrepared: false, backfillScope: false, locked: true })
        const active = before.witness
        let live = before.state ?? null
        if (!live) {
          try {
            live = this.raw.read()
          } catch (readError) {
            if (!isDeterministicDocumentCorruptionError(readError)) throw readError
            live = null
          }
        }
        if (
          !active
          || active.phase !== 'COMMITTED'
          || active.checksum !== expectedWitnessChecksum
          || this.#isDowngradeWitness(active, live)
          || this.#isStaleLegacyWitness(active, live)
        ) {
          fail('GRAPH_RECOVERY_WITNESS_CHANGED')
        }
        this.validate(active.committed)
        if (before.presence.state === 'READY') {
          alreadyReadyRevision = active.committed.revision
        } else {
          const fd = openNoFollow(temporary, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600)
          try { fs.writeFileSync(fd, JSON.stringify(this.codec ? this.codec.encode(active.committed) : active.committed) + '\n'); fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
          this.raw.checkDirectory()
          lease.check()
          blobsLease.check()
          try {
            epoch = beginBlobsTxEpoch(this.directory)
          } catch (beginError) {
            if (beginError?.strandedEpochToken) {
              strandedBeginToken = beginError.strandedEpochToken
            }
            throw beginError
          }
          if (fs.existsSync(this.file)) {
            const stat = fs.lstatSync(this.file)
            if (!stat.isFile() || stat.isSymbolicLink()) fail('GRAPH_RECOVERY_UNSAFE_TARGET')
            quarantineDir = this.#pathApi.join(this.witness.directory, 'quarantine')
            try {
              fs.mkdirSync(quarantineDir, { recursive: true, mode: 0o700 })
              sync(this.witness.directory)
            } catch (mkdirErr) {
              if (mkdirErr?.code !== 'EEXIST') throw mkdirErr
            }
            const qStat = fs.lstatSync(quarantineDir)
            if (qStat.isSymbolicLink() || !qStat.isDirectory()) fail('GRAPH_RECOVERY_UNSAFE_TARGET')
            damaged = this.#pathApi.join(quarantineDir, 'damaged-graph-' + randomUUID() + '.json')
            let exdevFallback = false
            try {
              atomicRename(this.file, damaged)
              quarantined = true
            } catch (renameErr) {
              if (renameErr?.code !== 'EXDEV') throw renameErr
              exdevFallback = true
            }
            if (exdevFallback) {
              const qFd = openNoFollow(damaged, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600)
              try {
                fs.writeFileSync(qFd, fs.readFileSync(this.file))
                fs.fsyncSync(qFd)
              } finally {
                fs.closeSync(qFd)
              }
              try {
                sync(quarantineDir)
              } catch (qSyncErr) {
                try { fs.unlinkSync(damaged) } catch {}
                throw qSyncErr
              }
              fs.unlinkSync(this.file)
              quarantined = true
            } else {
              sync(quarantineDir)
            }
          }
          atomicRename(temporary, this.file)
          restoredPublished = true
          sync(this.directory)
        }
      } catch (err) {
        restoreError = err
        if (quarantined && !restoredPublished && damaged) {
          try {
            try {
              atomicRename(damaged, this.file)
            } catch (rbRenameErr) {
              if (rbRenameErr?.code !== 'EXDEV') throw rbRenameErr
              const rbTmp = path.join(this.directory, '.restore-rb-' + randomUUID() + '.tmp')
              const rbFd = openNoFollow(rbTmp, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600)
              let rbPublished = false
              try {
                try {
                  fs.writeFileSync(rbFd, fs.readFileSync(damaged))
                  fs.fsyncSync(rbFd)
                } finally {
                  fs.closeSync(rbFd)
                }
                atomicRename(rbTmp, this.file)
                rbPublished = true
              } finally {
                if (!rbPublished) {
                  try { fs.unlinkSync(rbTmp) } catch {}
                }
              }
              try { fs.unlinkSync(damaged) } catch {}
            }
            sync(this.directory)
            if (quarantineDir) {
              try { sync(quarantineDir) } catch {}
            }
            const restoredLiveStat = fs.lstatSync(this.file, { throwIfNoEntry: false })
            if (restoredLiveStat && !restoredLiveStat.isSymbolicLink() && restoredLiveStat.isFile()) {
              quarantined = false
              damaged = undefined
            } else {
              rollbackFailed = true
            }
          } catch {
            rollbackFailed = true
          }
        }
        throw err
      } finally {
        try {
          if (strandedBeginToken) {
            const dir = this.directory
            const stranded = strandedBeginToken
            blobsLease.deferRelease(() => rollbackStrandedBeginEpoch(dir, stranded))
          } else if (epoch) {
            const poisoned = rollbackFailed || (quarantined && !restoredPublished)
            try {
              if (poisoned) {
                markBlobsTxEpochRollbackFailed(this.directory, epoch)
              } else {
                finishBlobsTxEpoch(this.directory, epoch)
              }
            } catch (epochErr) {
              if (!poisoned && !epoch.finished) {
                blobsLease.deferRelease(() => finishBlobsTxEpoch(this.directory, epoch))
              }
              if (!restoreError) throw epochErr
            }
          }
        } finally {
          unregisterSameThreadBlobsTxOwner(blobsOwnerKeys, blobsOwnerEntry)
          blobsLease.release()
        }
      }
      if (alreadyReadyRevision !== null) {
        return { restored: false, revision: alreadyReadyRevision }
      }
      const restored = this.read()
      return { restored: true, revision: restored.revision, activeAttemptPreserved: Boolean(restored?.graph?.state?.active),
        ...(damaged ? { preservedDamagedFile: damaged } : {}), executionResumed: false }
    } finally {
      try { if (fs.existsSync(temporary)) fs.unlinkSync(temporary) }
      finally { lease.release() }
    }
  }
}
