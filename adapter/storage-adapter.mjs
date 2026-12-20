// SPDX-License-Identifier: GPL-3.0-only
/**
 * DSH Host Protocol v1 StoragePort implementation.
 *
 * Bridges UnitFlowCore's StoragePort onto DSH's TrackedGraphStore,
 * FileGraphStore, workflow.sqlite / files storage, SQLite FlowJournalStore,
 * DshBlobStore, artifact evidence verifier, and cross-platform exclusive leases.
 */
import fs from 'node:fs'
import path from 'node:path'
import { digest } from 'unitflow-core/graph'
import { fail } from 'unitflow-core/engine/core.mjs'
import {
  admitWorkflowRelease,
  graphView,
  hasFrozenWorkflow,
  hasSqliteLedgerRows,
  hasSurvivingExternalLedgerWitness,
  isReservedPhysicalStorageKey,
  openWorkflowStorage,
  readStored,
  storePathKey,
} from '../workflow-io.mjs'
import { storageError } from '../workflow-database.mjs'
import { isManagedRecord } from '../workflow-record-paths.mjs'
import { TrackedGraphStore } from '../graph-presence.mjs'
import { logicalKey, relativeWithin } from '../platform/fs.mjs'
import { sameEvidencePath } from '../platform/evidence.mjs'
import {
  acquireFileLease,
  FileGraphStore,
  flushPendingFileLeases,
  hasPendingFileLeases,
  isReservedLedgerFileName,
  isReservedLedgerKey,
} from '../platform/store.mjs'
import {
  artifactCurrentIdentity,
  artifactProof,
  realProjectPath,
} from '../artifacts.mjs'
import { createDshBlobStore } from './blob-store.mjs'
import { createDshWorkspaceAdapter } from './tools-adapter.mjs'
import { SqliteFlowJournalStore } from './sqlite-journal-store.mjs'

function sanitizeScopeKey(scopeKey) {
  const cleaned = String(scopeKey ?? 'workflow').replace(/[^a-zA-Z0-9_.-]/g, '_')
  return cleaned || 'workflow'
}

export function createDshStorageAdapter(config, options = {}) {
  const platform = options.platform ?? config.platform ?? process.platform
  const rawProjectRoot = config.projectRoot
  const rawStorageRoot = config.storageRoot ?? config.projectRoot
  const rawDirectory = config.directory
  const projectRoot = path.resolve(rawProjectRoot)
  const storageRoot = path.resolve(rawStorageRoot)
  const directory = path.resolve(rawDirectory)
  const storageFormat = config.storageFormat ?? 'auto'
  const readOnly = Boolean((options.readOnly ?? config.readOnly) || options.storage?.readOnly || options.storage?.db?.readOnly)

  const ownedStorage = options.storage === undefined
  const storage = options.storage !== undefined
    ? options.storage
    : openWorkflowStorage({
        projectRoot,
        storageRoot,
        directory,
        storageFormat,
        platform,
        stampFilesFormat: !readOnly,
        readOnly,
      })

  const storageDb = storage?.db ?? null
  const leaseOwner = Symbol('dsh-storage-adapter')
  const rawBlobs = createDshBlobStore(
    { directory, projectRoot, storageRoot, leaseOwner, platform, readOnly, filesMode: !storageDb },
    storage,
  )
  const trackedStores = new Set()
  const trackedLeaseDirs = new Set([directory])
  const openedJournals = new Set()
  let closingPromise = null
  let adapterClosing = false
  let adapterClosed = false
  let storageClosed = false

  function assertAdapterOpen() {
    if (adapterClosed || adapterClosing || storageClosed) {
      throw Object.assign(new Error('Workflow storage adapter is closed'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    }
  }

  function assertAdapterWritable() {
    assertAdapterOpen()
    if (readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
  }

  const blobs = {
    get directory() {
      return rawBlobs.directory
    },
    withReadIsolation(fn) {
      assertAdapterOpen()
      return rawBlobs.withReadIsolation(fn)
    },
    refFor(key) {
      assertAdapterOpen()
      return rawBlobs.refFor(key)
    },
    keyFromRef(ref) {
      assertAdapterOpen()
      return rawBlobs.keyFromRef(ref)
    },
    exists(key) {
      assertAdapterOpen()
      return rawBlobs.exists(key)
    },
    stat(key) {
      assertAdapterOpen()
      return rawBlobs.stat(key)
    },
    list(prefix) {
      assertAdapterOpen()
      return rawBlobs.list(prefix)
    },
    readBytes(key) {
      assertAdapterOpen()
      return rawBlobs.readBytes(key)
    },
    readText(key) {
      assertAdapterOpen()
      return rawBlobs.readText(key)
    },
    readJson(key) {
      assertAdapterOpen()
      return rawBlobs.readJson(key)
    },
    readRange(key, start, end) {
      assertAdapterOpen()
      return rawBlobs.readRange(key, start, end)
    },
    writeBytes(key, bytes, writeOptions) {
      assertAdapterWritable()
      return rawBlobs.writeBytes(key, bytes, writeOptions)
    },
    writeJson(key, value, writeOptions) {
      assertAdapterWritable()
      return rawBlobs.writeJson(key, value, writeOptions)
    },
    delete(key) {
      assertAdapterWritable()
      return rawBlobs.delete(key)
    },
    usageBytes(prefix) {
      assertAdapterOpen()
      return rawBlobs.usageBytes(prefix)
    },
    generation() {
      assertAdapterOpen()
      return rawBlobs.generation()
    },
    tx(fn) {
      assertAdapterWritable()
      return rawBlobs.tx(fn)
    },
  }

  let fallbackWorkspace
  const workspace = () => options.workspace ?? (fallbackWorkspace ??= createDshWorkspaceAdapter({
    config: config?.platform === platform ? config : { ...config, platform },
    blobs,
  }))
  function scopeRoot(scope) {
    if (scope === 'workspace') return projectRoot
    if (scope === 'ledger') return directory
    throw new Error('UNKNOWN_EVIDENCE_SCOPE')
  }

  function isReservedLedgerScopeRel(rel) {
    if (isReservedPhysicalStorageKey(rel, platform)) return true
    if (!storage && isReservedLedgerKey(directory, rel, platform, { projectRoot, storageRoot })) return true
    return false
  }

  const RETRYABLE_CLOSE_ERROR_CODES = new Set([
    'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN',
    'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN',
    'WORKFLOW_STORAGE_ASYNC_TRANSACTION',
    'FLOW_ASYNC_TRANSACTION',
  ])
  function isRetryableCloseError(error) {
    if (!error || typeof error !== 'object') return false
    if (typeof error.code === 'string' && RETRYABLE_CLOSE_ERROR_CODES.has(error.code)) return true
    if (error instanceof AggregateError && Array.isArray(error.errors) && error.errors.length > 0) {
      return error.errors.every(isRetryableCloseError)
    }
    return false
  }

  function hasTombstonedPhysicalAncestor(db, key) {
    if (!db || typeof key !== 'string') return false
    for (let slash = key.indexOf('/'); slash !== -1; slash = key.indexOf('/', slash + 1)) {
      const ancestor = key.slice(0, slash)
      const ancestorPath = path.join(db.directory, ...ancestor.split('/'))
      let st
      try {
        st = fs.lstatSync(ancestorPath, { throwIfNoEntry: false })
      } catch (error) {
        if (error?.code === 'ENOTDIR') return false
        throw error
      }
      if (!st || st.isSymbolicLink()) return false
      if (st.isFile()) {
        return !db.info?.(ancestor, { publicOnly: true })
          && Boolean(db.hasTombstone?.(ancestor) || db.isPendingPhysicalDelete?.(ancestor))
      }
      if (!st.isDirectory()) return false
    }
    return false
  }

  function resolveLedgerEvidenceTarget(ref) {
    const root = directory
    const requested = ref?.ref ?? ref
    if (typeof requested !== 'string' || !requested.trim() || requested.includes('\0')) throw new Error('INVALID_EVIDENCE_PATH')
    const resolved = path.resolve(root, requested)
    const rootStat = fs.lstatSync(root, { throwIfNoEntry: false })
    const realRoot = rootStat ? fs.realpathSync(root) : root
    const relFromRoot = relativeWithin(root, resolved, platform)
    const relFromReal = realRoot !== root ? relativeWithin(realRoot, resolved, platform) : relFromRoot
    const isInside = rel => Boolean(rel) && rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel)
    const insideRoot = isInside(relFromRoot)
    const insideReal = isInside(relFromReal)
    if (!insideRoot && !insideReal) throw new Error('INVALID_EVIDENCE_PATH')
    const candidateRel = platform === 'win32'
      ? (insideRoot ? relFromRoot : relFromReal).split(/[\\/]/).join('/')
      : (insideRoot ? relFromRoot : relFromReal)
    if (isReservedLedgerScopeRel(candidateRel)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    // Check SQLite exact logical key FIRST (WITHOUT physical realpathSync case
    // rewriting) so a case-insensitive Darwin physical shadow (`Report.txt -> 'disk'`)
    // can never rewrite lowercase `'report.txt'` onto SQLite's `'Report.txt' -> 'SQL'`.
    const exactKey = logicalKey(candidateRel, storageDb.preservePosixBackslash ? platform : undefined)
    if (isReservedLedgerScopeRel(exactKey)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    const inSql = Boolean(storageDb.info?.(exactKey, { publicOnly: true }))
    const tombstoned = !inSql && (
      Boolean(storageDb.hasTombstone?.(exactKey) || storageDb.isPendingPhysicalDelete?.(exactKey))
      || hasTombstonedPhysicalAncestor(storageDb, exactKey)
    )
    const source = inSql ? 'sqlite' : (tombstoned ? 'tombstoned' : 'physical')
    const physicalTarget = path.join(realRoot, ...candidateRel.split('/'))
    const real = realProjectPath(
      source === 'physical' ? realRoot : root,
      source === 'physical' ? physicalTarget : resolved,
      source === 'physical'
        ? { directory: false, allowMissing: true, singleLink: true, platform, filesOnly: true, canonicalizeCase: false }
        : { directory: false, allowMissing: true, singleLink: true, platform, db: storageDb },
    )
    const finalRel = relativeWithin(realRoot, real, platform)
    const normalizedFinalRel = finalRel === null
      ? null
      : (platform === 'win32' ? finalRel.split(/[\\/]/).join('/') : finalRel)
    if (!isInside(finalRel) || isReservedLedgerScopeRel(normalizedFinalRel)) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    return { source, key: exactKey, file: real }
  }

  function evidencePath(scope, ref) {
    const root = scopeRoot(scope)
    const requested = ref?.ref ?? ref
    if (typeof requested !== 'string' || !requested.trim() || requested.includes('\0')) throw new Error('INVALID_EVIDENCE_PATH')
    if (scope === 'workspace') return workspace().resolvePublicPath(requested, { fileOnly: true })
    if (storageDb) return resolveLedgerEvidenceTarget(ref).file
    const resolved = path.resolve(root, requested)
    const rootStat = fs.lstatSync(root, { throwIfNoEntry: false })
    const realRoot = rootStat ? fs.realpathSync(root) : root
    const relFromRoot = relativeWithin(root, resolved, platform)
    const relFromReal = realRoot !== root ? relativeWithin(realRoot, resolved, platform) : relFromRoot
    const isInside = rel => Boolean(rel) && rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel)
    const insideRoot = isInside(relFromRoot)
    const insideReal = isInside(relFromReal)
    if (!insideRoot && !insideReal) throw new Error('INVALID_EVIDENCE_PATH')
    const candidateRel = platform === 'win32'
      ? (insideRoot ? relFromRoot : relFromReal).split(/[\\/]/).join('/')
      : (insideRoot ? relFromRoot : relFromReal)
    if (isReservedLedgerScopeRel(candidateRel)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    const allowAbsentRoot = Boolean(readOnly && !storageDb && !rootStat)
    const real = realProjectPath(
      root,
      resolved,
      { directory: false, allowMissing: true, allowAbsentRoot, singleLink: true, platform, filesOnly: true },
    )
    const finalRel = relativeWithin(realRoot, real, platform)
    const normalizedFinalRel = finalRel === null
      ? null
      : (platform === 'win32' ? finalRel.split(/[\\/]/).join('/') : finalRel)
    if (!isInside(finalRel) || isReservedLedgerScopeRel(normalizedFinalRel)) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    return real
  }

  const withLedgerEvidenceIsolation = (scope, fn) => {
    if (scope === 'ledger') {
      if (storageDb && typeof storageDb.withReadSnapshot === 'function') {
        return storageDb.withReadSnapshot(fn)
      }
      if (!storage && typeof blobs.withReadIsolation === 'function') {
        return blobs.withReadIsolation(fn)
      }
    }
    return fn()
  }

  function evidenceArtifactOptions(scope, artifactOptions, { forceFilesOnly = false } = {}) {
    if (scope !== 'ledger') return artifactOptions ? { ...artifactOptions, platform } : { platform }
    const extra = storageDb && !forceFilesOnly
      ? { db: storageDb, platform }
      : {
          filesOnly: true,
          allowAbsentRoot: Boolean(readOnly && !storageDb),
          platform,
          ...(storageDb && forceFilesOnly ? { canonicalizeCase: false } : {}),
        }
    return artifactOptions ? { ...artifactOptions, ...extra } : extra
  }

  const DETERMINISTIC_SAME_FALSE_CODES = new Set([
    'ENOENT',
    'ENOTDIR',
    'INVALID_EVIDENCE_PATH',
    'UNKNOWN_EVIDENCE_SCOPE',
    'ABSOLUTE_PROJECT_PATH_REQUIRED',
    'PATH_OUTSIDE_OWN_PROJECT',
    'PROJECT_PATH_TYPE_OR_IDENTITY',
    'PROJECT_SYMLINK_REJECTED',
    'WORKSPACE_PATH_OUTSIDE_PROJECT',
    'WORKSPACE_PRIVATE_PATH_DENIED',
    'DIRECT_RUNTIME_PRIVATE_PATH_DENIED',
    'WORKSPACE_FILE_TYPE_DENIED',
    'WORKFLOW_STORAGE_RESERVED_PATH',
    'WORKFLOW_STORAGE_INVALID_KEY',
    'BLOB_KEY_INVALID',
    'BLOB_KEY_ESCAPE',
  ])
  const DETERMINISTIC_SAME_FALSE_MESSAGES = new Set([
    'INVALID_EVIDENCE_PATH',
    'UNKNOWN_EVIDENCE_SCOPE',
  ])
  function isDeterministicSameFalseError(error) {
    if (!error || typeof error !== 'object') return false
    if (typeof error.code === 'string') return DETERMINISTIC_SAME_FALSE_CODES.has(error.code)
    return typeof error.message === 'string' && DETERMINISTIC_SAME_FALSE_MESSAGES.has(error.message)
  }

  const evidence = {
    verify(scope, ref, signal, artifactOptions) {
      assertAdapterOpen()
      return withLedgerEvidenceIsolation(scope, () => {
        if (scope === 'ledger' && storageDb) {
          const target = resolveLedgerEvidenceTarget(ref)
          if (target.source === 'physical') {
            if (isManagedRecord(target.key) && fs.lstatSync(target.file, { throwIfNoEntry: false })) {
              storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
            }
            const proof = artifactProof(
              scopeRoot(scope),
              { ...ref, ref: target.file },
              signal,
              evidenceArtifactOptions(scope, artifactOptions, { forceFilesOnly: true }),
            )
            return { ...proof, refDigest: digest(ref) }
          }
          const proof = artifactProof(
            scopeRoot(scope),
            { ...ref, ref: target.file },
            signal,
            evidenceArtifactOptions(scope, artifactOptions),
          )
          return { ...proof, refDigest: digest(ref) }
        }
        const file = evidencePath(scope, ref)
        const proof = artifactProof(scopeRoot(scope), { ...ref, ref: file }, signal, evidenceArtifactOptions(scope, artifactOptions))
        return { ...proof, refDigest: digest(ref) }
      })
    },
    current(scope, ref, signal, artifactOptions) {
      assertAdapterOpen()
      return withLedgerEvidenceIsolation(scope, () => {
        if (scope === 'ledger' && storageDb) {
          const target = resolveLedgerEvidenceTarget(ref)
          if (target.source === 'physical') {
            if (isManagedRecord(target.key) && fs.lstatSync(target.file, { throwIfNoEntry: false })) {
              storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
            }
            const identity = artifactCurrentIdentity(
              scopeRoot(scope),
              { ...ref, ref: target.file },
              signal,
              evidenceArtifactOptions(scope, artifactOptions, { forceFilesOnly: true }),
            )
            return identity.status === 'MISSING' ? { ...identity, ref: ref.ref } : identity
          }
          const identity = artifactCurrentIdentity(
            scopeRoot(scope),
            { ...ref, ref: target.file },
            signal,
            evidenceArtifactOptions(scope, artifactOptions),
          )
          return identity.status === 'MISSING' ? { ...identity, ref: ref.ref } : identity
        }
        const file = evidencePath(scope, ref)
        const identity = artifactCurrentIdentity(scopeRoot(scope), { ...ref, ref: file }, signal, evidenceArtifactOptions(scope, artifactOptions))
        return identity.status === 'MISSING' ? { ...identity, ref: ref.ref } : identity
      })
    },
    same(scope, a, b) {
      assertAdapterOpen()
      try {
        return withLedgerEvidenceIsolation(scope, () => {
          if (scope === 'ledger' && storageDb) {
            const targetA = resolveLedgerEvidenceTarget(a)
            const targetB = resolveLedgerEvidenceTarget(b)
            if (targetA.source !== targetB.source) return false
            if (targetA.source !== 'physical') return targetA.key === targetB.key
            if (targetA.key === targetB.key) return true
            let stA
            let stB
            try { stA = fs.lstatSync(targetA.file, { throwIfNoEntry: false, bigint: true }) } catch (err) { if (err?.code !== 'ENOTDIR') throw err }
            try { stB = fs.lstatSync(targetB.file, { throwIfNoEntry: false, bigint: true }) } catch (err) { if (err?.code !== 'ENOTDIR') throw err }
            if (!stA && !stB) return false
            return sameEvidencePath(scopeRoot(scope), targetA.file, targetB.file, { platform })
          }
          const pathA = evidencePath(scope, a)
          const pathB = evidencePath(scope, b)
          if (pathA === pathB) return true
          return sameEvidencePath(scopeRoot(scope), pathA, pathB, { platform })
        })
      } catch (error) {
        if (isDeterministicSameFalseError(error)) return false
        throw error
      }
    },
    readText(scope, ref) {
      assertAdapterOpen()
      return withLedgerEvidenceIsolation(scope, () => {
        if (scope === 'ledger' && storageDb) {
          const target = resolveLedgerEvidenceTarget(ref)
          if (target.source === 'physical') {
            if (isManagedRecord(target.key) && fs.lstatSync(target.file, { throwIfNoEntry: false })) {
              storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
            }
            return readStored(target.file, 'utf8', { filesOnly: true })
          }
          return readStored(target.file, 'utf8', { db: storageDb, platform })
        }
        const file = evidencePath(scope, ref)
        if (scope === 'ledger') {
          return readStored(file, 'utf8', { filesOnly: true })
        }
        const page = workspace().readTextPage(file, { limit: 16 * 1024 * 1024 })
        if (page.text === undefined || page.next !== null) throw new Error('EVIDENCE_TEXT_UNAVAILABLE')
        return page.text
      })
    },
  }

  function storageIdentityString() {
    const mode = storage ? 'sqlite' : 'files'
    return JSON.stringify({
      projectRoot: storePathKey(rawProjectRoot, platform),
      storageRoot: storePathKey(rawStorageRoot, platform),
      directory: storePathKey(rawDirectory, platform),
      storageFormat: mode,
    })
  }

  return {
    get _storage() {
      return storage
    },

    identity() {
      return storageIdentityString()
    },

    openLedger({ validate, validateUpdate, codec, fileName = 'dynamic-context.json', readOnly: ledgerReadOnly = readOnly } = {}) {
      assertAdapterOpen()
      const effectiveReadOnly = Boolean(readOnly || ledgerReadOnly)
      if (isReservedLedgerFileName(fileName, platform)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      if (
        storage?.db
        && !hasSqliteLedgerRows(storage.db, fileName)
        && hasSurvivingExternalLedgerWitness({ storageRoot, directory, fileName, platform })
      ) {
        storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      }
      const factory = fields => {
        const effectiveFieldsReadOnly = Boolean(fields.readOnly || effectiveReadOnly)
        if (storage?.db && fields.isWitness) {
          const useWin32Path = platform === 'win32' && typeof fields.projectRoot === 'string' && !fields.projectRoot.startsWith('/')
          const pathApi = useWin32Path ? path.win32 : path
          const witnessRoot = pathApi.resolve(fields.projectRoot)
          const witnessDir = pathApi.resolve(fields.directory)
          const witnessFile = pathApi.join(witnessDir, fields.fileName ?? 'witness.json')
          return graphView(
            { file: witnessFile, directory: witnessDir, projectRoot: witnessRoot, readOnly: effectiveFieldsReadOnly },
            { ...fields, readOnly: effectiveFieldsReadOnly, platform, ledgerFileName: fields.ledgerFileName ?? fileName },
            storage.db,
          )
        }
        const raw = new FileGraphStore({ ...fields, readOnly: effectiveFieldsReadOnly, platform, sqliteBacked: Boolean(storage?.db), leaseOwner })
        if (!effectiveFieldsReadOnly && raw?.directory) {
          trackedLeaseDirs.add(path.resolve(raw.directory))
        }
        return storage?.db
          ? graphView(raw, { ...fields, readOnly: effectiveFieldsReadOnly, platform, ledgerFileName: fields.ledgerFileName ?? fileName }, storage.db)
          : raw
      }
      const store = new TrackedGraphStore(
        {
          projectRoot: storageRoot,
          directory,
          fileName,
          platform,
          readOnly: effectiveReadOnly,
          ...(codec !== undefined ? { codec } : {}),
          validator: validate,
          updateValidator: validateUpdate,
        },
        factory,
      )
      trackedStores.add(store)
      let ledgerClosed = false
      const assertLedgerOpen = () => {
        assertAdapterOpen()
        if (ledgerClosed) {
          throw Object.assign(new Error('Workflow ledger handle is closed'), { code: 'WORKFLOW_STORAGE_CLOSED' })
        }
      }

      return {
        read(readOptions) {
          assertLedgerOpen()
          return store.read(readOptions)
        },
        compareAndSwap(expectedRevision, update) {
          assertLedgerOpen()
          return store.compareAndSwap(expectedRevision, update)
        },
        compareAndSwapPrepared(expectedRevision, update, prepare) {
          assertLedgerOpen()
          if (prepare !== undefined && typeof prepare !== 'function') {
            fail('INVALID_STORE_COMMIT_PREPARATION')
          }
          return store.compareAndSwapPrepared(expectedRevision, update, prepare)
        },
        inspect(inspectOptions) {
          assertLedgerOpen()
          return store.inspect(inspectOptions)
        },
        recoveryPlan(inspection) {
          assertLedgerOpen()
          return store.recoveryPlan(inspection)
        },
        restore(expectedWitnessChecksum) {
          assertLedgerOpen()
          return store.restore(expectedWitnessChecksum)
        },
        close() {
          if (ledgerClosed) return
          ledgerClosed = true
          trackedStores.delete(store)
        },
      }
    },

    openJournal({ readOnly: journalReadOnly = readOnly } = {}) {
      assertAdapterOpen()
      const effectiveReadOnly = Boolean(readOnly || journalReadOnly)
      if (!storage?.db) {
        const sqliteStat = fs.lstatSync(path.join(directory, 'workflow.sqlite'), { throwIfNoEntry: false })
        const initStat = fs.lstatSync(path.join(directory, '.workflow-init-v1'), { throwIfNoEntry: false })
        if (sqliteStat || initStat) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      }
      const journal = storage?.db
        ? new SqliteFlowJournalStore({ workflowDatabase: storage.db, readOnly: effectiveReadOnly })
        : new SqliteFlowJournalStore({ directory, readOnly: effectiveReadOnly })
      openedJournals.add(journal)
      const originalClose = journal.close.bind(journal)
      journal.close = () => {
        const result = originalClose()
        openedJournals.delete(journal)
        return result
      }
      return journal
    },

    blobs,
    evidence,

    async acquireLease(scopeKey = 'workflow', leaseOptions = {}) {
      assertAdapterWritable()
      fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
      const configuredWorkflowId = options.workflowId ?? config.interop?.workflowId ?? config.workflowId ?? null
      const derivedRawId = `workflow_${digest(config.directory).slice(0, 40)}`
      const derivedResolvedId = `workflow_${digest(directory).slice(0, 40)}`
      const derivedCanonicalId = `workflow_${digest(storePathKey(rawDirectory, platform)).slice(0, 40)}`
      const derivedIdentityId = `workflow_${digest(storageIdentityString()).slice(0, 40)}`
      const isPrimaryWorkflowScope = scopeKey === 'workflow'
        || scopeKey === undefined
        || scopeKey === null
        || (configuredWorkflowId !== null && scopeKey === configuredWorkflowId)
        || scopeKey === derivedRawId
        || scopeKey === derivedResolvedId
        || scopeKey === derivedCanonicalId
        || scopeKey === derivedIdentityId
        || (typeof scopeKey === 'string' && configuredWorkflowId === null && /^workflow_[a-z0-9_-]+$/.test(scopeKey))
      const leaseName = leaseOptions.fileName
        ?? (isPrimaryWorkflowScope
          ? '.direct-execution.lock'
          : `.workflow-${sanitizeScopeKey(scopeKey)}.lease`)
      if (typeof leaseName !== 'string' || !/^[.a-zA-Z0-9_-]+$/.test(leaseName) || ['.', '..'].includes(leaseName))
        fail('INVALID_EXECUTION_LEASE_NAME')
      const leaseFile = path.join(directory, leaseName)
      return acquireFileLease(leaseFile, {
        busy: leaseOptions.busy ?? 'DIRECT_EXECUTION_LEASE_HELD',
        invalid: leaseOptions.invalid ?? 'LOCK_OWNERSHIP_CHANGED',
        unavailable: leaseOptions.unavailable ?? 'DIRECT_EXECUTION_LEASE_UNAVAILABLE',
      })
    },

    admitRelease(installed, admitOptions = {}) {
      const opts = admitOptions ?? {}
      const effectiveReadOnly = Boolean(readOnly || opts.readOnly)
      if (opts.checkOnly) {
        assertAdapterOpen()
      } else if (effectiveReadOnly) {
        assertAdapterOpen()
        storageError('WORKFLOW_STORAGE_READ_ONLY')
      } else {
        assertAdapterWritable()
      }
      return admitWorkflowRelease(
        { projectRoot, storageRoot, directory, platform },
        storage,
        installed,
        { ...opts, readOnly: effectiveReadOnly },
      )
    },

    hasFrozenRelease() {
      assertAdapterOpen()
      return hasFrozenWorkflow({ directory }, storage)
    },

    async backupAtBoundary(_reason) {
      assertAdapterWritable()
      if (!storage) return
      return storage.backupAtBoundary()
    },

    async flushBackup() {
      assertAdapterWritable()
      if (!storage) return
      return storage.flushBackup()
    },

    close() {
      if (adapterClosed) return Promise.resolve()
      if (closingPromise) return closingPromise
      let failed = false
      let attempt = null
      adapterClosing = true
      attempt = (async () => {
        try {
          const errors = []
          const attemptedJournals = new Set()
          const drainOpenedJournals = () => {
            while (true) {
              const pending = [...openedJournals].filter(j => !attemptedJournals.has(j))
              if (pending.length === 0) break
              for (const journal of pending) {
                attemptedJournals.add(journal)
                try {
                  journal.close()
                  openedJournals.delete(journal)
                } catch (error) {
                  errors.push(error)
                }
              }
            }
          }
          drainOpenedJournals()
          const hasRetryableJournalCloseError = openedJournals.size > 0 && errors.some(isRetryableCloseError)
          if (storage && ownedStorage && !storageClosed) {
            if (storage.db?.inTransaction || hasRetryableJournalCloseError) {
              if (!errors.some(isRetryableCloseError)) {
                errors.push(Object.assign(
                  new Error('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN'),
                  { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' },
                ))
              }
            } else {
              let flushError = null
              try {
                await storage.flushBackup()
              } catch (error) {
                flushError = error
              } finally {
                try {
                  storage.close()
                  storageClosed = true
                } catch (closeError) {
                  errors.push(closeError)
                }
              }
              if (flushError) errors.unshift(flushError)
            }
          }
          drainOpenedJournals()
          try {
            rawBlobs.close()
          } catch (blobCloseError) {
            errors.push(blobCloseError)
          }
          if (!readOnly) {
            for (const leaseDir of trackedLeaseDirs) {
              if (leaseDir === directory) continue
              try {
                flushPendingFileLeases(leaseDir)
              } catch (leaseFlushError) {
                errors.push(leaseFlushError)
              }
            }
          }
          if (errors.length === 0) {
            trackedStores.clear()
            trackedLeaseDirs.clear()
            adapterClosed = true
            adapterClosing = false
            return
          }
          if (errors.length === 1) throw errors[0]
          throw new AggregateError(errors, errors.map(error => error?.message ?? String(error)).join('; '))
        } catch (error) {
          failed = true
          adapterClosing = false
          const hasUnclosedResources = openedJournals.size > 0
            || Boolean(storage && ownedStorage && !storageClosed)
            || rawBlobs.hasPendingLeaseRelease()
            || (!readOnly && [...trackedLeaseDirs].some(dir => hasPendingFileLeases(dir)))
          if (!hasUnclosedResources && !isRetryableCloseError(error)) {
            adapterClosed = true
          }
          if (attempt !== null && closingPromise === attempt) closingPromise = null
          throw error
        }
      })()
      if (!failed) closingPromise = attempt
      return attempt
    },
  }
}
