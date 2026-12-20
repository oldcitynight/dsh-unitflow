// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { digest, GraphError } from 'unitflow-core/graph'
import { isRealPath, ordinaryPath, pathContains, relativeWithin, workspacePath } from './platform/fs.mjs'
import { artifactProof as prove, artifactCurrentIdentity as identify, readArtifactIdentity as readIdentity, realProjectPath as realPath } from './platform/evidence.mjs'
import { storedEntry, statStored, workflowLocation } from './workflow-io.mjs'

function isTombstoned(db, name) {
  return Boolean(db?.hasTombstone?.(name) || db?.isPendingPhysicalDelete?.(name))
}

function resolveMaxBytes(options) {
  const maxBytes = options?.maxBytes === undefined ? null : options.maxBytes
  if (maxBytes !== null && (!Number.isSafeInteger(maxBytes) || maxBytes < 1)) {
    throw new GraphError('ARTIFACT_BYTE_POLICY_INVALID')
  }
  return maxBytes
}

function underRoot(root, target, platform = process.platform) {
  return pathContains(root, target, platform)
}

function hasTombstonedPhysicalAncestor(loc) {
  if (!loc?.db || typeof loc.name !== 'string') return false
  for (let slash = loc.name.indexOf('/'); slash !== -1; slash = loc.name.indexOf('/', slash + 1)) {
    const ancestor = loc.name.slice(0, slash)
    const ancestorPath = path.join(loc.db.directory, ...ancestor.split('/'))
    let st
    try {
      st = fs.lstatSync(ancestorPath, { throwIfNoEntry: false })
    } catch (error) {
      if (error?.code === 'ENOTDIR') return false
      throw error
    }
    if (!st) return false
    if (st.isSymbolicLink()) return false
    if (st.isFile()) {
      return !loc.db.info?.(ancestor, { publicOnly: true }) && isTombstoned(loc.db, ancestor)
    }
    if (!st.isDirectory()) return false
  }
  return false
}

function realWorkflowParentPath(root, resolvedTarget, loc, platform = process.platform) {
  const normRoot = workspacePath(path.resolve(ordinaryPath(root, platform)))
  const normTarget = path.resolve(ordinaryPath(resolvedTarget, platform))
  if (!underRoot(normRoot, normTarget, platform)) {
    throw new GraphError('PATH_OUTSIDE_OWN_PROJECT')
  }
  const rootStat = fs.lstatSync(normRoot, { throwIfNoEntry: false })
  if (!rootStat || rootStat.isSymbolicLink() || !rootStat.isDirectory() || !isRealPath(normRoot)) {
    throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
  }
  const parentDir = path.dirname(normTarget)
  const relParent = relativeWithin(normRoot, parentDir, platform)
  if (!relParent) return normRoot
  let cursor = normRoot
  for (const part of relParent.split(path.sep).filter(Boolean)) {
    cursor = path.join(cursor, part)
    const entry = fs.lstatSync(cursor, { throwIfNoEntry: false })
    if (!entry) break
    if (entry.isSymbolicLink()) throw new GraphError('PROJECT_SYMLINK_REJECTED')
    if (entry.isDirectory()) {
      if (!isRealPath(cursor)) throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
      continue
    }
    if (entry.isFile()) {
      const ancLoc = workflowLocation(cursor, { db: loc.db, platform })
      if (
        ancLoc
        && ancLoc.db === loc.db
        && !loc.db.info?.(ancLoc.name, { publicOnly: true })
        && isTombstoned(loc.db, ancLoc.name)
      ) {
        if (!isRealPath(cursor)) throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
        // Ancestor regular file is durably/pending tombstoned in SQLite;
        // descendants under it live virtually in SQLite even while the
        // physical file awaits EBUSY unlink.
        break
      }
      throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
    }
    throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
  }
  return parentDir
}

function resolveRefFile(root, ref) {
  const requested = typeof ref === 'string' ? ref : ref.ref
  return path.isAbsolute(requested) ? path.resolve(requested) : path.resolve(root, requested)
}

function verifyAbsentRootPath(root, requested, platform = process.platform) {
  const useWin32Api = platform === 'win32' && typeof root === 'string' && !root.startsWith('/')
  const api = useWin32Api ? path.win32 : path
  if (typeof requested !== 'string' || !api.isAbsolute(requested)) {
    throw new GraphError('ABSOLUTE_PROJECT_PATH_REQUIRED')
  }
  const normRoot = workspacePath(api.resolve(ordinaryPath(root, platform)))
  const normTarget = workspacePath(api.resolve(ordinaryPath(requested, platform)))
  const rel = relativeWithin(normRoot, normTarget, platform)
  if (rel === null) {
    throw new GraphError('PATH_OUTSIDE_OWN_PROJECT')
  }
  let rootStat
  try {
    rootStat = fs.lstatSync(normRoot, { throwIfNoEntry: false })
  } catch (error) {
    if (error?.code === 'ENOTDIR') {
      throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
    }
    throw error
  }
  if (rootStat) return { rootMissing: false, value: normTarget }

  // Root itself has not been created yet (read-only NEVER_CREATED ledger):
  // verify that the deepest existing ancestor is a real, non-symlink directory
  // while propagating any transient OS/FS errors (EIO, EACCES, ESTALE, etc.).
  let cursor = normRoot
  while (true) {
    const parent = api.dirname(cursor)
    if (parent === cursor) throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
    cursor = parent
    let ancStat
    try {
      ancStat = fs.lstatSync(cursor, { throwIfNoEntry: false })
    } catch (error) {
      if (error?.code === 'ENOTDIR') continue
      throw error
    }
    if (!ancStat) continue
    if (ancStat.isSymbolicLink()) throw new GraphError('PROJECT_SYMLINK_REJECTED')
    if (!ancStat.isDirectory() || !isRealPath(cursor)) {
      throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
    }
    return { rootMissing: true, value: normTarget }
  }
}

export function realProjectPath(root, requested, options) {
  const platform = options?.platform ?? process.platform
  if (options?.directory === false && typeof requested === 'string' && path.isAbsolute(requested)) {
    const resolved = path.resolve(requested)
    const loc = workflowLocation(resolved, options)
    if (loc) {
      const state = loc.db.withReadSnapshot(() => {
        if (storedEntry(resolved, { db: loc.db })) return 'stored'
        if (isTombstoned(loc.db, loc.name)) return 'tombstoned'
        if (hasTombstonedPhysicalAncestor(loc)) return 'tombstoned_ancestor'
        return 'physical'
      })
      if (state === 'stored') {
        const parentReal = realWorkflowParentPath(root, resolved, loc, platform)
        return path.join(parentReal, path.basename(resolved))
      }
      if (state === 'tombstoned' || state === 'tombstoned_ancestor') {
        const parentReal = realWorkflowParentPath(root, resolved, loc, platform)
        if (options?.allowMissing) {
          return path.join(parentReal, path.basename(resolved))
        }
        throw Object.assign(new Error(`ENOENT: no such file or directory, lstat '${requested}'`), { code: 'ENOENT' })
      }
    } else if (options?.allowMissing && options?.allowAbsentRoot) {
      const check = verifyAbsentRootPath(root, requested, platform)
      if (check.rootMissing) return check.value
    }
  }
  return realPath(root, requested, options)
}

export function readArtifactIdentity(root, ref, signal, options = {}) {
  const maxBytes = resolveMaxBytes(options)
  const file = resolveRefFile(root, ref)
  const loc = workflowLocation(file, options)
  if (!loc) return readIdentity(root, ref, signal, { maxBytes })
  const snap = loc.db.withReadSnapshot(() => {
    const entry = storedEntry(file, { db: loc.db })
    if (!entry) {
      return {
        identity: null,
        missing: isTombstoned(loc.db, loc.name) || hasTombstonedPhysicalAncestor(loc),
      }
    }
    signal?.throwIfAborted()
    const resolvedFile = realProjectPath(root, file, { directory: false, db: loc.db })
    if (resolvedFile.toLowerCase().endsWith('.gguf')) {
      throw new GraphError('MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT')
    }
    if (maxBytes !== null && entry.info.size > maxBytes) {
      throw new GraphError('ARTIFACT_BYTE_LIMIT')
    }
    // A proof checks the backing bytes, including external media, and reads stat
    // inside the exact same SQLite read snapshot so concurrent replacements can
    // never mix SHA-256 and stat across revisions or hit missing content.
    entry.db.range(entry.info)
    const meta = statStored(file, { bigint: true, db: loc.db })
    return {
      identity: {
        kind: 'artifact',
        refDigest: digest(ref),
        path: resolvedFile,
        sha256: entry.info.sha,
        stat: Object.fromEntries(['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'].map(key => [key, String(meta[key])])),
      },
      missing: false,
    }
  })
  if (snap.identity) return snap.identity
  if (snap.missing) {
    signal?.throwIfAborted()
    realWorkflowParentPath(root, file, loc, options?.platform ?? process.platform)
    throw Object.assign(new Error(`ENOENT: no such file or directory, open '${file}'`), { code: 'ENOENT' })
  }
  return readIdentity(root, ref, signal, { maxBytes })
}

export function artifactProof(root, ref, signal, options = {}) {
  const file = resolveRefFile(root, ref)
  const loc = workflowLocation(file, options)
  if (loc) {
    const snap = loc.db.withReadSnapshot(() => {
      if (!storedEntry(file, { db: loc.db })) {
        return {
          result: null,
          missing: isTombstoned(loc.db, loc.name) || hasTombstonedPhysicalAncestor(loc),
        }
      }
      if (!ref.sha256) throw new GraphError('ARTIFACT_SHA_REQUIRED')
      const identity = readArtifactIdentity(root, ref, signal, { ...options, db: loc.db })
      if (ref.sha256 !== identity.sha256) {
        throw new GraphError('ARTIFACT_CHANGED_OR_HASH_MISMATCH', {
          path: '/sha256',
          item: ref.ref,
          expected: ref.sha256,
          observed: identity.sha256,
        })
      }
      return { result: identity, missing: false }
    })
    if (snap.result) return snap.result
    if (snap.missing) {
      if (!ref.sha256) throw new GraphError('ARTIFACT_SHA_REQUIRED')
      resolveMaxBytes(options)
      throw Object.assign(new Error(`ENOENT: no such file or directory, open '${file}'`), { code: 'ENOENT' })
    }
  } else if (options?.allowAbsentRoot) {
    if (!ref.sha256) throw new GraphError('ARTIFACT_SHA_REQUIRED')
    resolveMaxBytes(options)
    signal?.throwIfAborted()
    const check = verifyAbsentRootPath(root, file, options?.platform ?? process.platform)
    if (check.rootMissing) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, open '${file}'`), { code: 'ENOENT' })
    }
  }
  return prove(root, ref, signal, options)
}

export function artifactCurrentIdentity(root, ref, signal, options = {}) {
  const file = resolveRefFile(root, ref)
  const loc = workflowLocation(file, options)
  if (loc) {
    const snap = loc.db.withReadSnapshot(() => {
      if (!storedEntry(file, { db: loc.db })) {
        return {
          result: null,
          missing: isTombstoned(loc.db, loc.name) || hasTombstonedPhysicalAncestor(loc),
        }
      }
      if (!ref.sha256) throw new GraphError('ARTIFACT_SHA_REQUIRED')
      const id = readArtifactIdentity(root, ref, signal, { ...options, db: loc.db })
      return {
        result: {
          ref: id.path,
          acceptedSha256: ref.sha256,
          currentSha256: id.sha256,
          status: id.sha256 === ref.sha256 ? 'UNCHANGED' : 'CHANGED',
          stat: id.stat,
        },
        missing: false,
      }
    })
    if (snap.result) return snap.result
    if (snap.missing) {
      if (!ref.sha256) throw new GraphError('ARTIFACT_SHA_REQUIRED')
      resolveMaxBytes(options)
      return { ref: ref.ref, acceptedSha256: ref.sha256, currentSha256: null, status: 'MISSING' }
    }
  } else if (options?.allowAbsentRoot) {
    if (!ref.sha256) throw new GraphError('ARTIFACT_SHA_REQUIRED')
    resolveMaxBytes(options)
    signal?.throwIfAborted()
    const check = verifyAbsentRootPath(root, file, options?.platform ?? process.platform)
    if (check.rootMissing) {
      return { ref: ref.ref, acceptedSha256: ref.sha256, currentSha256: null, status: 'MISSING' }
    }
  }
  return identify(root, ref, signal, options)
}
