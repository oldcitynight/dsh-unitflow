// SPDX-License-Identifier: GPL-3.0-only
import { isRealPath, openNoFollow, syncDirectory as directorySync, atomicRename, atomicPublishExclusive } from './platform/fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { pathToFileURL } from 'node:url'
import { randomUUID, createHash } from 'node:crypto'
import { zstdCompressSync, zstdDecompressSync } from 'node:zlib'
import {
  privateFile,
  reconcileStrandedRestoreHardLinks,
  sha256,
  sqliteLockContention,
  storageError,
  withStorageLock,
} from './workflow-database.mjs'
import { managedRecordDirectory } from './workflow-record-paths.mjs'

const groupBytes = 64 * 1024,
  segmentBytes = 8 * 1024 * 1024
const empty = () => ({ version: 1, generations: [], objects: {} })
function hasExistingSegmentParts(dir) {
  for (const entry of fs.readdirSync(dir)) {
    if (/^part-[a-f0-9-]{36}$/.test(entry)) return true
  }
  return false
}
function manifest(dir) {
  const file = path.join(dir, 'manifest.json')
  let raw
  try {
    privateFile(file)
    raw = fs.readFileSync(file, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT') {
      if (hasExistingSegmentParts(dir)) {
        storageError('WORKFLOW_BACKUP_MANIFEST_MISSING')
      }
      return empty()
    }
    throw error
  }
  const { content, checksum } = JSON.parse(raw)
  if (content?.version !== 1 || sha256(JSON.stringify(content)) !== checksum)
    storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
  return content
}
const TRANSIENT_BACKUP_IO_CODES = new Set([
  'EIO',
  'EBUSY',
  'EMFILE',
  'ENFILE',
  'ENOSPC',
  'EACCES',
  'EPERM',
  'EAGAIN',
  'EWOULDBLOCK',
  'ENOMEM',
  'ETIMEDOUT',
  'EINTR',
  'ESTALE',
])

// Transient SQLite primary result codes (including extended variants via errcode & 255):
// SQLITE_PERM(3), SQLITE_BUSY(5), SQLITE_LOCKED(6), SQLITE_NOMEM(7),
// SQLITE_READONLY(8), SQLITE_IOERR(10), SQLITE_FULL(13), SQLITE_CANTOPEN(14).
const TRANSIENT_SQLITE_PRIMARY_ERRCODES = new Set([3, 5, 6, 7, 8, 10, 13, 14])
const FROM_DERIVE_PINS = Symbol('FROM_DERIVE_PINS')

function isTransientSqliteError(error) {
  if (!error || typeof error !== 'object') return false
  if (Number.isInteger(error.errcode)) {
    return TRANSIENT_SQLITE_PRIMARY_ERRCODES.has(error.errcode & 255)
  }
  return false
}

function isTransientBackupIoError(error) {
  if (!error || typeof error !== 'object') return false
  if (typeof error.code === 'string' && TRANSIENT_BACKUP_IO_CODES.has(error.code)) return true
  return isTransientSqliteError(error)
}

function publish(dir, content, onManifestRenamed) {
  const tmp = path.join(dir, '.manifest-' + randomUUID())
  let fd = fs.openSync(tmp, 'wx', 0o600)
  let renamed = false
  try {
    try {
      fs.writeFileSync(fd, JSON.stringify({ content, checksum: sha256(JSON.stringify(content)) }))
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = undefined
      fs.closeSync(cur)
    }
    atomicRename(tmp, path.join(dir, 'manifest.json'))
    renamed = true
    onManifestRenamed?.()
    directorySync(dir)
  } catch (error) {
    if (!renamed) {
      try { fs.unlinkSync(tmp) } catch {}
    }
    throw error
  }
}
function segment(dir, name) {
  if (!/^part-[a-f0-9-]{36}$/.test(name)) storageError('WORKFLOW_BACKUP_SEGMENT_INVALID')
  return path.join(dir, name)
}
function readBlock(dir, obj) {
  if (
    !obj ||
    !Number.isSafeInteger(obj.n) ||
    obj.n < 1 ||
    obj.n > groupBytes ||
    !Number.isSafeInteger(obj.at) ||
    obj.at < 0 ||
    obj.at + obj.n > segmentBytes
  )
    storageError('WORKFLOW_BACKUP_SEGMENT_INVALID')
  const fd = openNoFollow(segment(dir, obj.part), fs.constants.O_RDONLY)
  const bytes = Buffer.alloc(obj.n)
  try {
    let offset = 0
    while (offset < bytes.length) {
      const n = fs.readSync(fd, bytes, offset, bytes.length - offset, obj.at + offset)
      if (n <= 0) storageError('WORKFLOW_BACKUP_TRUNCATED')
      offset += n
    }
  } finally {
    fs.closeSync(fd)
  }
  return bytes
}
function xorBlocks(left, right) {
  if (left.length !== right.length) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
  const delta = Buffer.allocUnsafe(left.length)
  for (let i = 0; i < delta.length; i++) delta[i] = left[i] ^ right[i]
  return delta
}
function decodeFull(dir, object) {
  if (!object || object.base || ![0, 1].includes(object.codec)) storageError('WORKFLOW_BACKUP_BASE_INVALID')
  const bytes = readBlock(dir, object)
  return object.codec ? zstdDecompressSync(bytes, { maxOutputLength: groupBytes }) : bytes
}
function restoreBlock(dir, objects, key) {
  const row = objects[key]
  if (!row?.base) return decodeFull(dir, row)
  if (row.codec !== 2 || !/^[a-f0-9]{64}$/.test(row.base)) storageError('WORKFLOW_BACKUP_BASE_INVALID')
  const base = decodeFull(dir, objects[row.base])
  if (sha256(base) !== row.base) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
  const delta = zstdDecompressSync(readBlock(dir, row), { maxOutputLength: groupBytes })
  return xorBlocks(base, delta)
}
function writer(dir) {
  let fd,
    part,
    pos = 0
  const createdParts = new Set()
  function close() {
    if (fd !== undefined) {
      try {
        fs.fsyncSync(fd)
      } finally {
        fs.closeSync(fd)
        fd = undefined
      }
    }
  }
  function abort() {
    if (fd !== undefined) {
      const cur = fd
      fd = undefined
      try { fs.closeSync(cur) } catch {}
    }
  }
  return {
    createdParts,
    close,
    abort,
    add(bytes, codec) {
      if (fd === undefined || pos + bytes.length > segmentBytes) {
        close()
        part = 'part-' + randomUUID()
        fd = fs.openSync(segment(dir, part), 'wx', 0o600)
        createdParts.add(part)
        pos = 0
      }
      const at = pos
      fs.writeFileSync(fd, bytes)
      pos += bytes.length
      return { part, at, n: bytes.length, codec }
    }
  }
}
function clean(dir, content) {
  const used = new Set(Object.values(content.objects).map((o) => o.part))
  for (const file of fs.readdirSync(dir))
    if ((/^part-[a-f0-9-]{36}$/.test(file) && !used.has(file)) || /^\.manifest-[a-f0-9-]{36}$/.test(file))
      fs.unlinkSync(path.join(dir, file))
}
// SQLite snapshots the committed database, including WAL pages. The backup
// lock serializes generation publication and pin reclamation.
export function backupWorkflow(db) {
  if (db.inTransaction) storageError('WORKFLOW_BACKUP_WRITER_ACTIVE')
  const dir = path.join(db.directory, 'recovery')
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  if (!isRealPath(dir)) storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
  return withBackupLock(dir, () => {
    try {
      const result = capture(db, dir)
      reclaimPins(db, manifest(dir))
      return result
    } catch (error) {
      if (!error?.[FROM_DERIVE_PINS] && sqliteLockContention(error)) storageError('WORKFLOW_BACKUP_CHECKPOINT_BUSY')
      throw error
    }
  })
}
function withBackupLock(dir, operation) {
  return withStorageLock(
    path.join(dir, '.backup.lock'),
    false,
    0,
    'WORKFLOW_BACKUP_CHECKPOINT_BUSY',
    operation
  )
}
function deriveGenerationPins(dir, objects, gen) {
  if (
    !gen
    || !Array.isArray(gen.groups)
    || !Number.isSafeInteger(gen.bytes)
    || gen.bytes < 0
    || typeof gen.sha !== 'string'
    || !/^[a-f0-9]{64}$/.test(gen.sha)
    || !dir
    || !objects
  ) {
    storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
  }
  const temp = path.join(dir, '.snapshot-verify-' + randomUUID())
  let fd = fs.openSync(temp, 'wx', 0o600)
  const hash = createHash('sha256')
  let failed = false
  try {
    let size = 0
    for (const key of gen.groups) {
      const raw = restoreBlock(dir, objects, key)
      if (sha256(raw) !== key) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
      hash.update(raw)
      size += raw.length
      fs.writeFileSync(fd, raw)
    }
    if (size !== gen.bytes || hash.digest('hex') !== gen.sha) {
      storageError('WORKFLOW_BACKUP_CONTENT_CHANGED')
    }
    fs.closeSync(fd)
    fd = undefined
    const isLongWin32 = process.platform === 'win32' && temp.length >= 240
    const uri = pathToFileURL(temp)
    uri.search = isLongWin32 ? 'mode=ro&immutable=1&vfs=win32-longpath' : 'mode=ro&immutable=1'
    let snapshot
    try {
      snapshot = new DatabaseSync(uri.href, { readOnly: true })
    } catch (error) {
      const primary = Number.isInteger(error?.errcode) ? error.errcode & 255 : null
      if (isLongWin32 && (primary === 14 || primary === 10)) {
        snapshot = new DatabaseSync(path.win32.toNamespacedPath(temp), { readOnly: true })
      } else {
        throw error
      }
    }
    try {
      const rows = snapshot.prepare(
        'SELECT DISTINCT i.sha, i.pin, i.size FROM images i JOIN layout_images l ON l.image=i.id ORDER BY i.sha'
      ).all()
      if (
        rows.some(
          row =>
            row.pin !== row.sha
            || !/^[a-f0-9]{64}$/.test(row.sha)
            || !Number.isSafeInteger(row.size)
            || row.size < 0,
        )
      ) {
        storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
      }
      return rows
    } finally {
      snapshot.close()
    }
  } catch (error) {
    failed = true
    if (isTransientBackupIoError(error) && typeof error === 'object' && error !== null) {
      try {
        Object.defineProperty(error, FROM_DERIVE_PINS, { value: true, configurable: true })
      } catch {}
    }
    throw error
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
    try {
      fs.unlinkSync(temp)
    } catch (unlinkError) {
      if (unlinkError?.code !== 'ENOENT' && !failed) throw unlinkError
    }
  }
}

function verifyPinsForGenerations(
  workflowDir,
  candidateGenerations,
  incomingReachableRows = [],
  { backupDir = null, objects = null, derivedPinsCache = null } = {},
) {
  const expectedSizeBySha = new Map()
  const requiredPins = new Set()
  const registerRow = row => {
    if (!/^[a-f0-9]{64}$/.test(row.sha) || row.pin !== row.sha) {
      storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    }
    requiredPins.add(row.sha)
    if (Number.isSafeInteger(row.size) && row.size >= 0) {
      const prev = expectedSizeBySha.get(row.sha)
      if (prev !== undefined && prev !== row.size) {
        storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
      }
      expectedSizeBySha.set(row.sha, row.size)
    }
  }
  for (const row of incomingReachableRows) {
    registerRow(row)
  }
  for (const gen of candidateGenerations) {
    if (!gen) storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    if (gen.pins === undefined || gen.pins === null) {
      const cacheKey = typeof gen.id === 'string' && gen.id ? gen.id : null
      let derivedRows = cacheKey && derivedPinsCache?.has(cacheKey)
        ? derivedPinsCache.get(cacheKey)
        : null
      if (!derivedRows) {
        derivedRows = deriveGenerationPins(backupDir, objects, gen)
        if (cacheKey && derivedPinsCache) derivedPinsCache.set(cacheKey, derivedRows)
      }
      for (const row of derivedRows) registerRow(row)
      continue
    }
    if (!Array.isArray(gen.pins)) storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    for (const sha of gen.pins) {
      if (typeof sha !== 'string' || !/^[a-f0-9]{64}$/.test(sha)) {
        storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
      }
      requiredPins.add(sha)
    }
  }
  if (!requiredPins.size) return
  const pinDir = path.join(workflowDir, 'media-pins')
  const pinDirStat = fs.lstatSync(pinDir, { throwIfNoEntry: false })
  if (!pinDirStat) storageError('WORKFLOW_BACKUP_PIN_MISSING')
  if (pinDirStat.isSymbolicLink() || !pinDirStat.isDirectory() || !isRealPath(pinDir)) {
    storageError('WORKFLOW_BACKUP_PIN_CHANGED')
  }
  for (const sha of requiredPins) {
    const pin = path.join(pinDir, sha)
    const pinStat = fs.lstatSync(pin, { throwIfNoEntry: false })
    if (!pinStat) storageError('WORKFLOW_BACKUP_PIN_MISSING')
    if (pinStat.isSymbolicLink()) storageError('WORKFLOW_BACKUP_PIN_CHANGED')
    if (!pinStat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    let handle
    try {
      handle = openNoFollow(pin, fs.constants.O_RDONLY)
    } catch (error) {
      if (isTransientBackupIoError(error)) throw error
      if (error.code === 'ENOENT') storageError('WORKFLOW_BACKUP_PIN_MISSING')
      if (error.code === 'ELOOP') storageError('WORKFLOW_BACKUP_PIN_CHANGED')
      throw error
    }
    try {
      if (!isRealPath(pin)) storageError('WORKFLOW_BACKUP_PIN_CHANGED')
      const stat = fs.fstatSync(handle)
      if (!stat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      const expectedSize = expectedSizeBySha.get(sha)
      if (expectedSize !== undefined && stat.size !== expectedSize) {
        storageError('WORKFLOW_BACKUP_PIN_CHANGED')
      }
      if (sha256(fs.readFileSync(handle)) !== sha) storageError('WORKFLOW_BACKUP_PIN_CHANGED')
    } finally {
      fs.closeSync(handle)
    }
  }
}

function selectRetainedPriorGenerations(workflowDir, backupDir, objects, priorGenerations, derivedPinsCache) {
  const kept = []
  for (const gen of priorGenerations) {
    try {
      verifyPinsForGenerations(workflowDir, [gen], [], { backupDir, objects, derivedPinsCache })
      kept.push(gen)
    } catch (error) {
      if (isTransientBackupIoError(error)) throw error
      // Only drop a prior generation whose physical media pin was removed
      // (e.g., unreferenced attachment deleted), so healthy older generations
      // are preserved instead of evicted in favor of an unrestorable generation.
      // Tampered/symlinked/unsafe pins and invalid manifests still fail closed.
      if (error?.code === 'WORKFLOW_BACKUP_PIN_MISSING') continue
      throw error
    }
  }
  return kept
}

function capture(db, dir) {
  db.check()
  for (const name of fs.readdirSync(dir)) {
    if (/^\.snapshot-(?:verify-)?[a-f0-9-]{36}$/.test(name)) fs.unlinkSync(path.join(dir, name))
  }
  const image = path.join(dir, '.snapshot-' + randomUUID())
  const sqliteImage = process.platform === 'win32' && image.length >= 240 ? path.win32.toNamespacedPath(image) : image
  const temp = fs.openSync(image, 'wx', 0o600)
  fs.closeSync(temp)
  try {
    db.q('VACUUM INTO ?').run(sqliteImage)
    // Prune unreachable orphan image rows inside the isolated snapshot before
    // hashing and storing it, so every `images` row in the backed-up DB matches
    // the manifest `pins` set and cannot reference a later-reclaimed media pin.
    const snapshot = new DatabaseSync(sqliteImage)
    let reachableRows
    let pins
    try {
      snapshot.exec('PRAGMA journal_mode=MEMORY; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF')
      const pruned = snapshot.prepare(
        'DELETE FROM images WHERE NOT EXISTS (SELECT 1 FROM layout_images WHERE image=images.id)'
      ).run()
      if (pruned.changes > 0) {
        snapshot.exec('VACUUM')
      }
      reachableRows = snapshot.prepare(
        'SELECT DISTINCT i.sha, i.pin, i.size FROM images i JOIN layout_images l ON l.image=i.id ORDER BY i.sha'
      ).all()
      if (reachableRows.some(row => row.pin !== row.sha || !/^[a-f0-9]{64}$/.test(row.sha))) {
        storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
      }
      const reachable = reachableRows.map(row => row.sha)
      const stored = snapshot.prepare('SELECT DISTINCT sha FROM images ORDER BY sha').all().map(row => row.sha)
      if (reachable.length !== stored.length || reachable.some((sha, index) => sha !== stored[index])) {
        storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
      }
      pins = stored
    } finally { snapshot.close() }
    const state = manifest(dir)
    const derivedPinsCache = new Map()
    // Verify incoming snapshot media pins (always fail closed) and filter prior
    // generations by media-pin health BEFORE writing backup blocks or publishing,
    // so rotation never evicts an older healthy generation while retaining a
    // generation with missing media (and never drops generations on transient EIO).
    verifyPinsForGenerations(db.directory, [{ pins }], reachableRows)
    const retainedPrior = selectRetainedPriorGenerations(db.directory, dir, state.objects, state.generations, derivedPinsCache)
    clean(dir, state)
    const out = writer(dir),
      hash = createHash('sha256'),
      groups = []
    const verifiedExistingKeys = new Set()
    const writtenInThisCapture = new Set()
    let bytes = 0,
      newGroups = 0,
      fullRepresentationBytes = 0
    let generation = null
    let manifestPublished = false
    let captureWriteOk = false
    try {
      const fd = openNoFollow(image, fs.constants.O_RDONLY)
      try {
        const buf = Buffer.alloc(groupBytes)
        for (let n; (n = fs.readSync(fd, buf, 0, buf.length, null)) > 0; ) {
          const raw = buf.subarray(0, n),
            key = sha256(raw)
          hash.update(raw)
          bytes += n
          groups.push(key)
          if (writtenInThisCapture.has(key) || verifiedExistingKeys.has(key)) continue
          let selfHealed = false
          if (state.objects[key]) {
            let retainedIntact = false
            try {
              const decoded = restoreBlock(dir, state.objects, key)
              retainedIntact = decoded.length === raw.length && sha256(decoded) === key && decoded.equals(raw)
            } catch (error) {
              if (isTransientBackupIoError(error)) throw error
              retainedIntact = false
            }
            if (retainedIntact) {
              verifiedExistingKeys.add(key)
              continue
            }
            // Retained segment block is corrupted or unreadable: self-heal by writing
            // the freshly verified live block as a full (non-delta) block in `out`.
            delete state.objects[key]
            selfHealed = true
          }
          const compressed = zstdCompressSync(raw),
            codec = compressed.length < raw.length
          const full = codec ? compressed : raw
          if (!selfHealed) {
            const priorKey = state.generations[0]?.groups[groups.length - 1]
            const prior = state.objects[priorKey]
            const baseKey = prior?.base ?? priorKey
            if (baseKey && state.objects[baseKey]) {
              let base = null
              try {
                const candidate = decodeFull(dir, state.objects[baseKey])
                if (sha256(candidate) === baseKey) base = candidate
              } catch (error) {
                if (isTransientBackupIoError(error)) throw error
                base = null
              }
              if (base && base.length === raw.length) {
                const diff = zstdCompressSync(xorBlocks(raw, base))
                if (diff.length + 128 < full.length * 0.85) {
                  state.objects[key] = { ...out.add(diff, 2), base: baseKey, fullLength: full.length }
                }
              }
            }
          }
          state.objects[key] ??= out.add(full, codec ? 1 : 0)
          writtenInThisCapture.add(key)
          newGroups++
        }
        captureWriteOk = true
      } finally {
        fs.closeSync(fd)
        if (captureWriteOk) out.close()
        else out.abort()
      }
      generation = { id: randomUUID(), sha: hash.digest('hex'), bytes, groups, pins }
      state.generations = [generation, ...retainedPrior].slice(0, 2)
      const retained = new Set()
      for (const retainedGen of state.generations) {
        if (!Array.isArray(retainedGen?.groups)) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
        for (const key of retainedGen.groups) {
          if (!state.objects[key]) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
          retained.add(key)
        }
      }
      fullRepresentationBytes = Array.from(
        retained,
        (key) => state.objects[key].fullLength ?? state.objects[key].n
      ).reduce((a, b) => a + b, 0)
      for (const key of [...retained]) {
        const base = state.objects[key]?.base
        if (base) {
          if (!state.objects[base]) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
          retained.add(base)
        }
      }
      for (const key of Object.keys(state.objects)) if (!retained.has(key)) delete state.objects[key]
      // Verify EVERY reachable block across ALL retained generations (including
      // older retained generations and all delta bases) BEFORE publishing the new
      // manifest or evicting any older healthy generation. Never classify transient
      // I/O failures (EIO/EBUSY/EMFILE/ENOSPC/EACCES/ESTALE/EINTR/EWOULDBLOCK) as corruption.
      for (const key of retained) {
        let decoded
        try {
          decoded = restoreBlock(dir, state.objects, key)
        } catch (error) {
          if (isTransientBackupIoError(error)) throw error
          if (error?.code === 'WORKFLOW_BACKUP_BLOCK_CHANGED') throw error
          storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
        }
        if (sha256(decoded) !== key) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
      }
      db.check()
      verifyPinsForGenerations(db.directory, state.generations, reachableRows, {
        backupDir: dir,
        objects: state.objects,
        derivedPinsCache,
      })
      publish(dir, state, () => { manifestPublished = true })
    } catch (error) {
      if (!manifestPublished) {
        for (const createdPart of out.createdParts) {
          try { fs.unlinkSync(segment(dir, createdPart)) } catch {}
        }
      }
      throw error
    }
    clean(dir, state)
    const parts = Map.groupBy(Object.entries(state.objects), (entry) => entry[1].part)
    for (const [part, entries] of parts) {
      const used = entries.reduce((n, [, o]) => n + o.n, 0)
      if (used >= privateFile(segment(dir, part)).size) continue
      const nextObjects = { ...state.objects }
      const compact = writer(dir)
      let compactManifestPublished = false
      let compactWriteOk = false
      try {
        try {
          for (const [key, old] of entries) {
            const relocated = compact.add(readBlock(dir, old), old.codec)
            nextObjects[key] = { ...old, ...relocated }
          }
          compactWriteOk = true
        } finally {
          if (compactWriteOk) compact.close()
          else compact.abort()
        }
        // Verify EVERY relocated block in the compacted segment decodes cleanly
        // to its exact SHA-256 key BEFORE publishing the replacement manifest or
        // deleting the original healthy segment.
        for (const [key] of entries) {
          const decoded = restoreBlock(dir, nextObjects, key)
          if (sha256(decoded) !== key) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
        }
        directorySync(dir)
        const nextState = { ...state, objects: nextObjects }
        publish(dir, nextState, () => {
          compactManifestPublished = true
          state.objects = nextObjects
        })
      } catch (error) {
        if (!compactManifestPublished) {
          for (const createdPart of compact.createdParts) {
            try { fs.unlinkSync(segment(dir, createdPart)) } catch {}
          }
        }
        throw error
      }
      clean(dir, state)
    }
    return {
      generation: generation.id,
      sha: generation.sha,
      bytes,
      newGroups,
      fullRepresentationBytes,
      storedBlockBytes: Object.values(state.objects).reduce((sum, o) => sum + o.n, 0),
      deltaGroups: Object.values(state.objects).filter((o) => o.base).length,
      groups: groups.length,
      retained: state.generations.length
    }
  } finally {
    fs.unlinkSync(image)
  }
}
function reclaimPins(db, state) {
  const pinDirectory = path.join(db.directory, 'media-pins')
  if (!fs.existsSync(pinDirectory) || state.generations.some((g) => !Array.isArray(g.pins))) return
  const retained = new Set(state.generations.flatMap((g) => g.pins))
  // First commit the removable row set (only if orphans exist). A crash between
  // phases leaves only an extra link.
  if (db.q('SELECT 1 FROM images WHERE NOT EXISTS (SELECT 1 FROM layout_images WHERE image=images.id) LIMIT 1').get()) {
    db.transaction(() =>
      db.q('DELETE FROM images WHERE NOT EXISTS (SELECT 1 FROM layout_images WHERE image=images.id)').run()
    )
  }
  db.transaction(() => {
    for (const sha of fs.readdirSync(pinDirectory)) {
      if (
        !/^[0-9a-f]{64}$/.test(sha) ||
        retained.has(sha) ||
        db.q('SELECT 1 FROM images WHERE sha=?').get(sha)
      )
        continue
      fs.unlinkSync(path.join(pinDirectory, sha))
    }
  })
}
// The caller chooses a new destination beside the original persistent media pins.
// Never overwrite an existing database, even when a second restorer is racing.
export function restoreWorkflow(dir, destination, generation) {
  if (!isRealPath(dir)) storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
  return withBackupLock(dir, () => restoreLocked(dir, destination, generation))
}
function verifyRestorePins(parent, requiredPins) {
  if (!requiredPins.length) return
  const pinDir = path.join(parent, 'media-pins')
  const pinDirStat = fs.lstatSync(pinDir, { throwIfNoEntry: false })
  if (pinDirStat) {
    if (pinDirStat.isSymbolicLink() || !isRealPath(pinDir)) {
      storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
    }
    if (!pinDirStat.isDirectory()) {
      storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
  }
  for (const entry of requiredPins) {
    const sha = typeof entry === 'string' ? entry : entry.sha
    const expectedSize = typeof entry === 'string' ? undefined : entry.size
    if (!/^[a-f0-9]{64}$/.test(sha)) storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    const pin = path.join(pinDir, sha)
    const pinStat = fs.lstatSync(pin, { throwIfNoEntry: false })
    if (pinStat && !pinStat.isSymbolicLink() && !pinStat.isFile()) {
      storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    const handle = openNoFollow(pin, fs.constants.O_RDONLY)
    try {
      const stat = fs.fstatSync(handle)
      if (!stat.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (
        !isRealPath(pin) ||
        (expectedSize !== undefined && stat.size !== expectedSize) ||
        sha256(fs.readFileSync(handle)) !== sha
      ) {
        storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      }
    } finally {
      fs.closeSync(handle)
    }
  }
}
// Legacy-compatible callers enumerate role and attempt directories physically. The
// authoritative records are virtual, so an offline restore can recreate empty
// directory scaffolding from its own verified database without copying a sidecar tree.
function prepareRestoredImage(image, parent, declaredPins) {
  const isLongWin32 = process.platform === 'win32' && image.length >= 240
  const uri = pathToFileURL(image)
  uri.search = isLongWin32 ? 'mode=ro&immutable=1&vfs=win32-longpath' : 'mode=ro&immutable=1'
  let snapshot
  try {
    snapshot = new DatabaseSync(uri.href, { readOnly: true })
  } catch (error) {
    const primary = Number.isInteger(error?.errcode) ? error.errcode & 255 : null
    if (isLongWin32 && (primary === 14 || primary === 10)) {
      snapshot = new DatabaseSync(path.win32.toNamespacedPath(image), { readOnly: true })
    } else {
      throw error
    }
  }
  let hasOrphanImages = false
  let reachableRows = []
  const recordParents = []
  try {
    reachableRows = snapshot.prepare(
      'SELECT DISTINCT i.sha, i.pin, i.size FROM images i JOIN layout_images l ON l.image=i.id ORDER BY i.sha'
    ).all()
    if (
      reachableRows.some(
        row =>
          row.pin !== row.sha ||
          !/^[a-f0-9]{64}$/.test(row.sha) ||
          !Number.isSafeInteger(row.size) ||
          row.size < 0,
      )
    ) {
      storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    }
    const reachablePins = reachableRows.map(row => row.sha)
    if (Array.isArray(declaredPins)) {
      const manifestPins = [...new Set(declaredPins)].sort()
      if (reachablePins.length !== manifestPins.length || reachablePins.some((sha, index) => sha !== manifestPins[index])) {
        storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
      }
    } else if (declaredPins !== undefined && declaredPins !== null) {
      storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
    }
    hasOrphanImages = Boolean(
      snapshot.prepare(
        'SELECT 1 FROM images WHERE NOT EXISTS (SELECT 1 FROM layout_images WHERE image=images.id) LIMIT 1'
      ).get()
    )
    for (const { parent: recordParent } of snapshot.prepare('SELECT DISTINCT parent FROM files').iterate()) {
      if (!managedRecordDirectory(recordParent)) continue
      for (const part of recordParent.split('/')) {
        if (!part || part === '.' || part === '..' || part.includes('\0'))
          storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
      }
      recordParents.push(recordParent)
    }
  } finally {
    snapshot.close()
  }
  // Verify every reachable pin derived from the verified staged snapshot DB
  // (mandatory for legacy generations whose manifest lacks `pins`, and verifies
  // exact file size + SHA-256 for all generations before publishing).
  verifyRestorePins(parent, reachableRows)
  if (hasOrphanImages) {
    // Recoverable older v1 snapshots may carry unreachable orphan rows in
    // `images` whose pins were already reclaimed. Prune them cleanly on the
    // staged database before final publication.
    const sqliteStaged = process.platform === 'win32' && image.length >= 240 ? path.win32.toNamespacedPath(image) : image
    const staged = new DatabaseSync(sqliteStaged)
    try {
      staged.exec('PRAGMA journal_mode=MEMORY; PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF')
      staged.prepare(
        'DELETE FROM images WHERE NOT EXISTS (SELECT 1 FROM layout_images WHERE image=images.id)'
      ).run()
      const remaining = staged.prepare('SELECT DISTINCT sha FROM images ORDER BY sha').all().map(row => row.sha)
      const reachable = staged.prepare(
        'SELECT DISTINCT i.sha FROM images i JOIN layout_images l ON l.image=i.id ORDER BY i.sha'
      ).all().map(row => row.sha)
      if (remaining.length !== reachable.length || remaining.some((sha, index) => sha !== reachable[index])) {
        storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
      }
    } finally {
      staged.close()
    }
    const syncFd = openNoFollow(image, process.platform === 'win32' ? fs.constants.O_RDWR : fs.constants.O_RDONLY)
    try {
      fs.fsyncSync(syncFd)
    } finally {
      fs.closeSync(syncFd)
    }
  }
  return recordParents
}
function createRecordDirectories(root, recordParents, created) {
  const verified = new Set()
  for (const parent of recordParents) {
    let dir = root
    for (const part of parent.split('/')) {
      if (!part || part === '.' || part === '..' || part.includes('\0'))
        storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
      dir = path.join(dir, part)
      if (verified.has(dir)) continue
      let existing = fs.lstatSync(dir, { throwIfNoEntry: false })
      if (!existing) {
        try {
          fs.mkdirSync(dir, { mode: 0o700 })
          created.push(dir)
        } catch (error) {
          if (error.code !== 'EEXIST') throw error
        }
        existing = fs.lstatSync(dir)
      }
      if (!existing.isDirectory() || existing.isSymbolicLink())
        storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
      verified.add(dir)
    }
  }
}
function restoreLocked(dir, destination, generation) {
  const state = manifest(dir),
    g = generation ? state.generations.find((row) => row.id === generation) : state.generations[0]
  if (!g) storageError('WORKFLOW_BACKUP_GENERATION_MISSING')
  const parent = path.dirname(destination)
  if (!isRealPath(parent)) storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
  reconcileStrandedRestoreHardLinks(parent, destination)
  if (fs.lstatSync(destination, { throwIfNoEntry: false })) storageError('EEXIST')
  if (Array.isArray(g.pins)) {
    verifyRestorePins(parent, g.pins)
  } else if (g.pins !== undefined && g.pins !== null) {
    storageError('WORKFLOW_BACKUP_MANIFEST_INVALID')
  }
  const temp = path.join(parent, '.restore-' + randomUUID() + '.tmp')
  let fd = fs.openSync(temp, 'wx', 0o600)
  const hash = createHash('sha256')
  let published = false
  let restoreError = null
  try {
    let size = 0
    for (const key of g.groups) {
      const raw = restoreBlock(dir, state.objects, key)
      if (sha256(raw) !== key) storageError('WORKFLOW_BACKUP_BLOCK_CHANGED')
      hash.update(raw)
      size += raw.length
      fs.writeFileSync(fd, raw)
    }
    if (size !== g.bytes || hash.digest('hex') !== g.sha) storageError('WORKFLOW_BACKUP_CONTENT_CHANGED')
    fs.fsyncSync(fd)
    fs.closeSync(fd)
    fd = undefined
    const recordParents = prepareRestoredImage(temp, parent, g.pins)
    const openLock = path.join(parent, '.workflow-open.lock')
    withStorageLock(
      openLock,
      false,
      3000,
      'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
      () => {
        if (!isRealPath(parent)) storageError('WORKFLOW_BACKUP_DIRECTORY_INVALID')
        reconcileStrandedRestoreHardLinks(parent, destination)
        if (fs.lstatSync(destination, { throwIfNoEntry: false })) storageError('EEXIST')
        for (const suffix of ['-wal', '-shm', '-journal', '.lock']) {
          const sidecar = destination + suffix
          if (sidecar === openLock) continue
          if (fs.lstatSync(sidecar, { throwIfNoEntry: false })) {
            storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          }
        }
        const created = []
        try {
          createRecordDirectories(parent, recordParents, created)
          for (const createdDir of created) directorySync(path.dirname(createdDir))
          atomicPublishExclusive(temp, destination, { onPublished: () => { published = true } })
        } catch (error) {
          if (!published) {
            for (const createdDir of created.reverse()) {
              try {
                fs.rmdirSync(createdDir)
              } catch (rmError) {
                if (!['ENOENT', 'ENOTEMPTY'].includes(rmError.code)) throw rmError
              }
            }
          }
          throw error
        }
      },
    )
  } catch (error) {
    restoreError = error
    throw error
  } finally {
    if (fd !== undefined) fs.closeSync(fd)
    // Always attempt to unlink the staged temp file (never `destination`)
    // regardless of `published`, retrying briefly on EBUSY so `destination`
    // is never stranded with nlink === 2 after a hard-link publish.
    let unlinkedInFinally = false
    for (let attempt = 0; ; attempt++) {
      try {
        fs.unlinkSync(temp)
        unlinkedInFinally = true
        break
      } catch (error) {
        if (error?.code === 'ENOENT') break
        if (error?.code === 'EBUSY' && attempt < 5) {
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * 2 ** attempt)
          continue
        }
        if (!restoreError) throw error
        break
      }
    }
    if (published && unlinkedInFinally) {
      try { directorySync(parent) } catch {}
    }
    for (const suffix of ['-wal', '-shm', '-journal']) {
      try { fs.unlinkSync(temp + suffix) } catch {}
    }
  }
  return g.id
}
