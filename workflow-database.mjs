// SPDX-License-Identifier: GPL-3.0-only
import { documentKind, childSpans } from './workflow-format.mjs'
import { AsyncLocalStorage } from 'node:async_hooks'
import { DatabaseSync } from 'node:sqlite'
import { createHash } from 'node:crypto'
import { zstdCompressSync, zstdDecompressSync } from 'node:zlib'
import { digest } from 'unitflow-core/graph'
import {
  isRealPath,
  openNoFollow,
  assertNoReparse,
  assertDirectoryChain,
  logicalKey as canonicalKey,
  ordinaryPath,
  resolveDiskCanonicalCase,
  syncDirectory,
} from './platform/fs.mjs'
import { expandDarwinVerifiedPathSpellings, expandWindowsPathSpellings, windowsRootDirSpellingPairs } from './platform/store.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import { isMainThread, workerData } from 'node:worker_threads'

const txContext = new AsyncLocalStorage()
const openWritableDbCountByFile = new Map()
const INTERNAL_LEDGER_PREFIX = '.unitflow-ledger/'
const LEDGER_STATE_KEY = '.unitflow-ledger/state'
const LEDGER_WITNESS_KEY = '.unitflow-ledger/witness'

function assertNotRejectedAsync(start = txContext.getStore()) {
  for (let scope = start; scope; scope = scope.parent) {
    if (scope.rejectedAsync) {
      storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    }
  }
}

function storageDocumentKind(name, { publicBlob = false } = {}) {
  if (name === LEDGER_STATE_KEY || (name.startsWith(INTERNAL_LEDGER_PREFIX) && name.endsWith('/state'))) return 'graph'
  if (name === LEDGER_WITNESS_KEY || (name.startsWith(INTERNAL_LEDGER_PREFIX) && name.endsWith('/witness'))) return 'witness'
  if (publicBlob && (name === 'graph/state' || name === 'graph/witness')) return undefined
  return documentKind(name)
}

function isForbiddenTxLifecycleProp(prop) {
  return (
    prop === 'close'
    || prop === 'open'
    || prop === Symbol.dispose
    || (Symbol.asyncDispose !== undefined && prop === Symbol.asyncDispose)
  )
}

function isForbiddenStatementLifecycleProp(prop) {
  return (
    prop === 'close'
    || prop === Symbol.dispose
    || (Symbol.asyncDispose !== undefined && prop === Symbol.asyncDispose)
  )
}

function wrapGuardedStatement(statement, check) {
  const guardedStmt = new Proxy(statement, {
    get(target, prop) {
      if (isForbiddenStatementLifecycleProp(prop)) {
        return () => {
          check()
          storageError('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
        }
      }
      if (prop === 'valueOf') {
        return () => {
          check()
          return guardedStmt
        }
      }
      const value = Reflect.get(target, prop, target)
      if (typeof value !== 'function') return value
      if (prop === 'run' || prop === 'get' || prop === 'all') {
        return (...args) => {
          check()
          const result = value.apply(target, args)
          return result === target ? guardedStmt : result
        }
      }
      if (prop === 'iterate') {
        return (...args) => {
          check()
          const iter = value.apply(target, args)
          return {
            [Symbol.iterator]() { return this },
            next(...nextArgs) {
              check()
              return iter.next(...nextArgs)
            },
            return(...retArgs) {
              return iter.return(...retArgs)
            },
            throw(...errArgs) {
              return iter.throw(...errArgs)
            },
          }
        }
      }
      return (...args) => {
        check()
        const result = value.apply(target, args)
        return result === target ? guardedStmt : result
      }
    },
  })
  return guardedStmt
}

function wrapGuardedTagStore(tagStore, guardedDb, check) {
  const guardedTag = new Proxy(tagStore, {
    get(target, prop) {
      if (prop === 'valueOf') {
        return () => {
          check()
          return guardedTag
        }
      }
      if (prop === 'db') {
        check()
        return guardedDb
      }
      const value = Reflect.get(target, prop, target)
      if (typeof value !== 'function') return value
      if (prop === 'iterate') {
        return (...args) => {
          check()
          const iter = value.apply(target, args)
          return {
            [Symbol.iterator]() { return this },
            next(...nextArgs) {
              check()
              return iter.next(...nextArgs)
            },
            return(...retArgs) {
              return iter.return(...retArgs)
            },
            throw(...errArgs) {
              return iter.throw(...errArgs)
            },
          }
        }
      }
      return (...args) => {
        check()
        const result = value.apply(target, args)
        return result === target ? guardedTag : result
      }
    },
  })
  return guardedTag
}

function wrapGuardedDatabase(rawDb, check = assertNotRejectedAsync, { blockLifecycle = false } = {}) {
  const guarded = new Proxy(rawDb, {
    get(target, prop) {
      if (blockLifecycle && isForbiddenTxLifecycleProp(prop)) {
        return () => {
          check()
          storageError('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
        }
      }
      if (prop === 'valueOf') {
        return () => {
          check()
          return guarded
        }
      }
      const value = Reflect.get(target, prop, target)
      if (typeof value !== 'function') return value
      if (prop === 'prepare') {
        return (...args) => {
          check()
          return wrapGuardedStatement(value.apply(target, args), check)
        }
      }
      if (prop === 'createTagStore') {
        return (...args) => {
          check()
          return wrapGuardedTagStore(value.apply(target, args), guarded, check)
        }
      }
      return (...args) => {
        check()
        const result = value.apply(target, args)
        return result === target ? guarded : result
      }
    },
  })
  return guarded
}

export const sha256 = (data) => createHash('sha256').update(data).digest('hex')
export function storageError(code) {
  throw Object.assign(new Error(code), { code })
}
export function sqliteLockContention(error) {
  const code = Number.isInteger(error?.errcode) ? error.errcode & 255 : null
  return code === 5 || code === 6
}
const word = new Uint32Array(256)
let seed = 11711
for (let i = 0; i < word.length; i++) {
  seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
  word[i] = seed
}
const schema = `
CREATE TABLE instance(id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT NOT NULL);
CREATE TABLE chunks(id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE, codec INTEGER NOT NULL, data BLOB NOT NULL);
CREATE TABLE layouts(id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE, entries BLOB NOT NULL);
CREATE TABLE documents(id INTEGER PRIMARY KEY, sha TEXT NOT NULL UNIQUE, size INTEGER NOT NULL);
CREATE TABLE spans(doc INTEGER NOT NULL REFERENCES documents ON DELETE CASCADE, at INTEGER NOT NULL,
  layout INTEGER NOT NULL REFERENCES layouts, PRIMARY KEY(doc,at)) WITHOUT ROWID;
CREATE INDEX spans_layout ON spans(layout);
CREATE TABLE members(layout INTEGER NOT NULL REFERENCES layouts ON DELETE CASCADE, chunk INTEGER NOT NULL REFERENCES chunks,
 PRIMARY KEY(layout,chunk)) WITHOUT ROWID;
CREATE INDEX members_chunk ON members(chunk);
CREATE TABLE nested(layout INTEGER NOT NULL REFERENCES layouts ON DELETE CASCADE, child INTEGER NOT NULL REFERENCES documents,
 PRIMARY KEY(layout,child)) WITHOUT ROWID;
CREATE INDEX nested_child ON nested(child);
CREATE TABLE versions(kind TEXT NOT NULL,doc INTEGER NOT NULL REFERENCES documents ON DELETE CASCADE,PRIMARY KEY(kind,doc)) WITHOUT ROWID;
CREATE TABLE files(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
  generation INTEGER NOT NULL, updated INTEGER NOT NULL, origin TEXT NOT NULL DEFAULT 'public') WITHOUT ROWID;
CREATE INDEX file_directory ON files(parent,name);
CREATE TABLE display_index(name TEXT PRIMARY KEY REFERENCES files(name) ON DELETE CASCADE,id TEXT NOT NULL UNIQUE,
 recorded_key TEXT NOT NULL,seq INTEGER NOT NULL,rev INTEGER NOT NULL,state TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX display_seq ON display_index(seq);
CREATE INDEX display_rev ON display_index(rev);
CREATE INDEX display_key ON display_index(recorded_key,seq);
CREATE INDEX display_state ON display_index(state);
CREATE TABLE state_history(series TEXT NOT NULL, ordinal INTEGER NOT NULL, rev INTEGER NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
  PRIMARY KEY(series,ordinal)) WITHOUT ROWID;
CREATE INDEX history_revision ON state_history(series,rev,ordinal);
CREATE INDEX files_doc ON files(doc); CREATE INDEX history_doc ON state_history(doc);
CREATE TABLE streams(name TEXT PRIMARY KEY,size INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE stream_parts(name TEXT NOT NULL REFERENCES streams, at INTEGER NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
 PRIMARY KEY(name,at)) WITHOUT ROWID;
CREATE INDEX stream_doc ON stream_parts(doc);
CREATE TABLE images(id INTEGER PRIMARY KEY, sha TEXT NOT NULL UNIQUE, size INTEGER NOT NULL, pin TEXT NOT NULL);
CREATE TABLE layout_images(layout INTEGER NOT NULL REFERENCES layouts ON DELETE CASCADE, image INTEGER NOT NULL REFERENCES images,
 PRIMARY KEY(layout,image)) WITHOUT ROWID;
CREATE INDEX layout_images_image ON layout_images(image);
CREATE TABLE blob_tombstones(name TEXT PRIMARY KEY) WITHOUT ROWID;
PRAGMA application_id=1146308663; PRAGMA user_version=1;
`
const STRANDED_RESTORE_ALIAS_RE = /^\.restore-[0-9a-f-]+(?:\.tmp)?$/

export function reconcileStrandedRestoreHardLinks(directory, destination) {
  if (typeof directory !== 'string' || typeof destination !== 'string') return false
  const destStat = fs.lstatSync(destination, { throwIfNoEntry: false, bigint: true })
  if (!destStat || destStat.isSymbolicLink() || !destStat.isFile() || destStat.nlink <= 1n) {
    return false
  }
  if (!isRealPath(directory)) return false
  let entries
  try {
    entries = fs.readdirSync(directory)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
    throw error
  }
  const resolvedDest = path.resolve(destination)
  let unlinkedAny = false
  for (const name of entries) {
    if (!STRANDED_RESTORE_ALIAS_RE.test(name)) continue
    const candidate = path.join(directory, name)
    if (path.resolve(candidate) === resolvedDest) continue
    const candStat = fs.lstatSync(candidate, { throwIfNoEntry: false, bigint: true })
    if (!candStat || candStat.isSymbolicLink() || !candStat.isFile()) continue
    if (!same(destStat, candStat)) continue
    for (let attempt = 0; ; attempt++) {
      try {
        fs.unlinkSync(candidate)
        unlinkedAny = true
        break
      } catch (error) {
        if (error?.code === 'ENOENT') break
        if (error?.code === 'EBUSY' && attempt < 5) {
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * 2 ** attempt)
          continue
        }
        throw error
      }
    }
  }
  if (unlinkedAny) {
    syncDirectory(directory)
  }
  return unlinkedAny
}

export function privateFile(file, options, unsafe = 'WORKFLOW_STORAGE_UNSAFE_FILE') {
  const stat = fs.lstatSync(file, options)
  assertNoReparse(file)
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== (options?.bigint ? 1n : 1))
    storageError(unsafe)
  return stat
}
// Only SQLite opens an existing database or guard. Even a brief raw-fd
// inspection can release another connection's POSIX locks in this process.
export function openPrivateDatabase(file, { empty = false, unsafe, readOnly = false, immutable = false } = {}) {
  assertDirectoryChain(path.dirname(file))
  const isReadOnly = Boolean(readOnly)
  const prior = fs.lstatSync(file, { throwIfNoEntry: false, bigint: true })
  if (isReadOnly && !prior) {
    throw Object.assign(new Error(`ENOENT: no such file or directory, open '${file}'`), { code: 'ENOENT' })
  }
  function verify() {
    const current = privateFile(file, { bigint: true }, unsafe)
    if (prior && !same(prior, current)) storageError('WORKFLOW_STORAGE_IDENTITY_CHANGED')
    if (empty && current.size !== 0n) storageError('WORKFLOW_STORAGE_INVALID_LOCK')
  }
  if (prior) verify()
  const sqliteTarget = process.platform === 'win32' && typeof file === 'string' && file.length >= 240 && !file.startsWith('\\\\?\\')
    ? path.win32.toNamespacedPath(file) : file
  const db = isReadOnly
    ? openReadOnlySqlite(file, { immutable })
    : new DatabaseSync(sqliteTarget)
  try {
    verify()
    if (!isReadOnly && !prior) fs.chmodSync(file, 0o600)
    return db
  } catch (error) { db.close(); throw error }
}
// SQLite supplies cross-process, crash-released advisory locking through an
// empty guard file. It stays zero bytes: no schema, journal or business data.
export function withStorageLock(file, shared, timeoutMs, busyCode, operation) {
  const guard = openPrivateDatabase(file, { empty: true })
  try {
    guard.exec('PRAGMA busy_timeout=' + timeoutMs)
    try {
      guard.exec('PRAGMA journal_mode=MEMORY')
      guard.exec(shared ? 'BEGIN' : 'BEGIN EXCLUSIVE')
      guard.prepare('PRAGMA schema_version').get()
    } catch (error) {
      if (sqliteLockContention(error)) storageError(busyCode)
      throw error
    }
    return operation()
  } finally {
    try {
      if (guard.isTransaction) guard.exec('ROLLBACK')
    } finally {
      guard.close()
    }
  }
}
const minChunkBytes = 2048
const maxChunkBytes = 32768
const addressedChildren = new Set(['message', 'tools', 'system', 'graph'])

// Pack small structural fields with their parent, but keep addressable descendants
// even when the enclosing request, message list or checkpoint fits on one page.
function* storedChildren(bytes, kind, pageBytes, offset = 0) {
  for (const { start, end, kind: childKind } of childSpans(bytes, kind)) {
    if (end - start >= pageBytes || addressedChildren.has(childKind))
      yield { start: offset + start, end: offset + end, kind: childKind }
    else
      yield* storedChildren(bytes.subarray(start, end), childKind, pageBytes, offset + start)
  }
}
function* textPieces(bytes) {
  let begin = 0,
    hash = 0
  for (let i = 0; i < bytes.length; i++) {
    hash = ((hash << 1) + word[bytes[i]]) >>> 0
    const length = i + 1 - begin
    if (length < minChunkBytes || ((hash & 8191) !== 0 && length < maxChunkBytes)) continue
    yield bytes.subarray(begin, i + 1)
    begin = i + 1
    hash = 0
  }
  if (begin !== bytes.length) yield bytes.subarray(begin)
}
const is64 = (c) =>
  (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47 || c === 61
const same = (a, b) => a.dev === b.dev && a.ino === b.ino

function toSqlitePath(file) {
  if (process.platform === 'win32' && typeof file === 'string' && file.length >= 240 && !file.startsWith('\\\\?\\')) {
    return path.win32.toNamespacedPath(file)
  }
  return file
}

// Never infer immutable=1 from filesystem errors (including EACCES/EPERM/EROFS):
// even a read-only bind mount can expose a database written concurrently via a
// writable mount. Reserve immutable=1 strictly for explicit caller opt-in on an
// owned, isolated snapshot file.
export function openReadOnlySqlite(file, { immutable = false, busyTimeoutMs = 1500 } = {}) {
  const isLongWin32 = process.platform === 'win32' && typeof file === 'string' && file.length >= 240
  const uri = pathToFileURL(file)
  if (immutable) {
    uri.search = isLongWin32 ? 'mode=ro&immutable=1&vfs=win32-longpath' : 'mode=ro&immutable=1'
    let db
    try {
      db = new DatabaseSync(uri.href, { readOnly: true })
    } catch (error) {
      const primary = Number.isInteger(error?.errcode) ? error.errcode & 255 : null
      if (isLongWin32 && (primary === 14 || primary === 10)) {
        db = new DatabaseSync(toSqlitePath(file), { readOnly: true })
      } else {
        throw error
      }
    }
    try {
      db.exec('PRAGMA query_only=ON; PRAGMA trusted_schema=OFF')
      return db
    } catch (error) {
      db.close()
      throw error
    }
  }
  let db = null
  try {
    if (isLongWin32) {
      db = new DatabaseSync(toSqlitePath(file), { readOnly: true })
    } else {
      uri.search = 'mode=ro'
      db = new DatabaseSync(uri.href, { readOnly: true })
    }
    db.exec(`PRAGMA busy_timeout=${busyTimeoutMs}; PRAGMA query_only=ON; PRAGMA trusted_schema=OFF`)
    // Probe schema_version so read-only-media WAL init failures surface immediately.
    db.prepare('PRAGMA schema_version').get()
    return db
  } catch (error) {
    try { db?.close() } catch {}
    throw error
  }
}

function isAsyncCallable(fn) {
  if (typeof fn !== 'function') return false
  const tag = Object.prototype.toString.call(fn)
  return tag === '[object AsyncFunction]' || tag === '[object AsyncGeneratorFunction]'
}

function computeLegacyStorageBindings(storageRoot, directory, platform = process.platform, explicit = []) {
  const set = new Set()
  for (const candidate of explicit ?? []) {
    if (typeof candidate === 'string' && candidate) set.add(candidate)
  }
  if (storageRoot && platform === 'win32') {
    for (const [r, d] of windowsRootDirSpellingPairs(storageRoot, directory, 'win32')) {
      set.add(sha256(JSON.stringify([r, d])))
    }
  } else if (storageRoot && platform === 'darwin') {
    const rootSpellings = expandDarwinVerifiedPathSpellings(storageRoot)
    const dirSpellings = expandDarwinVerifiedPathSpellings(directory)
    for (const r of rootSpellings) {
      for (const d of dirSpellings) {
        set.add(sha256(JSON.stringify([r, d])))
      }
    }
  }
  return set
}

/** A logical document is an ordered sequence of shared layouts. Each layout holds
 * (object id, rendered length, encoding) tuples; positive object ids refer to chunks.
 * Negative ids pin verified native media. Image range reads align to 4:3 boundaries. */
export class WorkflowDatabase {
  constructor(
    directory,
    binding,
    { create = false, readOnly = false, immutable = false, mediaLookup, legacyBindings = [], storageRoot = null, platform = process.platform, preservePosixBackslash = false } = {},
  ) {
    this.directory = directory
    this.storageRoot = storageRoot
    this.platform = platform
    this._explicitPreservePosixBackslash = Boolean(preservePosixBackslash && platform !== 'win32')
    this.preservePosixBackslash = this._explicitPreservePosixBackslash
    this.file = path.join(directory, 'workflow.sqlite')
    this.readOnly = Boolean(readOnly)
    if (this.readOnly && create) storageError('WORKFLOW_STORAGE_READ_ONLY')
    if (!isRealPath(directory)) storageError('WORKFLOW_STORAGE_DIRECTORY_CHANGED')
    assertDirectoryChain(directory)
    this.directoryIdentity = fs.statSync(directory, { bigint: true })
    this.generation = 0
    this.writeGeneration = 0
    this.savepointSeq = 0
    this.afterCommit = []
    this.pendingPhysicalDeletes = []
    this.pendingTombstones = []
    this.mediaLookup = mediaLookup
    this.verifiedPins = new Map()
    this.shortHashes = new Map()
    this.shortHashBytes = 0
    if (create) fs.closeSync(fs.openSync(this.file, 'wx', 0o600))
    if (!this.readOnly && !create) {
      reconcileStrandedRestoreHardLinks(this.directory, this.file)
    }
    this.identity = privateFile(this.file, { bigint: true })
    for (const suffix of ['-wal', '-shm', '-journal']) {
      if (fs.lstatSync(this.file + suffix, { throwIfNoEntry: false })) privateFile(this.file + suffix)
    }
    const sqliteMainFile = process.platform === 'win32' && typeof this.file === 'string' && this.file.length >= 240 && !this.file.startsWith('\\\\?\\')
      ? path.win32.toNamespacedPath(this.file) : this.file
    this.rawDb = this.readOnly
      ? openReadOnlySqlite(this.file, { immutable })
      : new DatabaseSync(sqliteMainFile)
    this.db = wrapGuardedDatabase(this.rawDb)
    this.statements = new Map()
    const acceptableLegacyBindings = computeLegacyStorageBindings(storageRoot, directory, platform, legacyBindings)
    acceptableLegacyBindings.delete(binding)
    try {
      if (this.readOnly) {
        this.db.exec('PRAGMA query_only=ON; PRAGMA trusted_schema=OFF')
      } else {
        this.db.exec('PRAGMA busy_timeout=1500; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF')
        if (create)
          this.transaction(() => {
            this.db.exec(schema)
            this.q('INSERT INTO instance VALUES(1,?)').run(binding)
          })
      }
      const storedBinding = this.q('SELECT binding FROM instance WHERE id=1').get()?.binding
      const matchedLegacyBinding = storedBinding !== binding && acceptableLegacyBindings.has(storedBinding)
      if (
        this.q('PRAGMA application_id').get().application_id !== 1146308663 ||
        ![1, 2].includes(this.q('PRAGMA user_version').get().user_version) ||
        (storedBinding !== binding && !matchedLegacyBinding)
      )
        storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
      if (!this.readOnly) {
        this.db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=512')
        if (matchedLegacyBinding) {
          this.transaction(() => {
            const current = this.q('SELECT binding FROM instance WHERE id=1').get()?.binding
            if (current !== binding && acceptableLegacyBindings.has(current)) {
              this.q('UPDATE instance SET binding=? WHERE id=1').run(binding)
              this.writeGeneration++
            }
          })
        }
      }
      this.pageBytes = this.q('PRAGMA page_size').get().page_size
      this.hasPosixLiteralKeysTable = false
      this.hasMetaTable = false
      this.hasMetaPosixLiteralKeys = false
      this.hasTombstonesTable = false
      this.repairLegacyPaths()
      const fileColumns = this.q('PRAGMA table_info(files)').all()
      this.hasOriginColumn = fileColumns.some(col => col.name === 'origin')
      if (!this.readOnly) {
        // Older writers hashed even a single 12-byte layout. Index just those
        // legacy keys so a byte-for-byte lookup can reuse them on an upgraded DB.
        this.db.exec(`CREATE INDEX IF NOT EXISTS layouts_compact_legacy ON layouts(entries)
          WHERE length(hash)=32 AND length(entries)<32`)
        this.db.exec('CREATE TABLE IF NOT EXISTS blob_tombstones(name TEXT PRIMARY KEY) WITHOUT ROWID')
        this.hasTombstonesTable = true
        if (this.preservePosixBackslash && (!this.hasPosixLiteralKeysTable || !this.hasMetaTable || !this.hasMetaPosixLiteralKeys)) {
          this.rawDb.exec('BEGIN IMMEDIATE')
          try {
            const hadPosixLiteralTable = Boolean(
              this.rawDb.prepare("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='posix_literal_keys'").get()
            )
            if (!hadPosixLiteralTable) {
              this.rawDb.exec('CREATE TABLE IF NOT EXISTS posix_literal_keys(name TEXT PRIMARY KEY) WITHOUT ROWID')
            }
            const hadMetaTable = Boolean(
              this.rawDb.prepare("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='meta'").get()
            )
            if (!hadMetaTable) {
              this.rawDb.exec('CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
            }
            let stampedPosixMeta = false
            try {
              this.rawDb.prepare("INSERT OR REPLACE INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
              stampedPosixMeta = true
            } catch {}
            if (!hadPosixLiteralTable) {
              const insertPosixKey = this.rawDb.prepare('INSERT OR IGNORE INTO posix_literal_keys(name) VALUES(?)')
              for (const row of this.rawDb.prepare('SELECT name, parent FROM main.files WHERE instr(name,char(92))>0').all()) {
                if (row.parent === path.posix.dirname(row.name)) {
                  insertPosixKey.run(row.name)
                }
              }
              for (const [table, column] of [
                ['streams', 'name'],
                ['stream_parts', 'name'],
                ['state_history', 'series'],
                ['blob_tombstones', 'name'],
              ]) {
                this.rawDb.exec(
                  `INSERT OR IGNORE INTO posix_literal_keys(name) SELECT DISTINCT ${column} FROM main.${table} WHERE instr(${column},char(92))>0`
                )
              }
            }
            this.rawDb.exec('COMMIT')
            this.hasPosixLiteralKeysTable = true
            this.hasMetaTable = true
            if (stampedPosixMeta) this.hasMetaPosixLiteralKeys = true
          } catch (error) {
            if (this.rawDb.isTransaction) {
              try { this.rawDb.exec('ROLLBACK') } catch {}
            }
            throw error
          }
          this.statements.clear()
        }
        if (!this.hasOriginColumn) {
          this.transaction(() => {
            const currentColumns = this.rawDb.prepare('PRAGMA main.table_info(files)').all()
            if (currentColumns.some(col => col.name === 'origin')) return
            try {
              this.db.exec("ALTER TABLE files ADD COLUMN origin TEXT NOT NULL DEFAULT 'public'")
            } catch (alterError) {
              if (!/duplicate column name:\s*origin/i.test(String(alterError?.message ?? ''))) {
                throw alterError
              }
              return
            }
            this.statements.clear()
            this.q("UPDATE files SET origin='ledger' WHERE name >= ? AND name < ?")
              .run(INTERNAL_LEDGER_PREFIX, '.unitflow-ledger0')
            for (const legacyKey of ['graph/state', 'graph/witness']) {
              const row = this.q('SELECT doc FROM files WHERE name=?').get(legacyKey)
              if (!row) continue
              if (this.#classifyPreOriginLegacyKey(legacyKey, row.doc) === 'legacy_ledger') {
                this.q("UPDATE files SET origin='legacy_ledger' WHERE name=?").run(legacyKey)
              }
            }
          })
          this.statements.clear()
          this.hasOriginColumn = true
        }
        this.migrateLegacyLedgerRows()
      } else {
        this.hasTombstonesTable = Boolean(
          this.q("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='blob_tombstones'").get()
        )
      }
      this.closed = false
      if (!this.readOnly && this.identity) {
        const key = `${this.identity.dev}:${this.identity.ino}`
        this._writableFileKey = key
        openWritableDbCountByFile.set(key, (openWritableDbCountByFile.get(key) ?? 0) + 1)
      }
    } catch (error) {
      try { this.rawDb.close() } catch {}
      throw error
    }
  }
  #key(name) {
    return canonicalKey(name, this.preservePosixBackslash ? this.platform : undefined)
  }
  #recordPosixLiteralKey(name) {
    if (!this.preservePosixBackslash) return
    if (this.hasMetaTable && !this.hasMetaPosixLiteralKeys) {
      try {
        this.q("INSERT OR REPLACE INTO meta(key, value) VALUES('posix_literal_keys', '1')").run()
        this.hasMetaPosixLiteralKeys = true
      } catch {}
    }
    if (this.hasPosixLiteralKeysTable && name.includes('\\')) {
      this.q('INSERT OR IGNORE INTO posix_literal_keys(name) VALUES(?)').run(name)
    }
  }
  #inspectPosixMarkersInSnapshot() {
    const isWin32 = this.platform === 'win32'
    const hasPosixLiteralKeysTable = Boolean(
      this.rawDb.prepare("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='posix_literal_keys'").get()
    )
    const hasMetaTable = Boolean(
      this.rawDb.prepare("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='meta'").get()
    )
    const hasTombstonesTable = Boolean(
      this.rawDb.prepare("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='blob_tombstones'").get()
    )
    let hasMetaPosixLiteralKeys = false
    let legacyMigrationGen = null
    if (hasMetaTable) {
      try {
        const metaRow = this.rawDb.prepare("SELECT value FROM main.meta WHERE key='posix_literal_keys'").get()
        hasMetaPosixLiteralKeys = metaRow?.value === '1'
      } catch {}
      try {
        const genRow = this.rawDb.prepare("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()
        if (typeof genRow?.value === 'string') legacyMigrationGen = genRow.value
      } catch {}
    }
    const backslashFiles = !isWin32
      ? this.rawDb.prepare('SELECT name, parent FROM main.files WHERE instr(name,char(92))>0').all()
      : []
    const hasLegacyFileProvenance = !isWin32
      && backslashFiles.some(row => row.parent !== path.posix.dirname(row.name))
    const hasValidPosixFiles = !isWin32
      && backslashFiles.some(row => row.parent === path.posix.dirname(row.name))
    const hasPosixLiteralProvenance = !isWin32
      && (hasPosixLiteralKeysTable || hasMetaPosixLiteralKeys || hasValidPosixFiles)
    let preservePosixBackslash = this._explicitPreservePosixBackslash
    if (!preservePosixBackslash && !isWin32) {
      if (hasPosixLiteralProvenance) {
        preservePosixBackslash = true
      } else {
        const hasBackslashStreams = Boolean(
          this.rawDb.prepare('SELECT 1 FROM main.streams WHERE instr(name,char(92))>0 LIMIT 1').get()
          || this.rawDb.prepare('SELECT 1 FROM main.stream_parts WHERE instr(name,char(92))>0 LIMIT 1').get()
        )
        const hasBackslashTombstones = hasTombstonesTable && Boolean(
          this.rawDb.prepare('SELECT 1 FROM main.blob_tombstones WHERE instr(name,char(92))>0 LIMIT 1').get()
        )
        if ((hasBackslashStreams || hasBackslashTombstones) && !hasLegacyFileProvenance) {
          preservePosixBackslash = true
        }
      }
    }
    return {
      hasPosixLiteralKeysTable,
      hasMetaTable,
      hasMetaPosixLiteralKeys,
      hasTombstonesTable,
      legacyMigrationGen,
      hasValidPosixFiles,
      hasPosixLiteralProvenance,
      preservePosixBackslash,
    }
  }
  #planLegacyPathMigrationInSnapshot(markers) {
    const isWin32 = this.platform === 'win32'
    const {
      hasPosixLiteralKeysTable,
      hasMetaPosixLiteralKeys,
      hasTombstonesTable,
      legacyMigrationGen,
      preservePosixBackslash,
    } = markers
    const stampedPosix = !isWin32 && (hasMetaPosixLiteralKeys || hasPosixLiteralKeysTable)
    const unstampedPosixPreserve = !isWin32 && !stampedPosix && preservePosixBackslash

    const readMismatchedLegacyFiles = () => {
      const sql = hasPosixLiteralKeysTable
        ? 'SELECT name, parent FROM main.files WHERE instr(name,char(92))>0 AND name NOT IN (SELECT name FROM main.posix_literal_keys)'
        : 'SELECT name, parent FROM main.files WHERE instr(name,char(92))>0'
      return this.rawDb.prepare(sql).all().filter(row => row.parent !== path.posix.dirname(row.name))
    }

    // On stamped POSIX DBs (`meta('posix_literal_keys') = '1'` or `posix_literal_keys`),
    // NEVER let an empty `posix_literal_keys` table override `meta('posix_literal_keys') = '1'`,
    // and NEVER reinterpret `streams`/`stream_parts`/unrelated `state_history`/
    // `blob_tombstones`. Migrate ONLY genuine legacy Windows `files` rows whose
    // `parent !== path.posix.dirname(name)` together with their referencing `display_index`
    // and matching `state_history`.
    if (stampedPosix) {
      const mismatchedFiles = readMismatchedLegacyFiles()
      if (mismatchedFiles.length === 0) return { mode: 'none', legacyMigrationGen }
      const legacySet = new Set(mismatchedFiles.map(row => row.name))
      const legacyTargets = new Set()
      const keyMap = new Map()
      const fileRows = [...legacySet]
      const displayRows = []
      const historyRows = []
      for (const old of fileRows) {
        const target = canonicalKey(old)
        if (legacyTargets.has(target)) storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        legacyTargets.add(target)
        if (target !== old && this.rawDb.prepare('SELECT 1 FROM main.files WHERE name=? LIMIT 1').get(target)) {
          storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        }
        if (this.rawDb.prepare('SELECT 1 FROM main.display_index WHERE name=? LIMIT 1').get(old)) {
          if (target !== old && this.rawDb.prepare('SELECT 1 FROM main.display_index WHERE name=? LIMIT 1').get(target)) {
            storageError('WORKFLOW_STORAGE_KEY_COLLISION')
          }
          displayRows.push(old)
        }
        if (this.rawDb.prepare('SELECT 1 FROM main.state_history WHERE series=? LIMIT 1').get(old)) {
          if (target !== old && this.rawDb.prepare('SELECT 1 FROM main.state_history WHERE series=? LIMIT 1').get(target)) {
            storageError('WORKFLOW_STORAGE_KEY_COLLISION')
          }
          historyRows.push(old)
        }
        keyMap.set(old, { name: target, parent: path.posix.dirname(target) })
      }
      const rowsByTable = new Map([
        ['files', fileRows],
        ['display_index', displayRows],
        ['state_history', historyRows],
      ])
      const viewTables = [['files', 'name'], ['display_index', 'name'], ['state_history', 'series']]
      return { mode: 'migrate', keyMap, rowsByTable, hasTombstonesTable, viewTables, legacyMigrationGen }
    }

    // Pre-R13 markerless POSIX DBs opened with POSIX-literal preservation must filter
    // `files` PER-ROW: ONLY migrate rows whose `parent !== path.posix.dirname(name)`.
    // NEVER rewrite a valid POSIX row whose `parent === path.posix.dirname(name)`
    // (such as `Q1\actual.txt` with `parent = '.'`) or collide it with `Q1/actual.txt`.
    // Whenever ANY POSIX literal backslash provenance exists (`hasPosixLiteralProvenance`),
    // NEVER migrate/remap uncorroborated `blob_tombstones`, `streams`, `stream_parts`,
    // or uncorroborated `state_history` rows onto slash paths (DSH R17 #3 & #4).
    if (unstampedPosixPreserve) {
      const backslashFiles = this.rawDb
        .prepare('SELECT name, parent FROM main.files WHERE instr(name,char(92))>0')
        .all()
      const legacyFileNames = new Set()
      const validPosixFileNames = new Set()
      for (const row of backslashFiles) {
        if (row.parent !== path.posix.dirname(row.name)) legacyFileNames.add(row.name)
        else validPosixFileNames.add(row.name)
      }
      const hasPosixLiteralProvenance = !isWin32
        && (hasMetaPosixLiteralKeys || hasPosixLiteralKeysTable || validPosixFileNames.size > 0)
      if (legacyFileNames.size === 0) return { mode: 'none', legacyMigrationGen }

      const keyMap = new Map()
      const rowsByTable = new Map()
      const fileTargets = new Set()
      const fileRows = [...legacyFileNames]
      for (const old of fileRows) {
        const target = canonicalKey(old)
        if (fileTargets.has(target)) storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        fileTargets.add(target)
        if (target !== old && this.rawDb.prepare('SELECT 1 FROM main.files WHERE name=? LIMIT 1').get(target)) {
          storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        }
        keyMap.set(old, { name: target, parent: path.posix.dirname(target) })
      }
      rowsByTable.set('files', fileRows)

      // `display_index` references `files(name)`: migrate ONLY rows belonging to `legacyFileNames`.
      const displayRows = []
      const displayTargets = new Set()
      for (const old of fileRows) {
        if (!this.rawDb.prepare('SELECT 1 FROM main.display_index WHERE name=? LIMIT 1').get(old)) continue
        const target = keyMap.get(old).name
        if (displayTargets.has(target)) storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        if (target !== old && this.rawDb.prepare('SELECT 1 FROM main.display_index WHERE name=? LIMIT 1').get(target)) {
          storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        }
        displayTargets.add(target)
        displayRows.push(old)
      }
      rowsByTable.set('display_index', displayRows)

      // `state_history`: ALWAYS migrate rows matching `legacyFileNames` (strict collision check).
      // When ANY POSIX literal provenance exists (`hasPosixLiteralProvenance`), restrict
      // `state_history` migration strictly to rows corroborated by `legacyFileNames`.
      // Only on pure unstamped legacy Windows DBs (`!hasPosixLiteralProvenance`) migrate
      // remaining orphan backslash `state_history` rows (with strict collision checks).
      const allHistoryBackslash = this.rawDb
        .prepare('SELECT DISTINCT series AS old FROM main.state_history WHERE instr(series,char(92))>0')
        .all()
        .map(r => r.old)
      const historyRows = []
      const historyTargets = new Set()
      for (const old of allHistoryBackslash) {
        if (!legacyFileNames.has(old)) continue
        const target = keyMap.get(old).name
        if (historyTargets.has(target)) storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        if (target !== old && this.rawDb.prepare('SELECT 1 FROM main.state_history WHERE series=? LIMIT 1').get(target)) {
          storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        }
        historyTargets.add(target)
        historyRows.push(old)
      }
      if (!hasPosixLiteralProvenance) {
        const extraHistory = allHistoryBackslash.filter(old => !legacyFileNames.has(old))
        for (const old of extraHistory) {
          const target = canonicalKey(old)
          if (historyTargets.has(target)) storageError('WORKFLOW_STORAGE_KEY_COLLISION')
          if (target !== old && this.rawDb.prepare('SELECT 1 FROM main.state_history WHERE series=? LIMIT 1').get(target)) {
            storageError('WORKFLOW_STORAGE_KEY_COLLISION')
          }
          historyTargets.add(target)
          historyRows.push(old)
          if (!keyMap.has(old)) keyMap.set(old, { name: target, parent: path.posix.dirname(target) })
        }
      }
      rowsByTable.set('state_history', historyRows)

      const viewTables = [['files', 'name'], ['display_index', 'name'], ['state_history', 'series']]

      if (!hasPosixLiteralProvenance) {
        for (const [table, column] of [['streams', 'name'], ['stream_parts', 'name']]) {
          const sql = `SELECT 1 FROM main.${table} GROUP BY replace(${column},char(92),'/') HAVING min(${column}) <> max(${column}) LIMIT 1`
          if (this.rawDb.prepare(sql).get()) {
            storageError('WORKFLOW_STORAGE_KEY_COLLISION')
          }
          const rows = this.rawDb
            .prepare(`SELECT DISTINCT ${column} AS old FROM main.${table} WHERE instr(${column},char(92))>0`)
            .all()
            .map(r => r.old)
          rowsByTable.set(table, rows)
          for (const old of rows) {
            if (!keyMap.has(old)) {
              const target = canonicalKey(old)
              keyMap.set(old, { name: target, parent: path.posix.dirname(target) })
            }
          }
          viewTables.push([table, column])
        }
      }

      if (hasTombstonesTable && !hasPosixLiteralProvenance) {
        const tombstoneRows = this.rawDb
          .prepare('SELECT DISTINCT name AS old FROM main.blob_tombstones WHERE instr(name,char(92))>0')
          .all()
          .map(r => r.old)
        rowsByTable.set('blob_tombstones', tombstoneRows)
        for (const old of tombstoneRows) {
          if (!keyMap.has(old)) {
            const target = canonicalKey(old)
            keyMap.set(old, { name: target, parent: path.posix.dirname(target) })
          }
        }
        viewTables.push(['blob_tombstones', 'name'])
      }

      return { mode: 'migrate', keyMap, rowsByTable, hasTombstonesTable, viewTables, legacyMigrationGen }
    }

    const coreKeys = [
      ['files', 'name'],
      ['display_index', 'name'],
      ['state_history', 'series'],
      ['streams', 'name'],
      ['stream_parts', 'name'],
    ]
    const allKeys = hasTombstonesTable ? [...coreKeys, ['blob_tombstones', 'name']] : coreKeys
    const legacySql = (table, column) => `SELECT DISTINCT ${column} AS old FROM main.${table} WHERE instr(${column},char(92))>0`
    if (!allKeys.some(([t, c]) => this.rawDb.prepare(legacySql(t, c) + ' LIMIT 1').get())) {
      return { mode: 'none', legacyMigrationGen }
    }
    for (const [table, column] of coreKeys) {
      // Compare distinct source names, even when series ordinals or stream
      // offsets are disjoint and the composite primary key would allow a merge.
      const sql = `SELECT 1 FROM main.${table} GROUP BY replace(${column},char(92),'/') HAVING min(${column}) <> max(${column}) LIMIT 1`
      if (this.rawDb.prepare(sql).get()) {
        storageError('WORKFLOW_STORAGE_KEY_COLLISION')
      }
    }
    const keyMap = new Map()
    const rowsByTable = new Map()
    for (const [table, column] of allKeys) {
      const rows = this.rawDb.prepare(legacySql(table, column)).all().map(r => r.old)
      rowsByTable.set(table, rows)
      for (const old of rows) {
        if (!keyMap.has(old)) {
          const target = canonicalKey(old)
          keyMap.set(old, { name: target, parent: path.posix.dirname(target) })
        }
      }
    }
    return { mode: 'migrate', keyMap, rowsByTable, hasTombstonesTable, viewTables: allKeys, legacyMigrationGen }
  }
  #applyPosixMarkers(markers) {
    this.hasPosixLiteralKeysTable = markers.hasPosixLiteralKeysTable
    this.hasMetaTable = markers.hasMetaTable
    this.hasMetaPosixLiteralKeys = markers.hasMetaPosixLiteralKeys
    this.hasTombstonesTable = markers.hasTombstonesTable
    this.preservePosixBackslash = markers.preservePosixBackslash
  }
  repairLegacyPaths() {
    // Read `meta('posix_literal_keys')`, `posix_literal_keys`, and legacy rows
    // inside ONE atomic SQLite snapshot (`BEGIN` for read-only; re-checked inside
    // `BEGIN IMMEDIATE` for writable migration) so a concurrent writer committing
    // literal-backslash keys + marker can never race with an opener's migration.
    if (this.readOnly) {
      let markers
      let plan
      const tableColumns = new Map()
      this.withReadSnapshot(() => {
        markers = this.#inspectPosixMarkersInSnapshot()
        plan = this.#planLegacyPathMigrationInSnapshot(markers)
        if (plan.mode !== 'none') {
          for (const [table] of plan.viewTables) {
            const rows = plan.rowsByTable.get(table) ?? []
            if (rows.length === 0) continue
            tableColumns.set(table, this.rawDb.prepare(`PRAGMA main.table_info(${table})`).all())
          }
        }
      })
      this.#applyPosixMarkers(markers)
      if (plan.mode === 'none') return
      // Dry-run conversion and offline inspection must see the same namespace.
      // The main DB was opened SQLITE_OPEN_READONLY; TEMP views live in memory.
      this.db.exec('PRAGMA query_only=OFF; PRAGMA temp_store=MEMORY')
      try {
        this.db.exec('CREATE TEMP TABLE key_map(tbl TEXT NOT NULL, old TEXT NOT NULL, name TEXT, parent TEXT, PRIMARY KEY(tbl, old))')
        const insertMap = this.rawDb.prepare('INSERT OR IGNORE INTO temp.key_map VALUES(?,?,?,?)')
        for (const [table] of plan.viewTables) {
          const rows = plan.rowsByTable.get(table) ?? []
          for (const old of rows) {
            const mapped = plan.keyMap.get(old)
            if (mapped) insertMap.run(table, old, mapped.name, mapped.parent)
          }
        }
        let viewGuard
        if (this.platform === 'win32') {
          viewGuard = ''
        } else if (!markers.hasMetaTable) {
          viewGuard = " AND NOT EXISTS (SELECT 1 FROM main.sqlite_master WHERE type = 'table' AND name = 'meta')"
        } else if (plan.legacyMigrationGen === null) {
          viewGuard = " AND NOT EXISTS (SELECT 1 FROM main.meta WHERE key = 'legacy_paths_migrated')"
        } else {
          const escapedGen = String(plan.legacyMigrationGen).replaceAll("'", "''")
          viewGuard = ` AND EXISTS (SELECT 1 FROM main.meta WHERE key = 'legacy_paths_migrated' AND value = '${escapedGen}')`
        }
        for (const [table, column] of plan.viewTables) {
          const rows = plan.rowsByTable.get(table) ?? []
          if (rows.length === 0) continue
          const columns = tableColumns.get(table)
          if (!columns || columns.length === 0) continue
          const fields = columns.map(c => c.name === column ? `coalesce(m.name,t.${column}) AS ${column}` :
            c.name === 'parent' ? 'coalesce(m.parent,t.parent) AS parent' : 't.' + c.name)
          const distinct = table === 'blob_tombstones' ? 'DISTINCT ' : ''
          this.db.exec(`CREATE TEMP VIEW ${table} AS SELECT ${distinct}${fields.join(',')} FROM main.${table} t LEFT JOIN temp.key_map m ON m.tbl='${table}' AND m.old=t.${column}${viewGuard}`)
        }
      } finally { this.db.exec('PRAGMA query_only=ON') }
      return
    }

    let markers
    let needsWriteMigration = false
    this.withReadSnapshot(() => {
      markers = this.#inspectPosixMarkersInSnapshot()
      const plan = this.#planLegacyPathMigrationInSnapshot(markers)
      needsWriteMigration = plan.mode !== 'none'
    })
    this.#applyPosixMarkers(markers)
    if (!needsWriteMigration) return

    this.transaction(() => {
      const liveMarkers = this.#inspectPosixMarkersInSnapshot()
      this.#applyPosixMarkers(liveMarkers)
      const plan = this.#planLegacyPathMigrationInSnapshot(liveMarkers)
      if (plan.mode === 'none') return
      this.db.exec('PRAGMA defer_foreign_keys=ON')
      for (const [table, column] of plan.viewTables) {
        const rows = plan.rowsByTable.get(table) ?? []
        for (const old of rows) {
          const mapped = plan.keyMap.get(old)
          if (!mapped) continue
          if (table === 'files') {
            this.rawDb.prepare('UPDATE main.files SET name=?,parent=? WHERE name=?').run(mapped.name, mapped.parent, old)
          } else if (table === 'blob_tombstones') {
            const deleted = this.rawDb.prepare('DELETE FROM main.blob_tombstones WHERE name=?').run(old)
            if (deleted.changes > 0) {
              this.rawDb.prepare('INSERT OR IGNORE INTO main.blob_tombstones(name) VALUES(?)').run(mapped.name)
            }
          } else {
            this.rawDb.prepare(`UPDATE main.${table} SET ${column}=? WHERE ${column}=?`).run(mapped.name, old)
          }
        }
      }
      // Increment monotonic generation in `meta('legacy_paths_migrated')` (`'1'`, `'2'`, ...)
      // inside the migration tx so any already-open read-only connection's TEMP VIEW
      // immediately stops applying its stale `temp.key_map` on the next query while future
      // read-only opens after later backslash keys still activate fresh views at the new gen.
      let nextGen
      if (plan.legacyMigrationGen === null) {
        nextGen = '1'
      } else {
        const parsed = /^\d+$/.test(plan.legacyMigrationGen) ? Number.parseInt(plan.legacyMigrationGen, 10) : NaN
        nextGen = Number.isSafeInteger(parsed) && parsed >= 0 ? String(parsed + 1) : '1'
        if (nextGen === plan.legacyMigrationGen) nextGen = '2'
      }
      this.rawDb.exec('CREATE TABLE IF NOT EXISTS main.meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
      this.rawDb.prepare("INSERT OR REPLACE INTO main.meta(key, value) VALUES('legacy_paths_migrated', ?)").run(nextGen)
      if (this.platform !== 'win32' && liveMarkers.hasPosixLiteralProvenance) {
        this.rawDb.prepare("INSERT OR REPLACE INTO main.meta(key, value) VALUES('posix_literal_keys', '1')").run()
        this.hasMetaPosixLiteralKeys = true
      }
      this.hasMetaTable = true
    })
  }
  check() {
    if (
      !same(this.identity, privateFile(this.file, { bigint: true })) ||
      !same(this.directoryIdentity, fs.lstatSync(this.directory, { bigint: true }))
    )
      storageError('WORKFLOW_STORAGE_IDENTITY_CHANGED')
  }
  q(sql) {
    assertNotRejectedAsync()
    let statement = this.statements.get(sql)
    if (!statement) {
      statement = wrapGuardedStatement(this.rawDb.prepare(sql), assertNotRejectedAsync)
      this.statements.set(sql, statement)
    }
    return statement
  }
  changeWatermark() {
    const dataVersion = this.q('PRAGMA data_version').get().data_version
    const schemaVersion = this.q('PRAGMA schema_version').get().schema_version
    const userVersion = this.q('PRAGMA user_version').get().user_version
    return `${dataVersion}:${this.generation}:${schemaVersion}:${userVersion}`
  }
  #createTransactionScope(scope) {
    const assertScopeActive = () => {
      assertNotRejectedAsync(scope)
      assertNotRejectedAsync()
      if (!scope.active) {
        storageError(scope.aborted ? 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' : 'WORKFLOW_STORAGE_TRANSACTION_CLOSED')
      }
    }
    const guardedTxDb = wrapGuardedDatabase(this.rawDb, assertScopeActive, { blockLifecycle: true })
    const txProxy = new Proxy(this, {
      get(target, prop) {
        if (prop === 'db' || prop === 'rawDb') {
          assertScopeActive()
          return guardedTxDb
        }
        if (isForbiddenTxLifecycleProp(prop)) {
          return () => {
            assertScopeActive()
            storageError('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
          }
        }
        if (prop === 'valueOf') {
          return () => {
            assertScopeActive()
            return txProxy
          }
        }
        const value = Reflect.get(target, prop, target)
        if (typeof value !== 'function') {
          return value
        }
        if (prop === 'q') {
          return (...args) => {
            assertScopeActive()
            const statement = value.apply(target, args)
            return wrapGuardedStatement(statement, assertScopeActive)
          }
        }
        return (...args) => {
          assertScopeActive()
          const result = value.apply(target, args)
          return result === target ? txProxy : result
        }
      },
    })
    return txProxy
  }
  withReadSnapshot(operation) {
    assertNotRejectedAsync()
    if (this.inTransaction || this.rawDb.isTransaction) return operation()
    this.rawDb.exec('BEGIN')
    try {
      return operation()
    } finally {
      if (this.rawDb.isTransaction) this.rawDb.exec('ROLLBACK')
    }
  }
  onCommit(callback) {
    assertNotRejectedAsync()
    if (typeof callback !== 'function') return
    if (this.inTransaction) {
      this.afterCommit ??= []
      this.afterCommit.push(callback)
    } else {
      callback()
    }
  }
  hasTombstone(name) {
    if (!this.hasTombstonesTable) {
      if (!this.readOnly) return false
      this.hasTombstonesTable = Boolean(
        this.q("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='blob_tombstones' LIMIT 1").get()
      )
      if (!this.hasTombstonesTable) return false
    }
    return Boolean(this.q('SELECT 1 FROM blob_tombstones WHERE name=?').get(this.#key(name)))
  }
  hasCommittedTombstone(name) {
    const key = this.#key(name)
    if (!this.hasTombstone(key)) return false
    return !(this.inTransaction && this.pendingTombstones?.includes(key))
  }
  markTombstone(name) {
    assertNotRejectedAsync()
    if (this.readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    const key = this.#key(name)
    this.transaction(() => {
      const res = this.q('INSERT OR IGNORE INTO blob_tombstones(name) VALUES(?)').run(key)
      this.#recordPosixLiteralKey(key)
      if (res.changes > 0) {
        if (this.inTransaction) {
          this.pendingTombstones ??= []
          this.pendingTombstones.push(key)
        }
        this.writeGeneration++
      }
    })
  }
  clearTombstone(name) {
    assertNotRejectedAsync()
    if (this.readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    const key = this.#key(name)
    this.transaction(() => {
      const res = this.q('DELETE FROM blob_tombstones WHERE name=?').run(key)
      if (res.changes > 0) this.writeGeneration++
    })
  }
  markPendingPhysicalDelete(name) {
    assertNotRejectedAsync()
    if (!this.inTransaction) return
    const key = this.#key(name)
    this.pendingPhysicalDeletes ??= []
    this.pendingPhysicalDeletes.push(key)
  }
  isPendingPhysicalDelete(name) {
    if (this.hasTombstone(name)) return true
    if (!this.inTransaction || !this.pendingPhysicalDeletes?.length) return false
    const key = this.#key(name)
    return this.pendingPhysicalDeletes.includes(key)
  }
  markCurrentTransactionAsyncRejected() {
    const scope = txContext.getStore()
    if (scope) {
      scope.aborted = true
      scope.rejectedAsync = true
      scope.active = false
    }
  }
  transaction(operation) {
    assertNotRejectedAsync()
    if (this.readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    if (isAsyncCallable(operation)) {
      const error = Object.assign(new Error('WORKFLOW_STORAGE_ASYNC_TRANSACTION'), {
        code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION',
      })
      if (this.inTransaction) this.rollbackReason ??= error
      throw error
    }
    if (this.inTransaction) {
      const savepoint = `wf_sp_${++this.savepointSeq}`
      const priorPinCount = this.newPins.length
      const priorAfterCommitCount = this.afterCommit.length
      const priorPendingDeleteCount = this.pendingPhysicalDeletes.length
      const priorPendingTombstoneCount = this.pendingTombstones.length
      const parentScope = txContext.getStore() ?? null
      const scope = { parent: parentScope, active: true, aborted: false, rejectedAsync: false }
      const tx = this.#createTransactionScope(scope)
      this.rawDb.exec(`SAVEPOINT ${savepoint}`)
      try {
        const value = txContext.run(scope, () => operation(tx))
        if (value && typeof value.then === 'function') {
          scope.aborted = true
          scope.rejectedAsync = true
          scope.active = false
          try { value.then(() => {}, () => {}) } catch {}
          storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        }
        this.rawDb.exec(`RELEASE SAVEPOINT ${savepoint}`)
        return value
      } catch (error) {
        scope.active = false
        this.afterCommit.splice(priorAfterCommitCount)
        this.pendingPhysicalDeletes.splice(priorPendingDeleteCount)
        this.pendingTombstones.splice(priorPendingTombstoneCount)
        let rollbackFailed = false
        try {
          if (this.rawDb.isTransaction && this.newPins.length > priorPinCount) {
            const addedPins = this.newPins.splice(priorPinCount)
            for (const pin of new Set(addedPins)) {
              if (!this.newPins.includes(pin)) {
                try { fs.rmSync(pin, { force: true }) } catch {}
              }
            }
            try { syncDirectory(path.join(this.directory, 'media-pins')) } catch {}
          }
        } finally {
          if (this.rawDb.isTransaction) {
            try {
              this.rawDb.exec(`ROLLBACK TO SAVEPOINT ${savepoint}; RELEASE SAVEPOINT ${savepoint}`)
            } catch {
              rollbackFailed = true
            }
          }
        }
        if (
          rollbackFailed
          || scope.aborted
          || scope.rejectedAsync
          || error?.code === 'WORKFLOW_STORAGE_ASYNC_TRANSACTION'
          || error?.code === 'FLOW_ASYNC_TRANSACTION'
        ) {
          this.rollbackReason ??= error
        }
        throw error
      } finally {
        scope.active = false
      }
    }
    this.check()
    const parentScope = txContext.getStore() ?? null
    const scope = { parent: parentScope, active: true, aborted: false, rejectedAsync: false }
    const tx = this.#createTransactionScope(scope)
    this.rawDb.exec('BEGIN IMMEDIATE')
    this.inTransaction = true
    this.rollbackReason = null
    this.newPins = []
    this.afterCommit = []
    this.pendingPhysicalDeletes = []
    this.pendingTombstones = []
    this.savepointSeq = 0
    let committedResult
    let commitCallbacks = []
    try {
      const value = txContext.run(scope, () => operation(tx))
      if (value && typeof value.then === 'function') {
        scope.aborted = true
        scope.rejectedAsync = true
        scope.active = false
        try { value.then(() => {}, () => {}) } catch {}
        storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
      }
      if (this.rollbackReason) throw this.rollbackReason
      this.rawDb.exec('COMMIT')
      this.generation++
      commitCallbacks = this.afterCommit
      this.afterCommit = []
      this.pendingPhysicalDeletes = []
      this.pendingTombstones = []
      committedResult = value
    } catch (error) {
      scope.active = false
      this.afterCommit = []
      this.pendingPhysicalDeletes = []
      this.pendingTombstones = []
      // Unlink pins freshly created by this transaction ONLY while still holding
      // SQLite's BEGIN IMMEDIATE writer lock (before ROLLBACK). Otherwise a second
      // writer could acquire BEGIN IMMEDIATE, adopt the link, commit, and then lose
      // its committed pin to our delayed unlink.
      try {
        if (this.rawDb.isTransaction && this.newPins.length) {
          for (const pin of new Set(this.newPins)) {
            try { fs.rmSync(pin, { force: true }) } catch {}
          }
          try { syncDirectory(path.join(this.directory, 'media-pins')) } catch {}
        }
      } finally {
        this.newPins = []
        this.writeGeneration++
        if (this.rawDb.isTransaction) this.rawDb.exec('ROLLBACK')
      }
      throw error
    } finally {
      scope.active = false
      this.newPins = []
      this.afterCommit = []
      this.pendingPhysicalDeletes = []
      this.pendingTombstones = []
      this.savepointSeq = 0
      this.inTransaction = false
    }
    let commitCallbackError = null
    for (const cb of commitCallbacks) {
      try {
        cb()
      } catch (err) {
        commitCallbackError ??= err
      }
    }
    if (commitCallbackError) throw commitCallbackError
    return committedResult
  }
  contentHash(bytes) {
    // Reuse only exact byte values. Every integrity check still compares the current bytes with the expected digest.
    if (bytes.length > 8192) return sha256(bytes)
    const key = bytes.toString('latin1')
    const known = this.shortHashes.get(key)
    if (known) return known
    while (this.shortHashes.size >= 2048 || this.shortHashBytes + key.length > 1024 * 1024) {
      const oldest = this.shortHashes.keys().next().value
      this.shortHashBytes -= oldest.length
      this.shortHashes.delete(oldest)
    }
    const digest = sha256(bytes)
    this.shortHashes.set(key, digest)
    this.shortHashBytes += key.length
    return digest
  }
  chunk(bytes, knownSha) {
    const hash = Buffer.from(knownSha ?? this.contentHash(bytes), 'hex')
    const old = this.q('SELECT id FROM chunks WHERE hash=?').get(hash)
    if (old) return old.id
    const compressed = bytes.length >= 256 ? zstdCompressSync(bytes) : bytes
    const codec = compressed.length < bytes.length ? 1 : 0
    return Number(
      this.q('INSERT INTO chunks(hash,codec,data) VALUES(?,?,?)').run(hash, codec, codec ? compressed : bytes)
        .lastInsertRowid
    )
  }
  *pieces(bytes, knownSha) {
    // Both Messages blocks (source.data) and Chat Completions use canonical
    // image bytes. Magic prefixes also occur inside nested JSON strings.
    const magic = /data:image\/[a-zA-Z0-9.+-]+;base64,|iVBORw0KGg|\/9j\/|R0lGOD|UklGR/g
    const text = bytes.length >= 4096 ? bytes.toString('latin1') : ''
    let start = 0,
      match
    while ((match = magic.exec(text))) {
      const explicit = match[0].startsWith('data:')
      const body = explicit ? magic.lastIndex : match.index
      if (!explicit && body && is64(bytes[body - 1])) continue
      let end = body
      while (end < bytes.length && is64(bytes[end])) end++
      if (end - body < 4096 || (end - body) % 4) continue
      const encoded = text.slice(body, end),
        raw = Buffer.from(encoded, 'base64')
      if (raw.toString('base64') !== encoded) continue
      magic.lastIndex = end
      for (const piece of textPieces(bytes.subarray(start, body))) yield [this.chunk(piece), piece.length, 0]
      const id = this.pin(raw)
      if (id) yield [-id, encoded.length, 1]
      else
        for (let i = 0; i < raw.length; i += 49152) {
          const piece = raw.subarray(i, i + 49152)
          yield [this.chunk(piece), Math.ceil(piece.length / 3) * 4, 1]
        }
      start = end
    }
    if (knownSha && start === 0 && bytes.length && bytes.length <= maxChunkBytes) {
      yield [this.chunk(bytes, knownSha), bytes.length, 0]
      return
    }
    for (const piece of textPieces(bytes.subarray(start))) yield [this.chunk(piece), piece.length, 0]
  }
  verifyPinFile(dir, target, raw, { sync = false } = {}) {
    if (!isRealPath(dir)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
    let fd = openNoFollow(target, sync && process.platform === 'win32' ? fs.constants.O_RDWR : fs.constants.O_RDONLY)
    try {
      if (!isRealPath(target)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
      const info = fs.fstatSync(fd)
      if (!info.isFile() || info.size !== raw.length || !fs.readFileSync(fd).equals(raw))
        storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      if (sync) fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
  }
  verifyPinBySha(dir, target, expectedSha, expectedSize, { sync = false } = {}) {
    if (!isRealPath(dir)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
    let fd = openNoFollow(target, sync && process.platform === 'win32' ? fs.constants.O_RDWR : fs.constants.O_RDONLY)
    try {
      if (!isRealPath(target)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
      const info = fs.fstatSync(fd)
      if (!info.isFile() || info.size !== expectedSize || sha256(fs.readFileSync(fd)) !== expectedSha)
        storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      if (sync) fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
  }
  linkAndVerifyPin(dir, source, target, raw) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    if (!isRealPath(dir)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
    try {
      fs.linkSync(source, target)
      this.newPins.push(target)
    } catch (error) {
      if (['EXDEV', 'ENOENT', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EPERM'].includes(error.code)) return null
      if (error.code !== 'EEXIST') throw error
    }
    this.verifyPinFile(dir, target, raw, { sync: true })
    this.verifiedPins.delete(path.basename(target))
    syncDirectory(dir)
    return true
  }
  linkAndVerifyPinBySha(dir, source, target, expectedSha, expectedSize) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    if (!isRealPath(dir)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
    try {
      fs.linkSync(source, target)
      this.newPins.push(target)
    } catch (error) {
      if (['EXDEV', 'ENOENT', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EPERM'].includes(error.code)) return null
      if (error.code !== 'EEXIST') throw error
    }
    this.verifyPinBySha(dir, target, expectedSha, expectedSize, { sync: true })
    this.verifiedPins.delete(path.basename(target))
    syncDirectory(dir)
    return true
  }
  ensureDocumentPins(docId) {
    const images = this.q(`
      WITH RECURSIVE tree(doc) AS (
        SELECT ?
        UNION
        SELECT n.child FROM tree t
        JOIN spans s ON s.doc = t.doc
        JOIN nested n ON n.layout = s.layout
      )
      SELECT DISTINCT i.id, i.sha, i.size, i.pin
      FROM tree t
      JOIN spans s ON s.doc = t.doc
      JOIN layout_images li ON li.layout = s.layout
      JOIN images i ON i.id = li.image
    `).all(docId)
    if (!images.length) return true
    const dir = path.join(this.directory, 'media-pins')
    let allPinned = true
    for (const image of images) {
      if (image.pin !== image.sha) storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      const target = path.join(dir, image.pin)
      try {
        this.verifyPinBySha(dir, target, image.sha, image.size)
        continue
      } catch (error) {
        if (error.code !== 'ENOENT') throw error
      }
      const source = this.mediaLookup ? this.mediaLookup(image.sha, image.size) : null
      if (!source || !this.linkAndVerifyPinBySha(dir, source, target, image.sha, image.size)) {
        allPinned = false
      }
    }
    return allPinned
  }
  pin(raw) {
    if (!this.mediaLookup) return null
    const sha = sha256(raw)
    const dir = path.join(this.directory, 'media-pins')
    const known = this.q('SELECT id, size, pin FROM images WHERE sha=?').get(sha)
    if (known) {
      if (known.size !== raw.length || known.pin !== sha) {
        storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      }
      const target = path.join(dir, known.pin)
      try {
        this.verifyPinFile(dir, target, raw)
        return known.id
      } catch (error) {
        if (error.code !== 'ENOENT') throw error
      }
      const source = this.mediaLookup(sha, raw.length)
      if (!source) return null
      if (!this.linkAndVerifyPin(dir, source, target, raw)) return null
      return known.id
    }
    const source = this.mediaLookup(sha, raw.length)
    if (!source) return null
    const target = path.join(dir, sha)
    if (!this.linkAndVerifyPin(dir, source, target, raw)) return null
    return Number(
      this.q('INSERT INTO images(sha,size,pin) VALUES(?,?,?)').run(sha, raw.length, sha).lastInsertRowid
    )
  }
  *documentPieces(bytes, kind, sha) {
    const spans = storedChildren(bytes, kind, this.pageBytes)
    let pos = 0
    for (const { start, end, kind: childKind } of spans) {
      if (start > pos) yield* this.pieces(bytes.subarray(pos, start))
      const child = this.intern(bytes.subarray(start, end), childKind)
      yield [child.id, end - start, 2]
      pos = end
    }
    if (pos < bytes.length) yield* this.pieces(bytes.subarray(pos), pos === 0 ? sha : undefined)
  }
  populateSpans(doc, bytes, kind, sha) {
    let entries = [],
      at = 0
    const flush = () => {
      if (!entries.length) return
      const data = Buffer.allocUnsafe(entries.length * 12)
      let count = 0
      for (const [index, [id, length, codec]] of entries.entries()) {
        data.writeInt32LE(id, index * 12)
        data.writeUInt32LE(length, index * 12 + 4)
        data.writeUInt32LE(codec, index * 12 + 8)
        count += length
      }
      // An ordered tuple sequence shorter than a SHA-256 key is already an
      // exact, collision-free key. The old 32-byte namespace stays disjoint.
      const compact = data.length < 32
      const hash = compact ? data : Buffer.from(this.contentHash(data), 'hex')
      const existing = compact
        ? this.q(`SELECT id FROM layouts
            WHERE hash=? OR (length(hash)=32 AND length(entries)<32 AND entries=?) LIMIT 1`).get(data, data)
        : this.q('SELECT id FROM layouts WHERE hash=?').get(hash)
      const id =
        existing?.id ??
        Number(this.q('INSERT INTO layouts(hash,entries) VALUES(?,?)').run(hash, data).lastInsertRowid)
      if (!existing)
        for (const chunk of new Set(
          entries.filter((item) => item[2] !== 2 && item[0] > 0).map((item) => item[0])
        ))
          this.q('INSERT INTO members VALUES(?,?)').run(id, chunk)
      if (!existing)
        for (const child of new Set(entries.filter((item) => item[2] === 2).map((item) => item[0])))
          this.q('INSERT INTO nested VALUES(?,?)').run(id, child)
      if (!existing)
        for (const image of new Set(entries.filter((item) => item[0] < 0).map((item) => -item[0])))
          this.q('INSERT INTO layout_images VALUES(?,?)').run(id, image)
      this.q('INSERT INTO spans(doc,at,layout) VALUES(?,?,?)').run(doc, at, id)
      at += count
      entries = []
    }
    for (const piece of this.documentPieces(bytes, kind, sha)) {
      entries.push(piece)
      if (
        entries.length >= 96 ||
        (entries.length >= 12 && ((Math.imul(piece[0], 2654435761) >>> 21) & 31) === 0)
      )
        flush()
    }
    flush()
  }
  intern(bytes, kind) {
    const sha = this.contentHash(bytes),
      old = this.q('SELECT id,size FROM documents WHERE sha=?').get(sha)
    if (old) {
      if (old.size !== bytes.length) storageError('WORKFLOW_STORAGE_CONTENT_CHANGED')
      if (kind) this.q('INSERT OR IGNORE INTO versions VALUES(?,?)').run(kind, old.id)
      // Verify/repair every image pin reachable from this existing document
      // (including nested children). If any missing pin cannot be re-linked,
      // re-materialize the document's spans inline so readers never hit ENOENT.
      if (!this.ensureDocumentPins(old.id)) {
        const oldLayouts = this.q('SELECT DISTINCT layout FROM spans WHERE doc=?').all(old.id)
        this.q('DELETE FROM spans WHERE doc=?').run(old.id)
        this.populateSpans(old.id, bytes, kind, sha)
        this.releaseUnreferencedLayouts(oldLayouts)
      }
      return { id: old.id, sha, size: old.size }
    }
    const doc = Number(
      this.q('INSERT INTO documents(sha,size) VALUES(?,?)').run(sha, bytes.length).lastInsertRowid
    )
    if (kind) this.q('INSERT INTO versions VALUES(?,?)').run(kind, doc)
    this.populateSpans(doc, bytes, kind, sha)
    return { id: doc, sha, size: bytes.length }
  }
  #graphWitnessMatchesDefaultBinding() {
    const wRow = this.q(
      "SELECT f.doc, d.sha, d.size FROM files f JOIN documents d ON d.id=f.doc WHERE f.name='graph/witness'"
    ).get()
    if (!wRow) return false
    if (!this.q("SELECT 1 FROM versions WHERE kind='witness' AND doc=? LIMIT 1").get(wRow.doc)) return false
    // Verify cryptographic default-ledger binding FIRST (before any shared-doc
    // deduplication check) and NEVER swallow EIO / SQLite errors — only catch SyntaxError.
    const raw = this.range(wRow)
    let parsed
    try {
      parsed = JSON.parse(raw.toString('utf8'))
    } catch (error) {
      if (error instanceof SyntaxError) return false
      throw error
    }
    if (
      !parsed
      || typeof parsed !== 'object'
      || Array.isArray(parsed)
      || !['PREPARED', 'COMMITTED'].includes(parsed.phase)
      || !Number.isSafeInteger(parsed.revision)
      || parsed.revision < 1
      || typeof parsed.binding !== 'string'
      || !/^[a-f0-9]{64}$/.test(parsed.binding)
      || typeof parsed.checksum !== 'string'
      || !/^[a-f0-9]{64}$/.test(parsed.checksum)
    ) {
      return false
    }
    const { checksum, ...body } = parsed
    if (digest(body) !== checksum) return false

    const dirCandidates = new Set([this.directory, path.resolve(this.directory)])
    try { dirCandidates.add(fs.realpathSync(this.directory)) } catch {}
    for (const c of expandWindowsPathSpellings(this.directory, 'win32')) dirCandidates.add(c)
    const allDirSpellings = new Set(dirCandidates)
    for (const d of dirCandidates) {
      allDirSpellings.add(ordinaryPath(path.win32.resolve(ordinaryPath(d, 'win32')), 'win32').toLowerCase())
    }

    const rootCandidates = new Set()
    const addRoot = value => {
      if (typeof value !== 'string' || !value) return
      rootCandidates.add(value)
      rootCandidates.add(path.resolve(value))
      try { rootCandidates.add(fs.realpathSync(value)) } catch {}
      for (const c of expandWindowsPathSpellings(value, 'win32')) rootCandidates.add(c)
    }
    if (this.storageRoot) addRoot(this.storageRoot)
    for (const d of dirCandidates) {
      const api = d.startsWith('/') ? path.posix : path.win32
      let cursor = api.dirname(d)
      while (cursor && cursor !== api.dirname(cursor)) {
        rootCandidates.add(cursor)
        cursor = api.dirname(cursor)
      }
      if (cursor) rootCandidates.add(cursor)
    }
    const allRootSpellings = new Set(rootCandidates)
    for (const r of rootCandidates) {
      allRootSpellings.add(ordinaryPath(path.win32.resolve(ordinaryPath(r, 'win32')), 'win32').toLowerCase())
    }

    for (const candRoot of allRootSpellings) {
      for (const candDir of allDirSpellings) {
        if (digest({ projectRoot: candRoot, directory: candDir, file: 'dynamic-context.json' }) === parsed.binding) {
          return true
        }
      }
    }
    return false
  }
  #classifyPreOriginLegacyKey(name, docId) {
    if (name !== 'graph/state' && name !== 'graph/witness') return 'public'
    const hasDefaultInternal = Boolean(
      this.q('SELECT 1 FROM files WHERE name IN (?, ?) LIMIT 1').get(LEDGER_STATE_KEY, LEDGER_WITNESS_KEY)
    )
    if (hasDefaultInternal) return 'public'
    const expectedKind = name === 'graph/witness' ? 'witness' : 'graph'
    const tagged = Boolean(
      this.q('SELECT 1 FROM versions WHERE kind=? AND doc=? LIMIT 1').get(expectedKind, docId)
    )
    if (!tagged) return 'public'
    if (this.#graphWitnessMatchesDefaultBinding()) {
      return 'legacy_ledger'
    }
    const hasAnyInternalLedger = Boolean(
      this.q('SELECT 1 FROM files WHERE name >= ? AND name < ? LIMIT 1')
        .get(INTERNAL_LEDGER_PREFIX, '.unitflow-ledger0')
    )
    if (hasAnyInternalLedger) return 'public'
    const sharedWithOtherRow = Boolean(
      this.q('SELECT 1 FROM files WHERE doc=? AND name<>? LIMIT 1').get(docId, name)
    )
    return sharedWithOtherRow ? 'public' : 'legacy_ledger'
  }
  #inferRowOrigin(name, docId) {
    if (name.startsWith(INTERNAL_LEDGER_PREFIX)) return 'ledger'
    if (name === 'graph/state' || name === 'graph/witness') {
      return this.#classifyPreOriginLegacyKey(name, docId)
    }
    return 'public'
  }
  migrateLegacyLedgerRows() {
    if (this.readOnly) return false
    const pairs = [
      ['graph/state', LEDGER_STATE_KEY],
      ['graph/witness', LEDGER_WITNESS_KEY],
    ]
    const pending = []
    for (const [legacyKey, targetKey] of pairs) {
      const legacy = this.info(legacyKey)
      if (legacy && legacy.origin !== 'public' && !this.info(targetKey)) {
        pending.push([legacyKey, targetKey])
      }
    }
    if (!pending.length) return false
    return this.transaction(() => {
      let migrated = false
      for (const [legacyKey, targetKey] of pending) {
        const legacy = this.info(legacyKey)
        if (!legacy || legacy.origin === 'public' || this.info(targetKey)) continue
        this.q(
          `INSERT INTO files(name,parent,doc,generation,updated,origin) VALUES(?,?,?,?,?,'ledger')`
        ).run(targetKey, path.posix.dirname(targetKey), legacy.doc, legacy.generation, legacy.updated)
        this.q('DELETE FROM files WHERE name=?').run(legacyKey)
        this.writeGeneration++
        migrated = true
      }
      return migrated
    })
  }
  hasVirtualDirectory(name, { publicOnly = false } = {}) {
    const key = this.#key(name)
    const prefix = key + '/'
    const prefixEnd = key + '0'
    if (!publicOnly) {
      return Boolean(this.q('SELECT 1 FROM files WHERE name >= ? AND name < ? LIMIT 1').get(prefix, prefixEnd))
    }
    if (this.hasOriginColumn) {
      return Boolean(
        this.q("SELECT 1 FROM files WHERE name >= ? AND name < ? AND origin = 'public' LIMIT 1").get(prefix, prefixEnd)
      )
    }
    for (const row of this.q('SELECT name, doc FROM files WHERE name >= ? AND name < ?').iterate(prefix, prefixEnd)) {
      if (this.#inferRowOrigin(row.name, row.doc) === 'public') return true
    }
    return false
  }
  put(name, data, { exclusive = false, expected, revision, publicBlob = false } = {}) {
    assertNotRejectedAsync()
    name = this.#key(name)
    const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data)
    return this.transaction(() => {
      if (publicBlob && (
        name === 'graph'
        || name === 'graph/state'
        || name === 'graph/witness'
        || name.startsWith('graph/state/')
        || name.startsWith('graph/witness/')
      )) {
        this.migrateLegacyLedgerRows()
      }
      if (!publicBlob && (name === 'graph/state' || name === 'graph/witness')) {
        const suffix = name === 'graph/witness' ? 'witness' : 'state'
        const internalKey = name === 'graph/witness' ? LEDGER_WITNESS_KEY : LEDGER_STATE_KEY
        const existingAtLegacy = this.info(name)
        if (!existingAtLegacy || existingAtLegacy.origin === 'public') {
          if (this.info(internalKey)) {
            name = internalKey
          } else {
            const matches = this.q(
              'SELECT name FROM files WHERE name >= ? AND name < ? AND name LIKE ? LIMIT 2'
            ).all(INTERNAL_LEDGER_PREFIX, '.unitflow-ledger0', `${INTERNAL_LEDGER_PREFIX}%/${suffix}`)
            if (matches.length === 1) {
              name = matches[0].name
            }
          }
        }
      }
      const isInternalLedger = name.startsWith(INTERNAL_LEDGER_PREFIX)
      const old = this.info(name, { publicOnly: publicBlob })
      let hasTombstonedPhysicalAncestor = false
      for (let slash = name.indexOf('/'); slash !== -1; slash = name.indexOf('/', slash + 1)) {
        const ancestor = name.slice(0, slash)
        if (this.info(ancestor, { publicOnly: publicBlob })) {
          storageError('ENOTDIR')
        }
        if (!isInternalLedger && !hasTombstonedPhysicalAncestor) {
          const ancestorPath = path.join(this.directory, ...ancestor.split('/'))
          let ancestorPhysical = fs.lstatSync(ancestorPath, { throwIfNoEntry: false })
          if (
            ancestorPhysical
            && !ancestorPhysical.isSymbolicLink()
            && ancestorPhysical.isFile()
            && !this.info(ancestor, { publicOnly: true })
            && (this.hasTombstone(ancestor) || this.isPendingPhysicalDelete(ancestor))
          ) {
            if (this.hasCommittedTombstone(ancestor)) {
              try {
                fs.unlinkSync(ancestorPath)
                syncDirectory(path.dirname(ancestorPath))
              } catch (unlinkErr) {
                if (!['ENOENT', 'EBUSY', 'EPERM', 'EACCES'].includes(unlinkErr?.code)) throw unlinkErr
              }
              ancestorPhysical = fs.lstatSync(ancestorPath, { throwIfNoEntry: false })
            }
            if (ancestorPhysical && !ancestorPhysical.isSymbolicLink() && ancestorPhysical.isFile()) {
              hasTombstonedPhysicalAncestor = true
              continue
            }
          }
          if (ancestorPhysical) {
            if (ancestorPhysical.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
            if (!ancestorPhysical.isDirectory()) {
              storageError(ancestorPhysical.isFile() ? 'ENOTDIR' : 'WORKFLOW_STORAGE_UNSAFE_FILE')
            }
          }
        }
      }
      const hasDescendant = () => this.hasVirtualDirectory(name, { publicOnly: publicBlob })
      const physicalPath = isInternalLedger || hasTombstonedPhysicalAncestor
        ? null
        : path.join(this.directory, ...name.split('/'))
      const physical = physicalPath ? fs.lstatSync(physicalPath, { throwIfNoEntry: false }) : null
      if (physical) {
        if (physical.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (physical.isDirectory()) storageError(exclusive ? 'EEXIST' : 'EISDIR')
        if (!physical.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      }
      if (exclusive) {
        if (old) storageError('EEXIST')
        if (hasDescendant()) storageError('EEXIST')
        if (physical && !this.hasTombstone(name) && !this.isPendingPhysicalDelete(name)) {
          storageError('EEXIST')
        }
      } else if (hasDescendant()) {
        storageError('EISDIR')
      }
      if (expected !== undefined && (old?.sha ?? null) !== expected) storageError('CAS_CONFLICT')
      const doc = this.intern(bytes, storageDocumentKind(name, { publicBlob }))
      const rowOrigin = isInternalLedger
        ? 'ledger'
        : (!publicBlob && (name === 'graph/state' || name === 'graph/witness') ? 'legacy_ledger' : 'public')
      if (old?.sha !== doc.sha || old?.origin !== rowOrigin)
        this.q(
          `INSERT INTO files(name,parent,doc,generation,updated,origin) VALUES(?,?,?,?,?,?)
        ON CONFLICT(name) DO UPDATE SET doc=excluded.doc,generation=excluded.generation,updated=excluded.updated,origin=excluded.origin`
        ).run(name, path.posix.dirname(name), doc.id, (old?.generation ?? 0) + 1, Date.now(), rowOrigin)
      if (this.hasTombstonesTable) {
        this.q('DELETE FROM blob_tombstones WHERE name=?').run(name)
      }
      this.#recordPosixLiteralKey(name)
      if (old?.sha !== doc.sha && /^execution-view-v1\/[a-f0-9-]{36}\.json$/.test(name)) {
        const row = JSON.parse(bytes)
        if (
          row.id + '.json' !== path.posix.basename(name) ||
          !Number.isSafeInteger(row.sequence) ||
          !Number.isSafeInteger(row.revision) ||
          typeof row.key !== 'string' ||
          typeof row.state !== 'string'
        )
          storageError('INVALID_DISPLAY_RECORD')
        this.q(
          `INSERT INTO display_index VALUES(?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET rev=excluded.rev,state=excluded.state`
        ).run(name, row.id, row.key, row.sequence, row.revision, row.state)
      }
      // A supervision-only commit legitimately keeps the graph revision. Its
      // durable ordinal still advances and both exact states remain queryable.
      if (revision !== undefined && old?.sha !== doc.sha)
        this.q(
          'INSERT INTO state_history SELECT ?,coalesce(max(ordinal),0)+1,?,? FROM state_history WHERE series=?'
        ).run(name, revision, doc.id, name)
      if (old && old.doc !== doc.id) this.release(old.doc)
      this.writeGeneration++
      return { sha: doc.sha, size: bytes.length }
    })
  }
  info(name, { publicOnly = false } = {}) {
    const key = this.#key(name)
    const row = this.hasOriginColumn
      ? this.q(
        'SELECT f.doc,f.generation,f.updated,f.origin,d.sha,d.size FROM files f JOIN documents d ON d.id=f.doc WHERE f.name=?'
      ).get(key)
      : this.q(
        'SELECT f.doc,f.generation,f.updated,d.sha,d.size FROM files f JOIN documents d ON d.id=f.doc WHERE f.name=?'
      ).get(key)
    if (!row) return undefined
    const origin = this.hasOriginColumn ? (row.origin ?? 'public') : this.#inferRowOrigin(key, row.doc)
    if (publicOnly && origin !== 'public') return undefined
    return this.hasOriginColumn ? row : { ...row, origin }
  }
  list(directory, { publicOnly = false } = {}) {
    const root = directory === '.' ? '' : this.#key(directory) + '/'
    const prefixEnd = root ? root.slice(0, -1) + '0' : null
    let rows
    if (publicOnly && this.hasOriginColumn) {
      rows = root
        ? this.q("SELECT name FROM files WHERE name>=? AND name<? AND origin='public' ORDER BY name").iterate(root, prefixEnd)
        : this.q("SELECT name FROM files WHERE origin='public' ORDER BY name").iterate()
    } else if (publicOnly) {
      const rawRows = root
        ? this.q('SELECT name, doc FROM files WHERE name>=? AND name<? ORDER BY name').iterate(root, prefixEnd)
        : this.q('SELECT name, doc FROM files ORDER BY name').iterate()
      const filtered = []
      for (const row of rawRows) {
        if (this.#inferRowOrigin(row.name, row.doc) === 'public') filtered.push(row)
      }
      rows = filtered
    } else {
      rows = root
        ? this.q('SELECT name FROM files WHERE name>=? AND name<? ORDER BY name').iterate(root, prefixEnd)
        : this.q('SELECT name FROM files ORDER BY name').iterate()
    }
    return [...new Set(Array.from(rows, row => row.name.slice(root.length).split('/', 1)[0]))]
  }
  read(name, start = 0, length, metrics) {
    return this.withReadSnapshot(() => {
      const row = this.info(name)
      if (!row) storageError('ENOENT')
      return this.range(row, start, length, metrics)
    })
  }
  readFileRange(name, start = 0, end = undefined, metrics, { publicOnly = false } = {}) {
    return this.withReadSnapshot(() => {
      const info = this.info(name, { publicOnly })
      if (!info) return null
      if (start === Infinity) return Buffer.alloc(0)
      if (!Number.isSafeInteger(start) || start < 0) storageError('WORKFLOW_STORAGE_RANGE')
      if (end !== undefined && end !== Infinity && (!Number.isSafeInteger(end) || end < 0)) {
        storageError('WORKFLOW_STORAGE_RANGE')
      }
      if (start >= info.size) return Buffer.alloc(0)
      const clampedEnd = end === undefined || end === Infinity ? info.size : Math.min(info.size, end)
      const length = Math.max(0, clampedEnd - start)
      if (length === 0) return Buffer.alloc(0)
      return this.range(info, start, length, metrics)
    })
  }
  range(row, start = 0, length = row.size - start, metrics, verify = true) {
    if (
      !Number.isSafeInteger(start) ||
      !Number.isSafeInteger(length) ||
      start < 0 ||
      length < 0 ||
      start > row.size
    )
      storageError('WORKFLOW_STORAGE_RANGE')
    const end = Math.min(row.size, start + length)
    if (start === end) return Buffer.alloc(0)
    const full = verify && start === 0 && end === row.size
    return this.withReadSnapshot(() => {
      const base = this.q('SELECT max(at) AS at FROM spans WHERE doc=? AND at<=?').get(row.doc, start)?.at
      if (base === null || base === undefined) storageError('WORKFLOW_STORAGE_CONTENT_MISSING')
      const result = []
      for (const span of this.q(
        'SELECT s.at,l.entries FROM spans s JOIN layouts l ON l.id=s.layout WHERE s.doc=? AND s.at>=? AND s.at<? ORDER BY s.at'
      ).all(row.doc, base, end)) {
        const list = Buffer.from(span.entries)
        let cursor = span.at
        for (let i = 0; i < list.length && cursor < end; i += 12) {
          const id = list.readInt32LE(i),
            size = list.readUInt32LE(i + 4),
            encoded = list.readUInt32LE(i + 8)
          const low = Math.max(0, start - cursor),
            high = Math.min(size, end - cursor)
          cursor += size
          if (low >= high) continue
          let piece
          if (encoded === 2) {
            const child = this.q('SELECT id AS doc,size,sha FROM documents WHERE id=?').get(id)
            if (!child || child.size !== size) storageError('WORKFLOW_STORAGE_CONTENT_MISSING')
            piece = this.range(child, low, high - low, metrics, verify && !full)
          } else if (id < 0) {
            const image = this.q('SELECT pin,size FROM images WHERE id=?').get(-id)
            const from = Math.floor(low / 4) * 3,
              to = Math.min(image.size, Math.ceil(high / 4) * 3)
            const fd = openNoFollow(
              path.join(this.directory, 'media-pins', image.pin),
              fs.constants.O_RDONLY
            )
            try {
              const stat = fs.fstatSync(fd, { bigint: true }),
                signature = [stat.dev, stat.ino, stat.size, stat.ctimeNs, stat.mtimeNs].join(':')
              if (this.verifiedPins.get(image.pin) !== signature) {
                if (sha256(fs.readFileSync(fd)) !== image.pin)
                  storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
                this.verifiedPins.set(image.pin, signature)
                if (metrics) metrics.verifiedBytes = (metrics.verifiedBytes ?? 0) + Number(stat.size)
              }
              const info = fs.fstatSync(fd),
                bytes = Buffer.alloc(to - from)
              if (!info.isFile() || info.size !== image.size)
                storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
              let readOffset = 0
              while (readOffset < bytes.length) {
                const n = fs.readSync(fd, bytes, readOffset, bytes.length - readOffset, from + readOffset)
                if (n <= 0) storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
                readOffset += n
              }
              piece = Buffer.from(bytes.toString('base64').slice(low % 4, (low % 4) + high - low))
              if (metrics) metrics.decodedBytes += bytes.length
            } finally {
              fs.closeSync(fd)
            }
          } else {
            const blob = this.q('SELECT codec,data,hash FROM chunks WHERE id=?').get(id)
            if (!blob) storageError('WORKFLOW_STORAGE_CONTENT_MISSING')
            const raw = blob.codec ? zstdDecompressSync(blob.data) : Buffer.from(blob.data)
            if (verify && !full && !Buffer.from(blob.hash).equals(Buffer.from(this.contentHash(raw), 'hex')))
              storageError('WORKFLOW_STORAGE_CONTENT_CHANGED')
            if (metrics) metrics.decodedBytes += raw.length
            piece = encoded ? Buffer.from(raw.toString('base64').slice(low, high)) : raw.subarray(low, high)
          }
          result.push(piece)
        }
      }
      const data = Buffer.concat(result)
      if (data.length !== end - start || (full && this.contentHash(data) !== row.sha))
        storageError('WORKFLOW_STORAGE_CONTENT_CHANGED')
      return data
    })
  }
  releaseUnreferencedLayouts(layouts) {
    for (const { layout } of layouts) {
      if (this.q('SELECT 1 FROM spans WHERE layout=? LIMIT 1').get(layout)) continue
      const chunks = this.q('SELECT chunk FROM members WHERE layout=?').all(layout)
      const children = this.q('SELECT child FROM nested WHERE layout=?').all(layout)
      this.q('DELETE FROM layouts WHERE id=?').run(layout)
      for (const { child } of children) this.release(child)
      for (const { chunk } of chunks)
        this.q('DELETE FROM chunks WHERE id=? AND NOT EXISTS(SELECT 1 FROM members WHERE chunk=?)').run(
          chunk,
          chunk
        )
    }
  }
  release(doc) {
    if (
      this.q('SELECT 1 FROM nested WHERE child=? LIMIT 1').get(doc) ||
      this.q('SELECT 1 FROM stream_parts WHERE doc=? LIMIT 1').get(doc) ||
      this.q('SELECT 1 FROM files WHERE doc=? LIMIT 1').get(doc) ||
      this.q('SELECT 1 FROM state_history WHERE doc=? LIMIT 1').get(doc)
    )
      return
    const layouts = this.q('SELECT DISTINCT layout FROM spans WHERE doc=?').all(doc)
    this.q('DELETE FROM documents WHERE id=?').run(doc)
    this.releaseUnreferencedLayouts(layouts)
  }
  appendStream(name, offset, bytes) {
    assertNotRejectedAsync()
    name = this.#key(name)
    return this.transaction(() => {
      this.#recordPosixLiteralKey(name)
      const inserted = this.q('INSERT OR IGNORE INTO streams VALUES(?,0)').run(name)
      const current = this.q('SELECT size FROM streams WHERE name=?').get(name)
      if (current.size !== offset) storageError('WORKFLOW_STREAM_OFFSET_CONFLICT')
      if (!bytes.length) {
        if (inserted.changes > 0) this.writeGeneration++
        return
      }
      const doc = this.intern(bytes)
      this.q('INSERT INTO stream_parts VALUES(?,?,?)').run(name, offset, doc.id)
      this.q('UPDATE streams SET size=? WHERE name=?').run(offset + bytes.length, name)
      this.writeGeneration++
    })
  }
  readStream(name, start = 0, length) {
    assertNotRejectedAsync()
    name = this.#key(name)
    return this.withReadSnapshot(() => {
      const size = this.q('SELECT size FROM streams WHERE name=?').get(name)?.size ?? 0
      const end = Math.min(size, start + (length ?? size))
      if (start >= end) return Buffer.alloc(0)
      const base = this.q('SELECT max(at) AS at FROM stream_parts WHERE name=? AND at<=?').get(name, start).at
      const pieces = []
      for (const row of this.q(
        'SELECT p.at,p.doc,d.size,d.sha FROM stream_parts p JOIN documents d ON d.id=p.doc WHERE p.name=? AND p.at>=? AND p.at<? ORDER BY p.at'
      ).iterate(name, base, end)) {
        const lo = Math.max(0, start - row.at),
          hi = Math.min(row.size, end - row.at)
        pieces.push(this.range(row, lo, hi - lo))
      }
      return Buffer.concat(pieces)
    })
  }
  remove(name) {
    assertNotRejectedAsync()
    name = this.#key(name)
    this.transaction(() => {
      const row = this.info(name)
      if (row) {
        this.q('DELETE FROM files WHERE name=?').run(name)
        this.release(row.doc)
        this.writeGeneration++
      }
    })
  }
  close({ switchToDeleteMode = false } = {}) {
    if (this.closed) {
      this.rawDb.close()
      return
    }
    this.closed = true
    let remaining = 0
    if (!this.readOnly && this._writableFileKey) {
      const prev = openWritableDbCountByFile.get(this._writableFileKey) ?? 0
      remaining = Math.max(0, prev - 1)
      if (remaining === 0) openWritableDbCountByFile.delete(this._writableFileKey)
      else openWritableDbCountByFile.set(this._writableFileKey, remaining)
    }
    const suppressDeleteSwitch = !isMainThread && Boolean(workerData && typeof workerData === 'object' && workerData.keepWalOnClose)
    if (switchToDeleteMode && !this.readOnly && remaining === 0 && !suppressDeleteSwitch && this.rawDb) {
      try {
        if (!this.rawDb.isTransaction) {
          this.rawDb.exec('PRAGMA busy_timeout=0; PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE')
        }
      } catch {}
    }
    this.rawDb.close()
  }
}
