// SPDX-License-Identifier: GPL-3.0-only
/**
 * SQLite-backed implementation of Host Protocol v1 FlowJournalStore.
 *
 * Supports two storage modes transparently:
 * - WorkflowDatabase mode (shared workflow.sqlite via storage.db)
 * - Standalone files mode (private flow-journal.sqlite in directory with 0o600 / O_NOFOLLOW)
 *
 * Preserves the exact 10 tables & 3 indexes from the legacy workflow journal schema.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import fs from 'node:fs'
import path from 'node:path'
import { flowError } from 'unitflow-core/registry'
import { openPrivateDatabase, openReadOnlySqlite, privateFile, storageError } from '../workflow-database.mjs'

const FORBIDDEN_FIELD_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype'])
const journalTxContext = new AsyncLocalStorage()

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS flow_invocation(id TEXT PRIMARY KEY,hook TEXT,scope TEXT,version TEXT,data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS flow_active ON flow_invocation(hook,scope) WHERE json_extract(data,'$.status') IN ('running','waiting');
CREATE TABLE IF NOT EXISTS flow_step(inv TEXT,k TEXT,hash TEXT,phase TEXT,value TEXT,PRIMARY KEY(inv,k));
CREATE TABLE IF NOT EXISTS flow_event(seq INTEGER PRIMARY KEY,id TEXT UNIQUE,scope TEXT,kind TEXT,value TEXT);
CREATE INDEX IF NOT EXISTS flow_event_scope ON flow_event(scope,seq);
CREATE TABLE IF NOT EXISTS flow_material(seq INTEGER PRIMARY KEY,id TEXT UNIQUE,scope TEXT,kind TEXT,preview TEXT,body TEXT);
CREATE INDEX IF NOT EXISTS flow_material_scope ON flow_material(scope,seq);
CREATE TABLE IF NOT EXISTS flow_owner(scope TEXT PRIMARY KEY,owner TEXT,generation INTEGER);
CREATE TABLE IF NOT EXISTS flow_source(id TEXT PRIMARY KEY,scope TEXT);
CREATE TABLE IF NOT EXISTS flow_index(scope TEXT PRIMARY KEY,version TEXT);
CREATE TABLE IF NOT EXISTS flow_binding(hash TEXT PRIMARY KEY,profile TEXT);
CREATE TABLE IF NOT EXISTS flow_script_archive(hash TEXT PRIMARY KEY,body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS flow_script_recovery(origin TEXT PRIMARY KEY,bindingHash TEXT NOT NULL,sha256 TEXT NOT NULL,provenance TEXT NOT NULL);
`

function placeholders(count) {
  return Array.from({ length: count }, () => '?').join(',')
}

function parseJsonValue(raw) {
  if (raw === null || raw === undefined) return null
  return JSON.parse(raw)
}

function isAsyncCallable(fn) {
  if (typeof fn !== 'function') return false
  const tag = Object.prototype.toString.call(fn)
  return tag === '[object AsyncFunction]' || tag === '[object AsyncGeneratorFunction]'
}

function assertField(field) {
  if (typeof field !== 'string') {
    throw flowError('FLOW_INVALID_FIELD', String(field))
  }
  for (const part of field.split('.')) {
    if (FORBIDDEN_FIELD_SEGMENTS.has(part)) {
      throw flowError('FLOW_INVALID_FIELD', field)
    }
  }
  return field
}

function getField(obj, field) {
  let cursor = obj
  for (const part of String(field).split('.')) {
    if (cursor == null || typeof cursor !== 'object') return undefined
    if (Array.isArray(cursor) && part === 'length') {
      cursor = cursor.length
      continue
    }
    if (!Object.prototype.hasOwnProperty.call(cursor, part)) return undefined
    cursor = cursor[part]
  }
  return cursor
}

function openStandaloneJournalDb(directory) {
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  const dirReal = fs.realpathSync(directory)
  const file = path.join(dirReal, 'flow-journal.sqlite')
  const db = openPrivateDatabase(file)
  try {
    db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;')
    for (const suffix of ['', '-wal', '-shm', '-journal']) {
      const candidate = file + suffix
      if (fs.lstatSync(candidate, { throwIfNoEntry: false })) {
        try {
          fs.chmodSync(candidate, 0o600)
        } catch (chmodError) {
          if (chmodError?.code !== 'ENOENT') throw chmodError
        }
      }
    }
    return db
  } catch (error) {
    try { db.close() } catch {}
    throw error
  }
}

function openStandaloneJournalDbReadOnly(directory) {
  const dirStat = fs.lstatSync(directory, { throwIfNoEntry: false })
  if (!dirStat) return null
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  const dirReal = fs.realpathSync(directory)
  const file = path.join(dirReal, 'flow-journal.sqlite')
  const fileStat = fs.lstatSync(file, { throwIfNoEntry: false })
  if (!fileStat) return null
  privateFile(file)
  for (const suffix of ['-wal', '-shm', '-journal']) {
    if (fs.lstatSync(file + suffix, { throwIfNoEntry: false })) privateFile(file + suffix)
  }
  return openReadOnlySqlite(file)
}

export class SqliteFlowJournalStore {
  #host = null
  #db = null
  #ownsDb = false
  #readOnly = false
  #knownTables = new Set()
  #statements = new Map()
  #closed = false
  #txDepth = 0
  #savepointSeq = 0

  /**
   * @param {{ db?: any, workflowDatabase?: any, directory?: string, readOnly?: boolean }} options
   */
  constructor(options = {}) {
    const host = options.workflowDatabase ?? (typeof options.db?.q === 'function' && options.db?.db ? options.db : null)
    this.#readOnly = Boolean(options.readOnly || host?.readOnly)
    if (host) {
      this.#host = host
      this.#db = host.db
      this.#ownsDb = false
      if (!this.#readOnly) {
        this.#host.transaction(() => {
          this.#db.exec(SCHEMA_SQL)
        })
      }
    } else if (options.db && typeof options.db.prepare === 'function') {
      this.#db = options.db
      this.#ownsDb = Boolean(options.ownsDb)
      if (!this.#readOnly) {
        try {
          this.#db.exec(SCHEMA_SQL)
        } catch (error) {
          if (this.#ownsDb) {
            try { this.#db.close() } catch {}
          }
          throw error
        }
      }
    } else if (typeof options.directory === 'string' && options.directory) {
      if (this.#readOnly) {
        this.#db = openStandaloneJournalDbReadOnly(options.directory)
        this.#ownsDb = Boolean(this.#db)
      } else {
        this.#db = openStandaloneJournalDb(options.directory)
        this.#ownsDb = true
        try {
          this.#db.exec(SCHEMA_SQL)
        } catch (error) {
          try { this.#db.close() } catch {}
          throw error
        }
      }
    } else {
      throw flowError('UNITFLOW_JOURNAL_STORAGE_REQUIRED')
    }
  }

  #assertOpen() {
    if (this.#closed) {
      storageError('WORKFLOW_STORAGE_CLOSED')
    }
  }

  #assertWritable() {
    this.#assertOpen()
    if (this.#readOnly) {
      storageError('WORKFLOW_STORAGE_READ_ONLY')
    }
  }

  #hasTable(tableName) {
    if (!this.#readOnly) return true
    if (!this.#db) return false
    if (this.#knownTables.has(tableName)) return true
    const row = this.#q("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(tableName)
    if (row) {
      this.#knownTables.add(tableName)
      return true
    }
    return false
  }

  #assertNotRejectedAsync(start = journalTxContext.getStore()) {
    for (let scope = start; scope; scope = scope.parent) {
      if (scope.rejectedAsync) {
        throw flowError('FLOW_ASYNC_TRANSACTION')
      }
    }
  }

  #q(sql) {
    this.#assertOpen()
    this.#assertNotRejectedAsync()
    if (this.#host) return this.#host.q(sql)
    let stmt = this.#statements.get(sql)
    if (!stmt) {
      stmt = this.#db.prepare(sql)
      this.#statements.set(sql, stmt)
    }
    return stmt
  }

  #createTxScope(scope) {
    const assertScopeActive = () => {
      this.#assertOpen()
      this.#assertNotRejectedAsync(scope)
      this.#assertNotRejectedAsync()
      if (!scope.active) throw flowError('FLOW_ASYNC_TRANSACTION')
    }
    const txProxy = new Proxy(this, {
      get(target, prop) {
        if (
          prop === 'close'
          || prop === 'open'
          || prop === Symbol.dispose
          || (Symbol.asyncDispose !== undefined && prop === Symbol.asyncDispose)
        ) {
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
        if (typeof value !== 'function') return value
        return (...args) => {
          assertScopeActive()
          const result = value.apply(target, args)
          return result === target ? txProxy : result
        }
      },
    })
    return txProxy
  }

  tx(fn) {
    this.#assertWritable()
    this.#assertNotRejectedAsync()
    if (isAsyncCallable(fn)) {
      const error = flowError('FLOW_ASYNC_TRANSACTION')
      if (this.#host?.inTransaction) this.#host.rollbackReason ??= error
      throw error
    }
    const parentScope = journalTxContext.getStore() ?? null
    const scope = { owner: this, parent: parentScope, active: true, aborted: false, rejectedAsync: false }
    const txScope = this.#createTxScope(scope)
    const rejectIfAsync = value => {
      if (value && typeof value.then === 'function') {
        scope.aborted = true
        scope.rejectedAsync = true
        scope.active = false
        this.#host?.markCurrentTransactionAsyncRejected?.()
        try { value.then(() => {}, () => {}) } catch {}
        throw flowError('FLOW_ASYNC_TRANSACTION')
      }
      return value
    }
    if (this.#host) {
      return this.#host.transaction(() => {
        try {
          return journalTxContext.run(scope, () => rejectIfAsync(fn(txScope)))
        } finally {
          scope.active = false
        }
      })
    }
    if (this.#txDepth > 0 || this.#db.isTransaction) {
      const savepoint = `flow_sp_${++this.#savepointSeq}`
      this.#db.exec(`SAVEPOINT ${savepoint}`)
      this.#txDepth++
      try {
        const value = journalTxContext.run(scope, () => rejectIfAsync(fn(txScope)))
        this.#db.exec(`RELEASE SAVEPOINT ${savepoint}`)
        return value
      } catch (error) {
        scope.active = false
        try {
          if (this.#db.isTransaction) {
            this.#db.exec(`ROLLBACK TO SAVEPOINT ${savepoint}; RELEASE SAVEPOINT ${savepoint}`)
          }
        } catch {}
        throw error
      } finally {
        scope.active = false
        this.#txDepth--
      }
    }
    this.#db.exec('BEGIN IMMEDIATE')
    this.#txDepth++
    try {
      const value = journalTxContext.run(scope, () => rejectIfAsync(fn(txScope)))
      this.#db.exec('COMMIT')
      return value
    } catch (error) {
      scope.active = false
      try {
        if (this.#db.isTransaction) this.#db.exec('ROLLBACK')
      } catch {}
      throw error
    } finally {
      scope.active = false
      this.#txDepth--
      if (this.#txDepth === 0) this.#savepointSeq = 0
    }
  }

  getInvocation(id) {
    this.#assertOpen()
    if (!this.#hasTable('flow_invocation')) return undefined
    const row = this.#q('SELECT data FROM flow_invocation WHERE id=?').get(id)
    return row ? JSON.parse(row.data) : undefined
  }

  bindInvocation(row, profile) {
    this.#assertWritable()
    this.#assertNotRejectedAsync()
    return this.tx(() => {
      const saved = this.getInvocation(row.id)
      if (saved) return saved
      this.#q('INSERT OR IGNORE INTO flow_binding(hash,profile) VALUES(?,?)')
        .run(row.profile, JSON.stringify(profile))
      this.#q('INSERT INTO flow_invocation(id,hook,scope,version,data) VALUES(?,?,?,?,?)')
        .run(row.id, row.hook, row.scope, row.profile, JSON.stringify(row))
      return structuredClone(row)
    })
  }

  saveInvocation(row) {
    this.#assertWritable()
    this.#assertNotRejectedAsync()
    return this.tx(() => {
      this.#q('UPDATE flow_invocation SET data=? WHERE id=?').run(JSON.stringify(row), row.id)
      return structuredClone(row)
    })
  }

  findLatestActiveInvocation(hook, scope) {
    this.#assertOpen()
    if (!this.#hasTable('flow_invocation')) return undefined
    const row = this.#q(
      `SELECT data FROM flow_invocation
       WHERE hook=? AND scope=? AND json_extract(data,'$.status') IN ('running','waiting')
       ORDER BY rowid DESC LIMIT 1`,
    ).get(hook, scope)
    return row ? JSON.parse(row.data) : undefined
  }

  findDetachedBoundaries() {
    this.#assertOpen()
    if (!this.#hasTable('flow_invocation')) return []
    const rows = this.#q(
      `SELECT data FROM flow_invocation
       WHERE hook IN ('betweenUnits','onBlockage')
         AND json_extract(data,'$.status') IN ('running','waiting')
         AND COALESCE(json_extract(data,'$.event.kind'),'') != 'stage'
       ORDER BY rowid`,
    ).all()
    return rows.map(row => JSON.parse(row.data))
  }

  findInvocationByField(hook, scope, field, value) {
    this.#assertOpen()
    assertField(field)
    if (!this.#hasTable('flow_invocation')) return undefined
    if (typeof value === 'number' && !Number.isFinite(value)) return undefined
    for (const row of this.#q(
      'SELECT data FROM flow_invocation WHERE hook=? AND scope=? ORDER BY rowid DESC',
    ).iterate(hook, scope)) {
      const parsed = JSON.parse(row.data)
      if (getField(parsed, field) === value) return parsed
    }
    return undefined
  }

  findLatestInvocationWithField(hook, scope, field) {
    this.#assertOpen()
    assertField(field)
    if (!this.#hasTable('flow_invocation')) return undefined
    for (const row of this.#q(
      'SELECT data FROM flow_invocation WHERE hook=? AND scope=? ORDER BY rowid DESC',
    ).iterate(hook, scope)) {
      const parsed = JSON.parse(row.data)
      const candidate = getField(parsed, field)
      if (candidate !== undefined && candidate !== null) return parsed
    }
    return undefined
  }

  findLatestActiveStageInvocation(scope, stage) {
    this.#assertOpen()
    if (!this.#hasTable('flow_invocation')) return undefined
    const row = this.#q(
      `SELECT data FROM flow_invocation
       WHERE hook='betweenUnits' AND scope=?
         AND json_extract(data,'$.status') IN ('running','waiting')
         AND json_extract(data,'$.event.stage')=?
       ORDER BY rowid DESC LIMIT 1`,
    ).get(scope, stage)
    return row ? JSON.parse(row.data) : undefined
  }

  findReadyWaitingInputInvocation() {
    this.#assertOpen()
    if (!this.#hasTable('flow_invocation')) return undefined
    const row = this.#q(
      `SELECT data FROM flow_invocation
       WHERE hook='onUserInput'
         AND json_extract(data,'$.status')='waiting'
         AND json_extract(data,'$.waitKind')='event'
         AND json_extract(data,'$.wake.step') IS NOT NULL
         AND json_extract(data,'$.wake.step')=json_extract(data,'$.waitStep')
       ORDER BY rowid LIMIT 1`,
    ).get()
    return row ? JSON.parse(row.data) : undefined
  }

  listRunningInvocations({ hook, excludeHooks = [] } = {}) {
    this.#assertOpen()
    if (!this.#hasTable('flow_invocation')) return []
    const clauses = [`json_extract(data,'$.status') IN ('running','waiting')`]
    const params = []
    if (hook) {
      clauses.push('hook=?')
      params.push(hook)
    }
    if (excludeHooks.length) {
      clauses.push(`hook NOT IN (${placeholders(excludeHooks.length)})`)
      params.push(...excludeHooks)
    }
    const sql = `SELECT data FROM flow_invocation WHERE ${clauses.join(' AND ')} ORDER BY rowid`
    return this.#q(sql).all(...params).map(row => JSON.parse(row.data))
  }

  getBindingProfile(hash) {
    this.#assertOpen()
    if (!this.#hasTable('flow_binding')) return undefined
    const row = this.#q('SELECT profile FROM flow_binding WHERE hash=?').get(hash)
    return row ? JSON.parse(row.profile) : undefined
  }

  getStep(invId, key) {
    this.#assertOpen()
    if (!this.#hasTable('flow_step')) return undefined
    const row = this.#q('SELECT hash,phase,value FROM flow_step WHERE inv=? AND k=?').get(invId, String(key))
    return row ? { hash: row.hash, phase: row.phase, value: parseJsonValue(row.value) } : undefined
  }

  listStepKeys(invId) {
    this.#assertOpen()
    if (!this.#hasTable('flow_step')) return []
    return this.#q('SELECT k FROM flow_step WHERE inv=? ORDER BY rowid').all(invId).map(row => row.k)
  }

  listStepsOrdered(invId) {
    this.#assertOpen()
    if (!this.#hasTable('flow_step')) return []
    return this.#q('SELECT k,hash,phase,value FROM flow_step WHERE inv=? ORDER BY rowid')
      .all(invId)
      .map(row => ({ k: row.k, hash: row.hash, phase: row.phase, value: parseJsonValue(row.value) }))
      .sort((a, b) => {
        const na = a.k === '' ? NaN : Number(a.k)
        const nb = b.k === '' ? NaN : Number(b.k)
        if (Number.isFinite(na) && Number.isFinite(nb) && na !== nb) return na - nb
        return String(a.k).localeCompare(String(b.k))
      })
  }

  startStep(invId, key, hash) {
    this.#assertWritable()
    this.#assertNotRejectedAsync()
    this.tx(() => {
      const k = String(key)
      const exists = this.#q('SELECT 1 FROM flow_step WHERE inv=? AND k=?').get(invId, k)
      if (exists) throw flowError('FLOW_STEP_DUPLICATE', key)
      this.#q("INSERT INTO flow_step(inv,k,hash,phase,value) VALUES(?,?,?,'started',NULL)").run(invId, k, hash)
    })
  }

  finishStep(invId, key, hash, value) {
    this.#assertWritable()
    this.#assertNotRejectedAsync()
    return this.tx(() => {
      const res = this.#q("UPDATE flow_step SET phase='done', value=? WHERE inv=? AND k=? AND hash=? AND phase='started'")
        .run(JSON.stringify(value ?? null), invId, String(key), hash)
      return Number(res?.changes ?? 0) > 0
    })
  }

  copyStep(toInvId, step) {
    this.#assertWritable()
    this.#assertNotRejectedAsync()
    this.tx(() => {
      this.#q(
        `INSERT INTO flow_step(inv,k,hash,phase,value) VALUES(?,?,?,?,?)
         ON CONFLICT(inv,k) DO UPDATE SET hash=excluded.hash, phase=excluded.phase, value=excluded.value`,
      ).run(toInvId, String(step.k), step.hash, step.phase, JSON.stringify(step.value ?? null))
    })
  }

  countSteps(invId) {
    this.#assertOpen()
    if (!this.#hasTable('flow_step')) return 0
    const row = this.#q('SELECT COUNT(*) AS count FROM flow_step WHERE inv=?').get(invId)
    return Number(row?.count ?? 0)
  }

  appendEvent(id, scope, kind, value) {
    this.#assertWritable()
    this.#assertNotRejectedAsync()
    this.tx(() => {
      this.#q('INSERT OR IGNORE INTO flow_event(id,scope,kind,value) VALUES(?,?,?,?)')
        .run(id, scope, kind, JSON.stringify(value ?? null))
    })
  }

  hasWaitEvent(scope, invocationId, name) {
    this.#assertOpen()
    if (!this.#hasTable('flow_event')) return null
    const row = this.#q(
      `SELECT value FROM flow_event
       WHERE scope=? AND kind='wait'
         AND json_extract(value,'$.invocation')=?
         AND json_extract(value,'$.name')=?
       ORDER BY seq LIMIT 1`,
    ).get(scope, invocationId, name)
    if (!row) return null
    const parsed = JSON.parse(row.value)
    return { step: parsed.step }
  }

  putMaterial(id, scope, kind, preview, body) {
    this.#assertWritable()
    this.#assertNotRejectedAsync()
    this.tx(() => {
      this.#q('INSERT OR IGNORE INTO flow_material(id,scope,kind,preview,body) VALUES(?,?,?,?,?)')
        .run(id, scope, kind, preview, body)
    })
  }

  queryEntries(table, scopes, { cursor = 0, through, limit = 32, kinds } = {}) {
    this.#assertOpen()
    const isEvent = table === 'event'
    const tableName = isEvent ? 'flow_event' : 'flow_material'
    if (!this.#hasTable(tableName)) {
      return { rows: [], cursor, through: through ?? 0 }
    }
    const maxRow = this.#q(`SELECT COALESCE(MAX(seq), 0) AS maxSeq FROM ${tableName}`).get()
    const max = through ?? Number(maxRow?.maxSeq ?? 0)
    if (!Array.isArray(scopes) || !scopes.length || (Array.isArray(kinds) && !kinds.length)) {
      return { rows: [], cursor, through: max }
    }
    const cols = isEvent ? 'seq,id,scope,kind,value' : 'seq,id,scope,kind,preview'
    const clauses = ['seq > ?', 'seq <= ?', `scope IN (${placeholders(scopes.length)})`]
    const params = [cursor, max, ...scopes]
    if (Array.isArray(kinds) && kinds.length) {
      clauses.push(`kind IN (${placeholders(kinds.length)})`)
      params.push(...kinds)
    }
    params.push(limit)
    const sql = `SELECT ${cols} FROM ${tableName} WHERE ${clauses.join(' AND ')} ORDER BY seq LIMIT ?`
    const rawRows = this.#q(sql).all(...params)
    const rows = isEvent
      ? rawRows.map(r => ({ seq: Number(r.seq), id: r.id, scope: r.scope, kind: r.kind, value: parseJsonValue(r.value) }))
      : rawRows.map(r => ({ seq: Number(r.seq), id: r.id, scope: r.scope, kind: r.kind, preview: r.preview }))
    return {
      rows,
      cursor: rows.at(-1)?.seq ?? cursor,
      through: max,
    }
  }

  readMaterial(id, scopes) {
    this.#assertOpen()
    if (!this.#hasTable('flow_material')) return undefined
    if (!Array.isArray(scopes) || !scopes.length) return undefined
    const row = this.#q(
      `SELECT body,kind FROM flow_material WHERE id=? AND scope IN (${placeholders(scopes.length)}) LIMIT 1`,
    ).get(id, ...scopes)
    return row ? { body: row.body, kind: row.kind } : undefined
  }

  getOwner(scope) {
    this.#assertOpen()
    if (!this.#hasTable('flow_owner')) return undefined
    const row = this.#q('SELECT scope,owner,generation FROM flow_owner WHERE scope=?').get(scope)
    return row ? { scope: row.scope, owner: row.owner, generation: Number(row.generation) } : undefined
  }

  setOwner(scope, owner, generation) {
    this.#assertWritable()
    this.#assertNotRejectedAsync()
    this.tx(() => {
      this.#q(
        `INSERT INTO flow_owner(scope,owner,generation) VALUES(?,?,?)
         ON CONFLICT(scope) DO UPDATE SET owner=excluded.owner, generation=excluded.generation`,
      ).run(scope, owner, generation)
    })
  }

  hasSource(id) {
    this.#assertOpen()
    if (!this.#hasTable('flow_source')) return false
    return Boolean(this.#q('SELECT 1 FROM flow_source WHERE id=?').get(id))
  }

  markSource(id, scope) {
    this.#assertWritable()
    this.#assertNotRejectedAsync()
    this.tx(() => {
      this.#q('INSERT OR IGNORE INTO flow_source(id,scope) VALUES(?,?)').run(id, scope)
    })
  }

  getIndexVersion(scope) {
    this.#assertOpen()
    if (!this.#hasTable('flow_index')) return undefined
    const row = this.#q('SELECT version FROM flow_index WHERE scope=?').get(scope)
    return row?.version
  }

  setIndexVersion(scope, version) {
    this.#assertWritable()
    this.#assertNotRejectedAsync()
    this.tx(() => {
      this.#q(
        `INSERT INTO flow_index(scope,version) VALUES(?,?)
         ON CONFLICT(scope) DO UPDATE SET version=excluded.version`,
      ).run(scope, version)
    })
  }

  getScriptRecovery(origin, eventId) {
    this.#assertOpen()
    if (!this.#hasTable('flow_script_recovery')) return undefined
    const row = this.#hasTable('flow_script_archive')
      ? this.#q(
          `SELECT r.bindingHash, r.sha256, r.provenance, a.body
           FROM flow_script_recovery r
           LEFT JOIN flow_script_archive a ON a.hash = r.sha256
           WHERE r.origin=?`,
        ).get(origin)
      : this.#q(
          `SELECT bindingHash, sha256, provenance, NULL AS body
           FROM flow_script_recovery
           WHERE origin=?`,
        ).get(origin)
    if (!row) return undefined
    const ev = eventId && this.#hasTable('flow_event')
      ? this.#q('SELECT value FROM flow_event WHERE id=?').get(eventId)
      : undefined
    const parsedEvent = ev ? parseJsonValue(ev.value) : null
    return {
      bindingHash: row.bindingHash,
      sha256: row.sha256,
      provenance: row.provenance,
      body: row.body ? new Uint8Array(row.body) : undefined,
      sourceRef: parsedEvent?.sourceRef ?? null,
    }
  }

  recordScriptRecovery(origin, bindingHash, body, receipt, eventId) {
    this.#assertWritable()
    this.#assertNotRejectedAsync()
    this.tx(() => {
      const prior = this.getScriptRecovery(origin, eventId)
      if (
        prior?.bindingHash === bindingHash
        && prior.sha256 === receipt.sha256
        && prior.provenance === receipt.provenance
        && prior.sourceRef === receipt.sourceRef
      ) {
        return
      }
      if (
        prior?.sha256 !== receipt.extends
        || (prior && (prior.bindingHash !== bindingHash || prior.sourceRef !== receipt.sourceRef))
      ) {
        throw flowError('FLOW_SCRIPT_RECOVERY_CONFLICT', origin)
      }
      const bytes = Buffer.isBuffer(body) ? body : Buffer.from(body)
      this.#q('INSERT OR IGNORE INTO flow_script_archive(hash,body) VALUES(?,?)').run(receipt.sha256, bytes)
      this.#q(
        `INSERT INTO flow_script_recovery(origin,bindingHash,sha256,provenance) VALUES(?,?,?,?)
         ON CONFLICT(origin) DO UPDATE SET
           bindingHash=excluded.bindingHash,
           sha256=excluded.sha256,
           provenance=excluded.provenance`,
      ).run(origin, bindingHash, receipt.sha256, receipt.provenance)
    })
  }

  #isInActiveTx() {
    if (this.#txDepth > 0) return true
    for (let scope = journalTxContext.getStore(); scope; scope = scope.parent) {
      if (scope.active && scope.owner === this) return true
    }
    return false
  }

  close() {
    this.#assertNotRejectedAsync()
    if (this.#isInActiveTx()) {
      storageError('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
    }
    if (this.#closed) return
    if (this.#ownsDb && this.#db) {
      if (!this.#readOnly) {
        try {
          if (!this.#db.isTransaction) {
            this.#db.exec('PRAGMA busy_timeout=0; PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE')
          }
        } catch {}
      }
      this.#db.close()
    }
    this.#statements.clear()
    this.#closed = true
  }
}

export function openSqliteJournalStore(options) {
  return new SqliteFlowJournalStore(options)
}
