// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import http from 'node:http'
import { once } from 'node:events'
import { DatabaseSync } from 'node:sqlite'
import { WorkflowDatabase, withStorageLock, sha256 } from '../workflow-database.mjs'
import { backupWorkflow, restoreWorkflow } from '../workflow-backup.mjs'
import { openWorkflowStorage } from '../workflow-io.mjs'
import { maxArchiveBytes, maxExpandedBytes } from '../zip-stream.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import { pathContains } from '../platform/fs.mjs'
import { terminalEnvironment } from '../platform/terminal.mjs'
import { isLoopback, platformFetch } from '../platform/network.mjs'
import { createDshWorkspaceAdapter } from '../adapter/tools-adapter.mjs'

function __ufWinSafeRm(target) {
  if (process.platform !== 'win32') {
    fs.rmSync(target, { recursive: true, force: true })
    return
  }
  const removeNow = () => {
    const walk = dir => {
      try { fs.chmodSync(dir, 0o700) } catch {}
      let entries = []
      try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
      for (const e of entries) {
        if (e.isSymbolicLink()) continue
        const p = path.join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else { try { fs.chmodSync(p, 0o600) } catch {} }
      }
    }
    const st = fs.lstatSync(target, { throwIfNoEntry: false })
    if (st && !st.isSymbolicLink()) {
      if (st.isDirectory()) walk(target)
      else { try { fs.chmodSync(target, 0o600) } catch {} }
    }
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  }
  try {
    removeNow()
  } catch (err) {
    if (err && (err.code === 'EPERM' || err.code === 'EBUSY')) {
      setTimeout(() => { try { removeNow() } catch {} }, 25).unref()
      process.once('exit', () => { try { removeNow() } catch {} })
      return
    }
    throw err
  }
}


function directory(t) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'unitflow-three-')))
  t.after(() => __ufWinSafeRm(dir))
  return dir
}

test('SQLite captures committed WAL data without raw opens of the live database or guard', t => {
  const dir = directory(t), recovery = path.join(dir, 'recovery')
  const media = Buffer.alloc(6144, 65), source = path.join(dir, 'source.bin')
  const pin = path.join(dir, 'media-pins', sha256(media))
  fs.writeFileSync(source, media)
  const db = new WorkflowDatabase(dir, 'fixture', { create: true, mediaLookup: () => source })
  try {
    db.put('media', 'data:image/png;base64,' + media.toString('base64'))
    db.put('record', 'first')
    const reader = new DatabaseSync(db.file)
    try {
      reader.exec('BEGIN')
      reader.prepare('SELECT * FROM files').all()
      db.put('record', 'second')
      const open = fs.openSync
      t.mock.method(fs, 'openSync', (file, ...args) => {
        assert.notEqual(file, db.file)
        assert.notEqual(file, path.join(recovery, '.backup.lock'))
        return open(file, ...args)
      })
      const first = backupWorkflow(db)
      db.remove('media')
      db.put('record', 'third')
      backupWorkflow(db)
      assert.deepEqual(fs.readdirSync(recovery).filter(f => f.startsWith('.snapshot-')), [])
      assert.ok(fs.existsSync(pin))
      const restoredDir = path.join(dir, 'restored')
      fs.mkdirSync(restoredDir)
      fs.mkdirSync(path.join(restoredDir, 'media-pins'))
      fs.linkSync(pin, path.join(restoredDir, 'media-pins', sha256(media)))
      restoreWorkflow(recovery, path.join(restoredDir, 'workflow.sqlite'), first.generation)
      const restored = new WorkflowDatabase(restoredDir, 'fixture', { readOnly: true })
      try {
        assert.equal(restored.read('record').toString(), 'second')
        assert.equal(restored.read('media').toString(), 'data:image/png;base64,' + media.toString('base64'))
      } finally { restored.close() }
      assert.equal(backupWorkflow(db).retained, 2)
      assert.equal(fs.existsSync(pin), false)
    } finally { reader.close() }
  } finally { db.close() }
})

test('a second SQLite guard attempt preserves the exclusive owner', t => {
  const file = path.join(directory(t), '.lock')
  const lock = operation => withStorageLock(file, false, 0, 'BUSY', operation)
  lock(() => {
    const open = fs.openSync
    t.mock.method(fs, 'openSync', (name, ...args) => {
      assert.notEqual(name, file)
      return open(name, ...args)
    })
    assert.throws(() => lock(() => assert.fail('second owner')), { code: 'BUSY' })
  })
  assert.equal(lock(() => 'released'), 'released')
})

test('wx distinguishes a live owner, PID reuse, prior boot and a foreign host', t => {
  const file = path.join(directory(t), 'lease'), sentinel = file + '.owner'
  const acquire = () => acquireFileLease(file, { nativeLock: false })
  const lease = acquire()
  const owner = JSON.parse(fs.readFileSync(sentinel))
  try {
    assert.ok(owner.start)
    assert.ok(owner.boot)
    assert.throws(acquire, { code: 'DIRECT_EXECUTION_LEASE_HELD' })
  } finally { lease.release() }
  for (const stale of [{ start: 'earlier-process' }, { boot: 'prior-boot' }, { pid: 2147483647 }]) {
    fs.writeFileSync(sentinel, JSON.stringify({ ...owner, ...stale }))
    acquire().release()
  }
  const legacy = { token: owner.token, host: owner.host, pid: process.pid, pidNamespace: owner.pidNamespace, acquiredAt: 1 }
  fs.writeFileSync(sentinel, JSON.stringify(legacy))
  acquire().release()
  fs.writeFileSync(sentinel, JSON.stringify({ ...owner, host: 'remote', machine: 'remote-machine', boot: 'remote-boot' }))
  assert.throws(acquire, { code: 'DIRECT_EXECUTION_LEASE_HELD' })
})

test('an acquired kernel gate fences a retired native owner and leaves live wx owners alone', t => {
  const file = path.join(directory(t), 'lease'), sentinel = file + '.owner'
  const lease = acquireFileLease(file)
  const owner = JSON.parse(fs.readFileSync(sentinel))
  lease.release()
  if (owner.backend !== 'wx') {
    const retired = { ...owner }
    if (process.platform === 'linux') Object.assign(retired, { host: 'previous-container', pidNamespace: 'previous-namespace' })
    fs.writeFileSync(sentinel, JSON.stringify(retired))
    acquireFileLease(file).release()
  }
  const fallback = acquireFileLease(file, { nativeLock: false })
  try { assert.throws(() => acquireFileLease(file), { code: 'DIRECT_EXECUTION_LEASE_HELD' }) }
  finally { fallback.release() }
})

test('Windows lease release closes sentinel handles before retrying a sharing violation', t => {
  const file = path.join(directory(t), 'lease'), sentinel = file + '.owner'
  const open = fs.openSync, close = fs.closeSync, unlink = fs.unlinkSync
  const handles = new Set()
  t.mock.method(fs, 'openSync', (name, ...args) => {
    const fd = open(name, ...args)
    if (name === sentinel) handles.add(fd)
    return fd
  })
  t.mock.method(fs, 'closeSync', fd => { close(fd); handles.delete(fd) })
  let attempts = 0
  t.mock.method(fs, 'unlinkSync', name => {
    if (name === sentinel) {
      assert.equal(handles.size, 0)
      if (++attempts === 1) throw Object.assign(Error('sharing violation'), { code: 'EBUSY' })
    }
    return unlink(name)
  })
  for (let i = 0; i < 2; i++) acquireFileLease(file, { platform: 'win32' }).release()
  assert.equal(attempts, 3)
})

test('extended drive and UNC paths have the same component boundaries', () => {
  for (const [base, alias] of [[String.raw`C:\vault`, String.raw`\\?\C:\vault`],
    [String.raw`\\server\share\Vault`, String.raw`\\?\UNC\server\SHARE\vault`]]) {
    assert.ok(pathContains(base, alias + '\\secret', 'win32'))
    assert.ok(pathContains(alias, base + '\\secret', 'win32'))
    assert.equal(pathContains(base, alias + '-other\\secret', 'win32'), false)
  }
})

test('terminal environment preserves runtime keys and POSIX spelling', () => {
  const runtime = { SystemDrive: 'C:', PATHEXT: '.EXE;.CMD', ProgramData: 'data', USERPROFILE: 'user',
    LOCALAPPDATA: 'local', APPDATA: 'app', ComSpec: 'cmd', SystemRoot: 'windows', WINDIR: 'windows',
    PATH: 'C:\\bin', TEMP: 'temp', TMP: 'tmp' }
  assert.deepEqual(terminalEnvironment({ ...runtime, API_TOKEN: 'secret', HTTP_PROXY: 'proxy',
    NODE_OPTIONS: 'options', HOME: 'excluded' }, ['home'], 'win32'), runtime)
  assert.deepEqual(terminalEnvironment({ PATH: '/bin', path: '/other', HOME: '/home' }, ['path'], 'linux'),
    { PATH: '/bin', HOME: '/home' })
})

test('proxied plain HTTP ignores an absent custom CA and localhost subdomains bypass proxies', async t => {
  assert.ok(isLoopback('One.Two.Localhost.'))
  assert.equal(isLoopback('localhost.example'), false)
  const proxy = http.createServer((_req, res) => res.end('proxied'))
  proxy.on('connect', (_req, socket) => {
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
    socket.once('data', () => socket.end('HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 7\r\n\r\nproxied'))
  })
  proxy.listen(0, '127.0.0.1')
  await once(proxy, 'listening')
  t.after(() => proxy.close())
  const env = { http_proxy: 'http://127.0.0.1:' + proxy.address().port, no_proxy: '*.localhost',
    SSL_CERT_FILE: path.join(directory(t), 'absent.pem') }
  const saved = Object.fromEntries(Object.keys(env).map(key => [key, process.env[key]]))
  Object.assign(process.env, env)
  try {
    const result = await platformFetch('http://unitflow.invalid/', { signal: AbortSignal.timeout(5000) })
    assert.equal(await result.text(), 'proxied')
  } finally {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  }
})

test('inspectZip rejects oversized candidates before reading and applies one expansion budget', async t => {
  const root = directory(t), config = { projectRoot: root, directory: path.join(root, 'private') }
  const workspace = createDshWorkspaceAdapter({ config })
  const file = path.join(root, 'candidate')
  fs.writeFileSync(file, '')
  fs.truncateSync(file, maxArchiveBytes + 1)
  const read = fs.readSync
  const stat = fs.statSync(file, { bigint: true })
  const spy = t.mock.method(fs, 'readSync', (fd, ...args) => {
    const st = fs.fstatSync(fd, { bigint: true })
    assert.ok(st.dev !== stat.dev || st.ino !== stat.ino, 'oversized candidate read')
    return read(fd, ...args)
  })
  await assert.rejects(workspace.inspectZip('candidate'), { code: 'WORKSPACE_FILE_TOO_LARGE' })
  spy.mock.restore()
  // A valid first member consumes 18 bytes. The second declaration equals
  // the whole budget on its own. No large allocation or inflation is needed.
  const original = Buffer.from('UEsDBBQAAAAAAF0Pgl0qSg49EgAAABIAAAAKAAAAcmVwb3J0LnR4dFZlcmlmaWVkIGRlbGl2ZXJ5ClBLAQIUAxQAAAAAAF0Pgl0qSg49EgAAABIAAAAKAAAAAAAAAAAAAACAAQAAAAByZXBvcnQudHh0UEsFBgAAAAABAAEAOAAAADoAAAAAAA==', 'base64')
  const eocd = Buffer.from(original.subarray(-22)), start = eocd.readUInt32LE(16)
  const entry = original.subarray(start, -22), second = Buffer.from(entry)
  second.write('second.txt', 46)
  second.writeUInt32LE(maxExpandedBytes, 24)
  eocd.writeUInt16LE(2, 8); eocd.writeUInt16LE(2, 10); eocd.writeUInt32LE(entry.length * 2, 12)
  fs.writeFileSync(file, Buffer.concat([original.subarray(0, start), entry, second, eocd]))
  await assert.rejects(workspace.inspectZip('candidate'), error =>
    error.code === 'DELIVERY_EVIDENCE_INVALID' && /aggregate expanded byte limit/.test(JSON.stringify(error.detail ?? error.details ?? error.message)))
})

test('canonical collisions preserve both source keys, even across disjoint history ordinals', t => {
  const dir = directory(t)
  for (const table of ['files', 'state_history']) {
    const sub = path.join(dir, table)
    fs.mkdirSync(sub)
    const db = new WorkflowDatabase(sub, 'fixture', { create: true })
    try {
      db.put('a/b', 'first', { revision: 1 })
      if (table === 'files') db.q('INSERT INTO files(name,parent,doc,generation,updated) SELECT ?,parent,doc,generation,updated FROM files').run('a\\b')
      else db.q('INSERT INTO state_history SELECT ?,ordinal+1,rev,doc FROM state_history').run('a\\b')
    } finally { db.close() }
    for (const readOnly of [false, true]) assert.throws(() => new WorkflowDatabase(sub, 'fixture', { readOnly }),
      { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
    const check = new DatabaseSync(path.join(sub, 'workflow.sqlite'), { readOnly: true })
    try { assert.equal(check.prepare('SELECT count(*) AS n FROM ' + table).get().n, 2) } finally { check.close() }
  }
})

test('legacy lease and privacy artifacts keep the file-store selection', t => {
  const projectRoot = directory(t)
  for (const name of ['.direct-execution.lock', '.direct-execution.lock.owner', '.private-empty', '.unitflow-probe-abcd']) {
    const dir = path.join(projectRoot, 'store-' + name)
    fs.mkdirSync(dir)
    if (name.startsWith('.unitflow-probe-')) fs.mkdirSync(path.join(dir, name))
    else fs.writeFileSync(path.join(dir, name), '')
    assert.equal(openWorkflowStorage({ projectRoot, directory: dir }), null)
    assert.deepEqual(fs.readdirSync(dir), [name])
  }
})
