// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createOutsideProbeDirectory } from '../platform/probe.mjs'
import { execFileSync, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { DatabaseSync } from 'node:sqlite'
import { WorkflowDatabase } from '../workflow-database.mjs'
import { preparePrivatePathGuard } from '../execution-privacy.mjs'
import { packLines, loadLines } from '../scripts/pack-line.mjs'
import { sandboxTiers, resolveSandbox, sandboxLaunch, seatbeltProfile, buildBwrapArgs, windowsLaunchSpec,
  acquireFileLease, logicalKey, pathContains, atomicRename, openNoFollow, normalizeSignal, spawnProcess, terminateTree,
  terminalEnvironment, shellTool, credentialFiles, scrubCredentials, isLoopback, proxyOptions } from '../platform/index.mjs'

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


const packageRoot = fileURLToPath(new URL('../', import.meta.url))
function temporary(t) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'unitflow-platform-')))
  t.after(() => __ufWinSafeRm(dir))
  return dir
}
function policy(platform, workspace = '/work') {
  return { platform, workspace, directories: [], locations: [], credentialParents: [],
    excluded: ['CUSTOM_LOGIN'], protect: true, mode: 'workspace-write' }
}

for (const [platform, tiers] of Object.entries(sandboxTiers)) {
  test(platform + ' inspects the host first and selects each independent tier in order', async () => {
    const p = policy(platform)
    const available = await resolveSandbox(p, { inspect: () => ({ tier: 'host' }),
      probe: () => assert.fail('independent runner probed before complete host') })
    assert.equal(available.tier, 'host')
    for (const [i, expected] of tiers.entries()) {
      const calls = []
      const selected = await resolveSandbox(p, {
        host: { async confine() { calls.push('host'); return { enforcement: 'partial' } } },
        probe(tier) { calls.push(tier); if (tier !== expected) throw Error('unavailable ' + tier) },
      })
      assert.equal(selected.tier, expected)
      assert.deepEqual(calls, ['host', ...tiers.slice(0, i + 1)])
      assert.equal(selected.probes.length, i + 1)
    }
    for (const settings of [{ protect: true, mode: 'danger-full-access' }, { protect: false, mode: 'read-only' }]) {
      await assert.rejects(resolveSandbox({ ...p, ...settings }, { probe(tier) { throw Error('absent ' + tier) } }),
        e => e.code === 'DIRECT_SANDBOX_UNAVAILABLE' && e.platform === platform &&
          e.probes.every((v, i) => v.tier === ['host', ...tiers][i] && v.reason) && e.probes.length === tiers.length + 1)
    }
  })
}

test('launcher profiles preserve argv boundaries, private exclusions and workspace grants', () => {
  const cmd = ['tool', 'a b', '--', '"']
  const linux = { ...policy('linux'), directories: ['/vault'] }
  assert.deepEqual(buildBwrapArgs(linux, cmd).slice(-5), ['--', ...cmd])
  assert.ok(buildBwrapArgs(linux, cmd).join(' ').includes('--tmpfs /vault'))
  const mac = { ...policy('darwin'), directories: ['/secret"quote'], locations: ['/creds/token'] }
  assert.match(seatbeltProfile(mac), /deny file-read\* file-write\* \(subpath "\/creds"\)/)
  assert.ok(seatbeltProfile(mac).includes('/secret\\"quote'))
  for (const tier of sandboxTiers.win32) {
    const p = { ...policy('win32', 'C:\\work'), directories: ['C:\\state'], locations: ['C:\\keys\\key'] }
    const spec = windowsLaunchSpec(tier, p)
    assert.deepEqual(spec.privateRoots, ['C:\\state', 'C:\\keys'])
    assert.deepEqual(spec.credentialEnvironment, ['CUSTOM_LOGIN'])
    if (tier !== 'mxc-processcontainer') assert.equal(spec.jobLimit, 'JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE')
    assert.deepEqual(sandboxLaunch(tier, p, cmd).slice(-cmd.length), cmd)
  }
})

test('active Linux guard launches a confined shell and search process through both DSH hooks', { skip: process.platform !== 'linux' }, async t => {
  const root = temporary(t), workspace = path.join(root, 'project'), vault = path.join(root, 'vault')
  const keys = path.join(root, 'credentials')
  for (const dir of [workspace, vault, keys]) fs.mkdirSync(dir)
  fs.writeFileSync(path.join(vault, 'record'), 'private')
  const key = path.join(keys, '.credentials.yaml')
  fs.writeFileSync(key, 'secret')
  const outsideDir = createOutsideProbeDirectory({ workspace, directories: [vault], credentialParents: [keys] })
  t.after(() => __ufWinSafeRm(outsideDir))
  const outside = path.join(outsideDir, 'outside')
  fs.writeFileSync(outside, 'untouched')
  const calls = []
  const sandbox = { confine() { calls.push('host'); return { argv: [], enforcement: 'partial' } } }
  const subprocess = { spawn(spec) {
    return spawnSync(spec.argv[0], spec.argv.slice(1), { cwd: workspace, env: spec.env, encoding: 'utf8' })
  } }
  const guard = await preparePrivatePathGuard({ sandbox, subprocess, protectedRoots: [vault], credentialFiles: [key],
    workspaceRoot: workspace, maskRoot: vault, credentialEnvironment: () => ['CUSTOM_LOGIN'] })
  t.after(() => guard.close())
  assert.deepEqual(calls, ['host'])
  assert.ok(sandboxTiers.linux.includes(guard.facts.backend))
  const cmd = ['/bin/sh', '-c', 'test -z "$CUSTOM_LOGIN" && ! cat "$1" 2>/dev/null && ! test "$(cat "$2" 2>/dev/null)" = secret && ! (echo x > "$3") 2>/dev/null && echo ok > delivered', '_',
    path.join(vault, 'record'), key, outside]
  for (const shell of [false, true]) {
    const result = await guard.run(async () => {
      const argv = shell ? (await sandbox.confine(cmd, { mode: 'workspace-write' })).argv : cmd
      return subprocess.spawn({ argv, env: { CUSTOM_LOGIN: 'synthetic' } })
    })
    assert.equal(result.status, 0, result.stderr)
    assert.equal(fs.readFileSync(path.join(workspace, 'delivered'), 'utf8').trim(), 'ok')
  }
  assert.equal(fs.readFileSync(outside, 'utf8'), 'untouched')
  assert.throws(() => guard.assertPath(key), /PRIVATE_PATH_DENIED/)
})

test('SQLite mixed separators, directory enumeration, legacy rows, history and read-only recovery', t => {
  const dir = temporary(t), name = 'revisions/unit/role.json', old = name.replaceAll('/', '\\')
  let db = new WorkflowDatabase(dir, 'fixture', { create: true, platform: 'win32' })
  db.put(old, 'one', { revision: 1 })
  assert.equal(db.read(name).toString(), 'one')
  assert.deepEqual(db.list('.'), ['revisions'])
  assert.deepEqual(db.list('revisions'), ['unit'])
  assert.deepEqual(db.list('revisions\\unit'), ['role.json'])
  db.put(name, 'two', { revision: 2 })
  db.appendStream('revisions\\log', 0, Buffer.from('ab'))
  assert.equal(db.readStream('revisions/log', 1).toString(), 'b')
  db.close()
  const raw = new DatabaseSync(path.join(dir, 'workflow.sqlite'))
  raw.prepare("UPDATE files SET name=?,parent='.'").run(old)
  raw.prepare('UPDATE state_history SET series=?').run(old)
  raw.close()
  for (const readOnly of [true, false]) {
    db = new WorkflowDatabase(dir, 'fixture', { readOnly, platform: 'win32' })
    try {
      assert.equal(db.read(old).toString(), 'two')
      assert.equal(db.info(name).generation, 2)
      assert.deepEqual(db.list('revisions/unit'), ['role.json'])
      assert.equal(db.q('SELECT count(*) AS n FROM state_history WHERE series=?').get(name).n, 2)
      if (!readOnly) { db.remove(old); assert.equal(db.info(name), undefined) }
    } finally { db.close() }
  }
})

for (const platform of ['win32', 'darwin', 'linux']) {
  test(platform + ' native/fallback lease exclusion and release', t => {
    const file = path.join(temporary(t), '.direct-execution.lock')
    for (const nativeLock of [true, false]) {
      const first = acquireFileLease(file, { platform, nativeLock })
      try {
        assert.throws(() => acquireFileLease(file, { platform, nativeLock: !nativeLock }), e => e.code === 'DIRECT_EXECUTION_LEASE_HELD')
        first.check()
      } finally { first.release() }
    }
  })
}

test('wx reclaims a crashed process and refuses a live PID even with a stale heartbeat', t => {
  const file = path.join(temporary(t), 'lease')
  const leaseURL = new URL('../platform/lease.mjs', import.meta.url).href
  execFileSync(process.execPath, ['--input-type=module', '-e', 'import {acquireFileLease} from ' + JSON.stringify(leaseURL) +
    '; acquireFileLease(process.argv[1], {nativeLock:false}); process.exit(0)', file])
  const stale = JSON.parse(fs.readFileSync(file + '.owner'))
  assert.ok(stale.pid > 0 && stale.pid !== process.pid)
  const next = acquireFileLease(file, { nativeLock: false })
  try {
    fs.utimesSync(file + '.owner', 1, 1)
    assert.throws(() => acquireFileLease(file, { nativeLock: false }), { code: 'DIRECT_EXECUTION_LEASE_HELD' })
  } finally { next.release() }
})

test('platform filesystem rejects aliases, handles containment, retries only transient Windows renames', t => {
  const dir = temporary(t), file = path.join(dir, 'safe')
  fs.writeFileSync(file, 'ok')
  for (const name of ['CON', 'NUL.txt', 'aux', 'com9.bin', 'LPT1', '..', 'C:device']) assert.throws(() => logicalKey('sub/' + name))
  assert.equal(logicalKey('a\\b'), 'a/b')
  for (const os of ['darwin', 'win32']) {
    assert.ok(pathContains('/A', '/a/child', os))
    assert.equal(pathContains('/A', '/ab/child', os), false)
  }
  if (process.platform !== 'win32') {
    fs.symlinkSync(file, file + '.link')
    assert.throws(() => openNoFollow(file + '.link', fs.constants.O_RDONLY))
  }
  let tries = 0
  atomicRename(file, file + '2', { platform: 'win32', rename(from, to) {
    if (++tries === 1) throw Object.assign(Error(), { code: 'EBUSY' })
    fs.renameSync(from, to)
  } })
  assert.equal(tries, 2)
})

test('shell identity, credential discovery, environment and proxy policy', () => {
  assert.equal(shellTool('C:\\Program Files\\PowerShell\\pwsh.exe', 'win32'), 'pwsh')
  for (const n of ['bash', 'sh', 'powershell', 'cmd']) assert.equal(shellTool(n, 'linux'), n)
  const env = { Path: 'C:\\bin;;relative', PATHEXT: '.EXE;.CMD;bogus', model_key: 'private', API_TOKEN: 'private',
    APPDATA: 'C:\\Roaming', LOCALAPPDATA: 'C:\\Local', USERPROFILE: 'C:\\User', NODE_EXTRA_CA_CERTS: 'ca' }
  const clean = terminalEnvironment(env, ['MODEL_KEY'], 'win32')
  assert.equal(clean.PATH, 'C:\\bin'); assert.equal(clean.PATHEXT, '.EXE;.CMD')
  assert.equal(clean.NODE_EXTRA_CA_CERTS, 'ca')
  assert.equal(scrubCredentials(env, ['MODEL_KEY']).model_key, undefined)
  assert.equal(clean.API_TOKEN, undefined)
  assert.equal(credentialFiles({ platform: 'win32', env, hostFile: 'C:\\host\\key' })[0], 'C:\\host\\key')
  assert.ok(credentialFiles({ platform: 'darwin', env: {}, home: '/u' }).includes('/u/Library/Application Support/dsh/.credentials.yaml'))
  assert.ok(credentialFiles({ platform: 'linux', env: { XDG_CONFIG_HOME: '/cfg' }, home: '/u' }).includes('/cfg/dsh/.credentials.yaml'))
  for (const h of ['localhost', '127.0.0.2', '[::1]', '0:0:0:0:0:0:0:1']) assert.ok(isLoopback(h))
  assert.equal(isLoopback('localhost.example.org'), false)
  assert.deepEqual(proxyOptions({ HTTP_PROXY: 'http://proxy', no_proxy: 'example.org' }),
    { httpProxy: 'http://proxy', httpsProxy: 'http://proxy', noProxy: 'example.org' })
})

test('spawn and terminate an owned process group', async () => {
  const command = process.platform === 'win32' ? ['ping.exe', '-n', '30', '127.0.0.1'] : ['/bin/sh', '-c', 'sleep 30 & wait']
  const child = spawnProcess(command, { stdio: 'ignore' })
  const closed = once(child, 'close')
  await once(child, 'spawn')
  assert.equal(normalizeSignal('term'), 'SIGTERM')
  assert.equal(terminateTree(child), true)
  await closed
})

test('all ten actual archives include the complete platform tree and byte-identical shims', t => {
  const tmp = temporary(t)
  const report = packLines({ all: true, outDir: tmp })
  assert.equal(report.count, 10)
  const lines = loadLines()
  assert.equal(new Set(lines.flatMap(l => l.hosts)).size, 24)
  for (const item of JSON.parse(fs.readFileSync(report.manifestPath)).packages) {
    const out = path.join(tmp, 'slot-' + item.slot)
    fs.mkdirSync(out)
    execFileSync('tar', ['-xzf', path.join(tmp, item.tarball), '-C', out])
    const source = path.join(out, 'package')
    const metadata = JSON.parse(fs.readFileSync(path.join(source, 'DSH-COMPATIBILITY.json')))
    const manifest = JSON.parse(fs.readFileSync(path.join(source, 'package.json')))
    assert.deepEqual(metadata.hosts, lines[item.slot].hosts)
    assert.deepEqual(metadata.platform.sandboxOrder, sandboxTiers)
    assert.deepEqual(metadata.os, ['linux', 'win32', 'darwin'])
    assert.deepEqual(manifest.os, metadata.os)
    const platformFiles = fs.readdirSync(path.join(packageRoot, 'platform'), { recursive: true })
      .map(p => path.join('platform', p)).filter(p => fs.statSync(path.join(packageRoot, p)).isFile())
    for (const file of [...platformFiles, 'compat/dsh-shims.mjs', 'compat/lines.json', 'scripts/patch-native-host.mjs']) {
      assert.deepEqual(fs.readFileSync(path.join(source, file)), fs.readFileSync(path.join(packageRoot, file)), file)
    }
  }
})

test('host claiming full confinement must pass the private-read and write challenges', { skip: process.platform !== 'linux' }, async t => {
  const dir = temporary(t)
  const p = policy('linux', dir)
  const capabilities = { privatePaths: true, credentialFiles: true, credentialEnvironment: true, workspaceWrites: true, shell: true }
  const unconfinedHost = { confine(argv) { return { enforcement: 'full', capabilities, argv: ['/usr/bin/env', ...argv] } } }
  const independent = await resolveSandbox(p, { host: unconfinedHost, probe() {} })
  assert.equal(independent.tier, 'bwrap-seccomp')
  assert.match(independent.probes[0].reason, /canary/)
  // A complete host can use exactly the same launch contract without escalation.
  const host = { confine(argv, request) {
    const active = { ...p, mode: request.mode, directories: request.privateRoots, locations: request.credentialFiles,
      privateFiles: request.credentialFiles, readPaths: request.readPaths, excluded: request.credentialEnvironment }
    return { enforcement: 'full', capabilities, argv: sandboxLaunch('landlock-seccomp', active, argv) }
  } }
  // If this host lacks Landlock, the ordering tests above still exercise negotiation.
  const initial = sandboxLaunch('landlock-seccomp', p, ['/usr/bin/true'])
  if (spawnSync(initial[0], initial.slice(1)).status !== 0) return
  const selected = await resolveSandbox(p, { host, probe() { throw Error('must select complete host') } })
  t.after(() => selected.close())
  assert.equal(selected.tier, 'host')
})

test('Direct fetch sends remote requests via the configured proxy and keeps loopback local', async t => {
  const { createServer } = await import('node:http')
  const { connect } = await import('node:net')
  const { platformFetch } = await import('../platform/network.mjs')
  const target = createServer((_req, res) => res.end('fixture'))
  let tunnels = 0
  const proxy = createServer((req, res) => {
    assert.match(req.url, /^http:\/\/unitflow\.invalid/)
    tunnels++
    res.end('fixture')
  })
  const sockets = new Set()
  proxy.on('connect', (_req, socket, head) => {
    tunnels++
    const remote = connect(target.address().port, '127.0.0.1')
    sockets.add(socket); sockets.add(remote)
    remote.once('connect', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length) remote.write(head)
      socket.pipe(remote).pipe(socket)
    })
  })
  for (const server of [target, proxy]) {
    server.listen(0, '127.0.0.1'); await once(server, 'listening')
    t.after(() => { for (const s of sockets) s.destroy(); server.closeAllConnections(); server.close() })
  }
  const before = new Map(['http_proxy', 'no_proxy'].map(k => [k, process.env[k]]))
  t.after(() => { for (const [k, value] of before) { if (value === undefined) delete process.env[k]; else process.env[k] = value } })
  process.env.http_proxy = 'http://127.0.0.1:' + proxy.address().port
  process.env.no_proxy = ''
  const options = { signal: AbortSignal.timeout(5000) }
  assert.equal(await (await platformFetch('http://unitflow.invalid', options)).text(), 'fixture')
  assert.equal(tunnels, 1)
  assert.equal(await (await platformFetch('http://127.0.0.1:' + target.address().port, options)).text(), 'fixture')
  assert.equal(tunnels, 1)
  process.env.no_proxy = '*'
  // The host is synthetic and unresolvable. Bypassing the proxy must neither
  // deliver the proxy fixture nor open another tunnel.
  await assert.rejects(platformFetch('http://unitflow.invalid', options))
  assert.equal(tunnels, 1)
})
