// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { digest } from 'unitflow-core/graph'
import { probeConfinement } from '../platform/probe.mjs'
import { sandboxLaunch } from '../platform/sandbox.mjs'
import { createTempWorkspace } from './helpers/mock-sse-server.mjs'
import { createDshHost } from '../adapter/dsh-host.mjs'

test('evidence preserves identity for relative, absolute, wrapped and missing refs in both scopes', async t => {
  const ws = createTempWorkspace()
  const vault = path.join(ws.projectRoot, 'private')
  fs.mkdirSync(vault)
  const config = { ...ws, storageFormat: 'files', direct: { runtime: { privateReadRoots: [vault] } } }
  const host = createDshHost({ config, ctx: { get: name => name === 'credentials' ? { spec: { filename: path.join(ws.projectRoot, 'custom-login') } } : undefined } })
  t.after(async () => { try { await host.storage.close() } finally { ws.cleanup() } })
  const evidence = host.storage.evidence
  for (const [scope, root] of [['workspace', ws.projectRoot], ['ledger', ws.directory]]) {
    const text = scope + ' content'
    const hash = createHash('sha256').update(text).digest('hex')
    fs.writeFileSync(path.join(root, 'a.txt'), text)
    for (const [name, exists] of [['a.txt', true], ['missing/sub/a.txt', false]]) {
      const absolute = path.join(root, name)
      for (const a of [name, absolute, { ref: name }]) {
        for (const b of [name, absolute, { ref: absolute }]) assert.equal(evidence.same(scope, a, b), true)
        const ref = { kind: 'artifact', ref: a.ref ?? a, sha256: hash }
        assert.equal(evidence.current(scope, ref).status, exists ? 'UNCHANGED' : 'MISSING')
        if (exists) {
          assert.equal(evidence.verify(scope, ref).refDigest, digest(ref))
          assert.equal(evidence.readText(scope, a), text)
        }
      }
    }
    const denied = ['../outside', path.join(ws.base, 'outside'), '', null, {}, '.', 'a.txt/child', 'bad\0name']
    if (scope === 'workspace') {
      for (const name of ['private/file', '.env', 'custom-login', 'custom-login.bak']) {
        fs.writeFileSync(path.join(root, name), text)
        denied.push(name)
      }
    }
    if (process.platform !== 'win32') {
      fs.symlinkSync(ws.base, path.join(root, 'alias'))
      denied.push('alias/outside', 'alias/missing/deep')
    }
    for (const name of denied) {
      assert.equal(evidence.same(scope, name, name), false)
      assert.equal(evidence.same(scope, 'a.txt', name), false)
      assert.throws(() => evidence.readText(scope, name))
      const ref = { kind: 'artifact', ref: name, sha256: hash }
      assert.throws(() => evidence.verify(scope, ref))
      assert.throws(() => evidence.current(scope, ref))
    }
    assert.equal(evidence.same(scope, 'a.txt', 'b.txt'), false)
  }
  assert.equal(evidence.same('unknown', 'a.txt', 'a.txt'), false)
})

test('ledger evidence resolves a SQLite-backed blob without a physical leaf file', async t => {
  const ws = createTempWorkspace()
  const config = { ...ws, storageFormat: 'sqlite' }
  const host = createDshHost({ config })
  t.after(async () => { try { await host.storage.close() } finally { ws.cleanup() } })
  const key = 'records/note.txt'
  const ref = host.storage.blobs.writeBytes(key, Buffer.from('ledger note'))
  const relative = { ...ref, ref: key }
  assert.equal(fs.existsSync(ref.ref), false)
  const evidence = host.storage.evidence
  assert.equal(evidence.same('ledger', relative, ref), true)
  assert.equal(evidence.readText('ledger', relative), 'ledger note')
  assert.equal(evidence.verify('ledger', relative).refDigest, digest(relative))
})

test('confinement probe accepts delivered stdin and rejects an EOF-only launcher', async t => {
  const ws = createTempWorkspace()
  t.after(ws.cleanup)
  const policy = { platform: process.platform, workspace: ws.projectRoot, probeRoot: ws.directory,
    mode: 'danger-full-access', directories: [], excluded: [], protect: false }
  await probeConfinement(policy, (challenge, argv) => {
    assert.equal(challenge.requireStdin, true)
    return argv
  })
  await assert.rejects(probeConfinement(policy, (_challenge, argv) => [process.execPath, '-e',
    "process.exit(require('node:child_process').spawnSync(process.argv[1], process.argv.slice(2), {stdio:['ignore','inherit','inherit']}).status)", ...argv]),
    /stdin mismatch/)
})

function launchMxc(ws, sdk, mode, requireStdin, input) {
  const url = 'data:text/javascript,' + encodeURIComponent(sdk)
  const hook = "import {registerHooks} from 'node:module'; registerHooks({resolve(s,c,next){return s==='@microsoft/mxc-sdk/v1'?{url:" +
    JSON.stringify(url) + ",shortCircuit:true}:next(s,c)}})"
  const policy = { platform: 'win32', workspace: ws.projectRoot, directories: [], locations: [],
    readPaths: [process.execPath], excluded: [], mode, requireStdin }
  const [node, ...args] = sandboxLaunch('mxc-processcontainer', policy, ['tool'])
  return spawnSync(node, ['--import', 'data:text/javascript,' + encodeURIComponent(hook), ...args], { input, encoding: 'utf8' })
}

test('MXC streaming API forwards exact bytes and reports a missing child stdin', t => {
  const ws = createTempWorkspace()
  t.after(ws.cleanup)
  const sdk = `import { PassThrough } from 'node:stream'
    import { finished } from 'node:stream/promises'
    export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
    export const spawn = async () => {
      const pipe = new PassThrough()
      return { standardInput: pipe, standardOutput: pipe,
        wait: async () => { await finished(pipe); return { exitCode: 11 } }, dispose() {} }
    }`
  const result = launchMxc(ws, sdk, 'workspace-write', true, 'UTF-8 世界\n')
  assert.equal(result.status, 11, result.stderr)
  assert.equal(result.stdout, 'UTF-8 世界\n')
  const unavailable = sdk.replace('standardInput: pipe', 'standardInput: null')
  for (const [required, input] of [[true, ''], [false, 'payload']]) {
    const rejected = launchMxc(ws, unavailable, 'workspace-write', required, input)
    assert.equal(rejected.status, 125)
    assert.match(rejected.stderr, /cannot forward stdin/)
  }
})

test('MXC captured API rejects stdin before run and scopes its read and scratch grants', t => {
  const ws = createTempWorkspace()
  t.after(ws.cleanup)
  // Exercise the actual launcher with an SDK exposing only the captured API.
  const sdk = `export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
    export const run = async request => {
      const fs = await import('node:fs')
      fs.writeFileSync(request.environment.TMP + '/canary', 'ok')
      return { stdout: JSON.stringify(request), stderr: '', exitCode: 0 }
    }`
  const launch = (mode, requireStdin, input) => launchMxc(ws, sdk, mode, requireStdin, input)
  for (const [required, input] of [[true, ''], [false, 'payload']]) {
    const result = launch('workspace-write', required, input)
    assert.equal(result.status, 125)
    assert.match(result.stderr, /cannot forward stdin/)
    assert.equal(result.stdout, '')
  }
  for (const mode of ['read-only', 'workspace-write']) {
    const result = launch(mode, false, '')
    assert.equal(result.status, 0, result.stderr)
    const { filesystem, environment } = JSON.parse(result.stdout)
    assert.ok(filesystem.readonlyPaths.includes(process.execPath))
    const scratch = environment.TMP
    assert.ok(scratch !== ws.projectRoot && !fs.existsSync(scratch))
    assert.equal(environment.LOCALAPPDATA, scratch)
    assert.equal(environment.TEMP, scratch)
    assert.deepEqual(filesystem.readwritePaths, mode === 'read-only' ? [scratch] : [ws.projectRoot, scratch])
    assert.equal(filesystem.readonlyPaths.includes(ws.projectRoot), mode === 'read-only')
  }
  const danger = launch('danger-full-access', false, '')
  assert.equal(danger.status, 125)
  assert.match(danger.stderr, /cannot provide danger-full-access/)
})

test('runtime and preplanner protect existing state, witness and private roots on fresh workspaces', async t => {
  const { workflowProtectedRoots, createPrivatePathGuard } = await import('../execution-privacy.mjs')
  const ws = createTempWorkspace()
  t.after(ws.cleanup)
  const vault = path.join(ws.projectRoot, 'private')
  const witness = path.join(ws.projectRoot, '.dsh', 'workflow-witnesses-v1')
  fs.mkdirSync(vault)
  for (const storageRoot of [undefined, ws.projectRoot]) {
    const roots = workflowProtectedRoots({ ...ws, storageRoot }, ws.projectRoot, [vault, path.join(ws.base, 'absent')])
    const guard = createPrivatePathGuard({ workspaceRoot: ws.projectRoot, protectedRoots: roots })
    try {
      assert.deepEqual(new Set(guard.facts.protectedRoots), new Set([ws.directory, vault]))
      assert.equal(guard.assertPath('public'), path.join(ws.projectRoot, 'public'))
      assert.throws(() => guard.assertPath('private/item'), /PRIVATE_PATH_DENIED/)
    } finally { guard.close() }
  }
  fs.mkdirSync(witness, { recursive: true })
  assert.ok(workflowProtectedRoots({ ...ws, storageRoot: ws.projectRoot }, ws.projectRoot).includes(witness))
})

test('legacy native shell reports the guard enforcement and resolves PowerShell via resolveWindowsPowerShell (pwsh on PATH + inbox fallback)', async t => {
  const { scopedShell } = await import('../host/native-tools.mjs')
  const savedEnv = Object.fromEntries(
    Object.keys(process.env)
      .filter(k => /^(?:systemroot|windir|path)$/i.test(k))
      .map(k => [k, process.env[k]]),
  )
  const restoreEnv = () => {
    for (const k of Object.keys(process.env)) {
      if (/^(?:systemroot|windir|path)$/i.test(k) && !(k in savedEnv)) delete process.env[k]
    }
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  }
  t.after(restoreEnv)

  // 1) Inbox fallback when PATH has no pwsh.exe
  for (const k of Object.keys(process.env)) {
    if (/^(?:systemroot|windir|path)$/i.test(k)) delete process.env[k]
  }
  process.env.SystemRoot = 'D:\\Windows'
  process.env.PATH = ''
  const mode = 'danger-full-access'
  const services = { sandboxPolicy: { defaultMode: mode }, shell: { async executeArgv(_spec, prepare) {
    const argv = await prepare(new AbortController().signal)
    assert.equal(argv[0], 'D:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe')
    return { result: async () => ({ exitCode: 1, stderr: { text: 'Access is denied' } }) }
  } } }
  for (const enforcement of ['full', 'none']) {
    const shell = scopedShell({ get: key => services[key] }, () => ({ confine: argv => ({ argv, enforcement }) }), 'win32')
    const child = await shell.execute({ command: 'echo test', sandboxPolicy: { mode } })
    assert.deepEqual((await child.result()).sandbox, { mode, enforcement, denied: enforcement === 'full' })
  }

  // 2) Prefers pwsh.exe when present in an absolute PATH directory (matches LPAC/probe resolver)
  const fakePwshDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-pwsh-path-'))
  t.after(() => fs.rmSync(fakePwshDir, { recursive: true, force: true }))
  const fakePwsh = path.join(fakePwshDir, 'pwsh.exe')
  fs.writeFileSync(fakePwsh, '')
  process.env.SystemRoot = process.platform === 'win32' ? 'D:\\Windows' : '/nonexistent-windows'
  process.env.PATH = fakePwshDir
  let observedArg0 = null
  const pwshServices = { sandboxPolicy: { defaultMode: mode }, shell: { async executeArgv(_spec, prepare) {
    const argv = await prepare(new AbortController().signal)
    observedArg0 = argv[0]
    return { result: async () => ({ exitCode: 0, stderr: { text: '' } }) }
  } } }
  const pwshShell = scopedShell({ get: key => pwshServices[key] }, () => ({ confine: argv => ({ argv, enforcement: 'full' }) }), 'win32')
  await (await pwshShell.execute({ command: 'echo test', sandboxPolicy: { mode } })).result()
  assert.equal(observedArg0, fakePwsh)
})
