// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { buildBwrapArgs, resolveSandbox, sandboxLaunch, seatbeltProfile } from '../platform/sandbox.mjs'
import { validateWorkspaceLinks } from '../platform/native/windows.mjs'
import { probeConfinement } from '../platform/probe.mjs'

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


const linux = { skip: process.platform !== 'linux' }
const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
function fixture(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'unitflow-batch-two-')))
  t.after(() => __ufWinSafeRm(base))
  const workspace = path.join(base, 'work'), probeRoot = path.join(base, 'state')
  fs.mkdirSync(workspace)
  fs.mkdirSync(probeRoot)
  return { platform: process.platform, mode: 'workspace-write', protect: true, workspace, probeRoot,
    directories: [probeRoot], credentialParents: [], locations: [], excluded: [] }
}
const launch = (policy, argv) => sandboxLaunch('landlock-seccomp', policy, argv)

test('Bubblewrap prunes covered mounts and preserves workspace carve-out exclusions', () => {
  const workspace = '/vault/work', nested = workspace + '/private'
  const args = buildBwrapArgs({ workspace, directories: ['/vault/state', nested + '/child', '/vault', nested, nested],
    mode: 'workspace-write' }, ['tool'])
  const targets = flag => args.flatMap((arg, i) => arg === flag ? [args[i + 1]] : [])
  assert.deepEqual(targets('--tmpfs'), ['/tmp', '/vault', nested])
  assert.deepEqual(targets('--remount-ro'), ['/vault', nested])
  assert.ok(args.indexOf('/vault') < args.indexOf('--bind') && args.indexOf('--bind') < args.indexOf(nested))
})

test('probe rejects missing per-file protection even with correct directory and environment protection', linux, async t => {
  const policy = fixture(t)
  await assert.rejects(probeConfinement(policy, (challenge, argv) => {
    assert.ok(challenge.readPaths.includes(path.dirname(challenge.privateFiles.at(-1))))
    return launch({ ...challenge, privateFiles: [], locations: [] }, argv)
  }), /canary exit 8/)
})

test('an attested host must remove the environment canary at its boundary', linux, async t => {
  const policy = fixture(t)
  const backend = await resolveSandbox(policy, { host: { confine(argv, request) {
    assert.ok(request.credentialEnvironment.includes('UNITFLOW_PROBE_SECRET'))
    return { enforcement: 'full', capabilities: capabilities(), argv: ['/usr/bin/env', ...argv] }
  } }, probe() {} })
  assert.equal(backend.tier, 'bwrap-seccomp')
  assert.match(backend.probes[0].reason, /canary exit 2/)
})

function capabilities() {
  return { privatePaths: true, credentialFiles: true, credentialEnvironment: true, workspaceWrites: true, shell: true }
}
test('each host policy reuses exactly the prefix that passed its challenge', linux, async t => {
  const p = fixture(t), prefixes = []
  const backend = await resolveSandbox(p, { host: { confine(argv, request) {
    const vector = launch({ ...p, mode: request.mode, directories: request.privateRoots, privateFiles: request.credentialFiles,
      readPaths: request.readPaths, excluded: request.credentialEnvironment }, argv)
    prefixes.push(vector.slice(0, -argv.length))
    return { enforcement: 'full', capabilities: capabilities(), argv: vector }
  } }, probe() { assert.fail('host rejected') } })
  t.after(() => backend.close())
  for (const active of [p, { ...p, mode: 'read-only' }, { ...p, mode: 'danger-full-access', excluded: ['NEW_TOKEN'] },
    { ...p, locations: [path.join(p.probeRoot, 'new-credential')] }]) {
    await backend.prepare(active)
    const actual = backend.wrap(['/bin/true'], active)
    assert.deepEqual(actual.slice(0, -1), prefixes.at(-1))
    assert.equal(spawnSync(actual[0], actual.slice(1)).status, 0)
  }
  assert.equal(prefixes.length, 4)
  await backend.prepare(p)
  assert.deepEqual(backend.wrap(['tool'], p), [...prefixes[0], 'tool'])
})

test('Landlock masks ABI 1 through 6 rights and both packaged seccomp filters match the exporter', linux, () => {
  const source = native('linux.py')
  const masks = spawnSync('/usr/bin/python3', ['-ISB', '-c', [
    'import json,runpy,sys', 'attributes=runpy.run_path(sys.argv[1])["ruleset_attributes"]',
    'print(json.dumps([list(attributes(i)) for i in range(1,7)]))',
  ].join('\n'), source], { encoding: 'utf8' })
  assert.equal(masks.status, 0, masks.stderr)
  assert.deepEqual(JSON.parse(masks.stdout), [[8191,0,0],[16383,0,0],[32767,0,0],[32767,0,0],[65535,0,0],[65535,0,3]])
  // Exercise the real kernel and libseccomp with each negotiated rights mask.
  for (const abi of [1, 2, 3, 4, 5, 6]) {
    const child = spawnSync('/usr/bin/python3', ['-ISB', '-c', [
      'import os,runpy,sys', 'source,version=sys.argv[1:]', 'g=runpy.run_path(source)["landlock"].__globals__',
      'real=g["syscall"]', 'version=min(int(version),real("landlock_create_ruleset",0,0,1))',
      'g["syscall"]=lambda name,*args: int(version) if args==(0,0,1) else real(name,*args)',
      'sys.argv=["test","landlock","","/bin/true"]',
      'g["landlock"]({"workspace":os.getcwd(),"mode":"read-only","denied":[],"storage":[]})',
      'os.execv("/bin/true",["true"])',
    ].join('\n'), source, String(abi)], { encoding: 'utf8' })
    assert.equal(child.status, 0, child.stderr)
  }
  for (const [arch, filename] of [['x86_64', 'x64'], ['aarch64', 'arm64']]) {
    const exported = spawnSync('/usr/bin/python3', ['-IS', source, '--export-bwrap-bpf', arch])
    assert.equal(exported.status, 0, exported.stderr.toString())
    assert.deepEqual(exported.stdout, fs.readFileSync(native('bwrap-' + filename + '.bpf')))
  }
})

test('Landlock grants workspace access or explicitly rejects a nested exclusion', linux, t => {
  const p = fixture(t)
  const run = (policy, args) => {
    const vector = launch(policy, args)
    return spawnSync(vector[0], vector.slice(1), { cwd: p.workspace, encoding: 'utf8' })
  }
  const tool = [process.execPath, '-e', "const fs=require('node:fs'); fs.readFileSync('/proc/self/status'); fs.writeFileSync('created','ok')"]
  const allowed = run(p, tool)
  assert.equal(allowed.status, 0, allowed.stderr)
  assert.equal(fs.readFileSync(path.join(p.workspace, 'created'), 'utf8'), 'ok')
  const outsideFile = path.join(path.dirname(p.workspace), 'outside-meta')
  fs.writeFileSync(outsideFile, 'keep', { mode: 0o600 })
  for (const mode of ['read-only', 'workspace-write']) {
    const blocked = run({ ...p, mode }, [process.execPath, '-e',
      "const fs=require('node:fs'), target=process.argv[1]; " +
      "for (const fn of [() => fs.chmodSync(target, 0o644), () => fs.utimesSync(target, 1, 1)]) { " +
      "  let code; try { fn() } catch (e) { code = e.code } if (code !== 'EPERM') process.exit(2) }",
      outsideFile])
    assert.equal(blocked.status, 0, blocked.stderr)
  }
  assert.equal(fs.statSync(outsideFile).mode & 0o777, 0o600)
  for (const nested of ['.git', '.env']) {
    const denied = run({ ...p, privateFiles: [path.join(p.workspace, nested)] }, ['/bin/true'])
    assert.equal(denied.status, 125)
    assert.match(denied.stderr, /Landlock cannot grant workspace access.*nested/)
  }
  // With no exclusions the temp tree is available even if the fixture itself is under /tmp.
  const temp = run({ ...p, protect: false, directories: [] }, ['/bin/sh', '-ec', 'f=$(mktemp /tmp/unitflow-test-XXXXXX); rm "$f"'])
  assert.equal(temp.status, 0, temp.stderr)
  const outside = path.join(p.probeRoot, 'unrestricted')
  const full = run({ ...p, mode: 'danger-full-access', protect: false, directories: [] }, ['/bin/sh', '-c', 'echo ok > "$1"', '_', outside])
  assert.equal(full.status, 0, full.stderr)
})

test('Windows workspace scan accepts internal links and rejects private or external aliases', t => {
  const p = fixture(t), dir = path.join(p.workspace, 'pkg')
  fs.mkdirSync(dir)
  const internal = path.join(dir, 'tool')
  fs.writeFileSync(internal, '')
  fs.linkSync(internal, path.join(p.workspace, 'tool-copy'))
  fs.symlinkSync(dir, path.join(p.workspace, 'link'), 'junction')
  validateWorkspaceLinks(p.workspace, [])
  assert.throws(() => validateWorkspaceLinks(p.workspace, [dir]), /private/)
  const escaping = path.join(p.workspace, 'outside')
  fs.symlinkSync(p.probeRoot, escaping, 'junction')
  assert.throws(() => validateWorkspaceLinks(p.workspace, []), /outside/)
  fs.unlinkSync(escaping)
  fs.linkSync(internal, path.join(p.probeRoot, 'external-link'))
  assert.throws(() => validateWorkspaceLinks(p.workspace, []), /hardlink.*outside/)
})

test('Windows native sources use low integrity, sized token labels and published assembly cache', () => {
  const launcher = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.match(launcher, /OpenProcessToken\(GetCurrentProcess\(\), 0x008b/)
  assert.match(launcher, /new SecurityIdentifier\("S-1-16-4096"\)/)
  assert.match(launcher, /SetTokenInformation\(token, 25, ref label, Marshal.SizeOf\(typeof\(TokenMandatoryLabel\)\)\)/)
  assert.match(launcher, /foreach \(var path in readPaths\) ChangeRule\(path, principal, FileSystemRights.ReadAndExecute/)
  const ps = fs.readFileSync(native('windows.ps1'), 'utf8')
  assert.match(ps, /Get-FileHash -Algorithm SHA256/)
  assert.match(ps, /if \(!\[IO.File\]::Exists\(\$dll\)\)[\s\S]*csc.exe[\s\S]*Move\(\$pending, \$dll\)/)
  assert.match(ps, /\[Reflection.Assembly\]::LoadFrom\(\$dll\)/)
})

test('Seatbelt supports executable mappings and protects each intermediate directory from rename', () => {
  const profile = seatbeltProfile({ platform: 'darwin', mode: 'workspace-write', workspace: '/work',
    directories: ['/work/a/b/private', '/work/a/other'], privateFiles: ['/work/d/.env'], locations: [] })
  for (const rule of ['(allow file-map-executable)', '(allow signal (target self))', '(allow process-info* (target self))'])
    assert.ok(profile.includes(rule))
  assert.deepEqual(profile.split('\n').filter(s => s.includes('file-write-unlink')).sort(),
    ['/work/a','/work/a/b','/work/d'].map(p => '(deny file-write-unlink (literal "' + p + '"))').sort())
  const loader = fs.readFileSync(native('seatbelt.mjs'), 'utf8')
  assert.match(loader, /libsystem_sandbox\.dylib[\s\S]*libSystem\.B\.dylib/)
  assert.match(loader, /sandbox_free_error/)
  const helper = fs.readFileSync(native('AppSandboxHelper.swift'), 'utf8')
  assert.match(helper, /guard policy.mode == "read-only" \|\| policy.mode == "workspace-write"/)
  assert.match(helper, /access\(granted\.path, W_OK\) == 0/)
  assert.match(helper, /granted.resolvingSymlinksInPath\(\)[\s\S]*startAccessingSecurityScopedResource/)
})

test('DSH prepares changed modes and credential locations before its synchronous spawn hook', linux, async t => {
  const { preparePrivatePathGuard } = await import('../execution-privacy.mjs')
  const p = fixture(t), requests = []
  let mode = 'read-only', excluded = ['FIRST_KEY']
  const link = path.join(p.probeRoot, 'current')
  for (const key of ['first', 'second']) fs.writeFileSync(path.join(p.probeRoot, key), key)
  fs.symlinkSync('first', link)
  const host = { confine(argv, request) {
    requests.push(request)
    return { enforcement: 'full', capabilities: capabilities(), argv: launch({ ...p, mode: request.mode,
      directories: request.privateRoots, readPaths: request.readPaths, privateFiles: request.credentialFiles,
      excluded: request.credentialEnvironment }, argv) }
  } }
  const subprocess = { spawn(spec) {
    return spawnSync(spec.argv[0], spec.argv.slice(1), { cwd: p.workspace, env: spec.env, encoding: 'utf8' })
  } }
  const guard = await preparePrivatePathGuard({ sandbox: host, subprocess, workspaceRoot: p.workspace,
    protectedRoots: p.directories, maskRoot: p.probeRoot, mode: () => mode,
    credentialFiles: [link], credentialEnvironment: () => excluded })
  t.after(() => guard.close())
  assert.equal(guard.facts.backend, 'host')
  const write = () => guard.run(() => subprocess.spawn({ argv: ['/bin/sh', '-c', 'echo test > file'] }))
  assert.notEqual((await write()).status, 0)
  fs.unlinkSync(link)
  fs.symlinkSync('second', link)
  excluded = ['SECOND_KEY']
  for (mode of ['workspace-write', 'danger-full-access']) {
    assert.equal((await write()).status, 0)
    assert.ok(requests.some(r => r.mode === mode && r.credentialEnvironment.includes('SECOND_KEY') &&
      r.credentialFiles.includes(path.join(p.probeRoot, 'second'))))
  }
})
