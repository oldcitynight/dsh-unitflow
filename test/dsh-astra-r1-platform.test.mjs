// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import os from 'node:os'
import path from 'node:path'
import { once } from 'node:events'
import { execFileSync, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import {
  detectLandlockAbi,
  resolveSandbox,
  sandboxLaunch,
  seatbeltProfile,
} from '../platform/sandbox.mjs'
import { probeConfinement } from '../platform/probe.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import { platformFetch } from '../platform/network.mjs'
import {
  createPrivatePathGuard,
  preparePrivatePathGuard,
  workflowProtectedRoots,
} from '../execution-privacy.mjs'
import {
  buildPowerShellFallbackCommand,
  encodeLauncherPayload,
  findDotNetCompiler,
  resolveWindowsLauncherCommand,
} from '../platform/native/windows.mjs'
import {
  bookmarkFilename,
  resolveBookmarkPath,
} from '../platform/native/app-sandbox.mjs'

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
const pkgRoot = fileURLToPath(new URL('../', import.meta.url))
const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))

function tempFixture(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'unitflow-astra-r1-')))
  t.after(() => __ufWinSafeRm(base))
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace)
  fs.mkdirSync(state)
  return {
    base,
    workspace,
    state,
    policy: {
      platform: process.platform,
      mode: 'workspace-write',
      protect: true,
      workspace,
      probeRoot: state,
      directories: [state],
      credentialParents: [],
      locations: [],
      excluded: [],
    },
  }
}

// ---------------------------------------------------------------------------
// [P1 #7] Landlock blocks unmediated metadata mutations (chmod/fchmod/fchmodat/
// fchmodat2/utimensat) in read-only and workspace-write; bwrap BPF untouched.
// ---------------------------------------------------------------------------
test('[P1 #7] Landlock blocks chmod, fchmod, fchmodat, fchmodat2 and utimensat while packaged bwrap BPFs stay identical', linux, t => {
  const fx = tempFixture(t)
  const outsideFile = path.join(fx.base, 'outside-target')
  const insideFile = path.join(fx.workspace, 'inside-target')
  fs.writeFileSync(outsideFile, 'outside', { mode: 0o600 })
  fs.writeFileSync(insideFile, 'inside', { mode: 0o600 })
  const initialOutside = fs.statSync(outsideFile)

  for (const mode of ['read-only', 'workspace-write']) {
    const vector = sandboxLaunch('landlock-seccomp', { ...fx.policy, mode }, [
      process.execPath,
      '-e',
      [
        "const fs = require('node:fs')",
        'const [outside, inside] = process.argv.slice(1)',
        'function expectEperm(label, fn) {',
        '  let err',
        '  try { fn() } catch (e) { err = e }',
        "  if (!err || err.code !== 'EPERM') { console.error(label, err); process.exit(2) }",
        '}',
        "expectEperm('chmod outside', () => fs.chmodSync(outside, 0o644))",
        "expectEperm('utimes outside', () => fs.utimesSync(outside, 1, 1))",
        "expectEperm('chmod inside', () => fs.chmodSync(inside, 0o644))",
        "expectEperm('utimes inside', () => fs.utimesSync(inside, 1, 1))",
        'const fd = fs.openSync(inside, fs.constants.O_RDONLY)',
        'try {',
        "  expectEperm('fchmod inside', () => fs.fchmodSync(fd, 0o644))",
        "  expectEperm('futimes inside', () => fs.futimesSync(fd, 1, 1))",
        '} finally { fs.closeSync(fd) }',
      ].join('\n'),
      outsideFile,
      insideFile,
    ])
    const res = spawnSync(vector[0], vector.slice(1), { cwd: fx.workspace, encoding: 'utf8' })
    assert.equal(res.status, 0, `mode=${mode} stderr=${res.stderr}`)

    // Also test direct fchmodat2 syscall if supported by this kernel/libseccomp.
    const pyVector = sandboxLaunch('landlock-seccomp', { ...fx.policy, mode }, [
      '/usr/bin/python3',
      '-IS',
      '-c',
      [
        'import ctypes as C, errno, sys',
        'libc = C.CDLL(None, use_errno=True)',
        'sec = C.CDLL("libseccomp.so.2", use_errno=True)',
        'nr = sec.seccomp_syscall_resolve_name(b"fchmodat2")',
        'if nr >= 0:',
        '  r = libc.syscall(nr, -100, sys.argv[1].encode(), 0o644, 0)',
        '  err = C.get_errno()',
        '  assert r < 0 and err == errno.EPERM, (r, err)',
      ].join('\n'),
      outsideFile,
    ])
    const pyRes = spawnSync(pyVector[0], pyVector.slice(1), { cwd: fx.workspace, encoding: 'utf8' })
    assert.equal(pyRes.status, 0, `fchmodat2 mode=${mode} stderr=${pyRes.stderr}`)
  }

  const afterOutside = fs.statSync(outsideFile)
  assert.equal(afterOutside.mode & 0o777, 0o600)
  assert.equal(afterOutside.mtimeMs, initialOutside.mtimeMs)

  // Verify packaged bwrap BPF files still match linux.py --export-bwrap-bpf byte-for-byte.
  for (const [arch, file] of [['x86_64', 'bwrap-x64.bpf'], ['aarch64', 'bwrap-arm64.bpf']]) {
    const exported = spawnSync('/usr/bin/python3', ['-IS', native('linux.py'), '--export-bwrap-bpf', arch])
    assert.equal(exported.status, 0, exported.stderr.toString())
    assert.deepEqual(exported.stdout, fs.readFileSync(native(file)), file + ' must match exporter byte-for-byte')
  }

  // If bwrap user namespaces are available, bwrap still permits workspace chmod cleanly.
  const bwrapCheck = spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true'], { encoding: 'utf8' })
  if (bwrapCheck.status === 0) {
    const bwrapVec = sandboxLaunch('bwrap-seccomp', fx.policy, [
      process.execPath,
      '-e',
      "const fs=require('node:fs'); fs.chmodSync('inside-target', 0o640)",
    ])
    const res = spawnSync(bwrapVec[0], bwrapVec.slice(1), { cwd: fx.workspace, encoding: 'utf8' })
    assert.equal(res.status, 0, res.stderr)
    assert.equal(fs.statSync(insideFile).mode & 0o777, 0o640)
  }
})

// ---------------------------------------------------------------------------
// [P1 #8] Landlock ABI < 6 reports 'partial', ABI >= 6 reports 'full',
// propagated honestly through resolveSandbox, execution-privacy, and README.
// ---------------------------------------------------------------------------
test('[P1 #8] Landlock reports partial below ABI 6 and full at ABI 6+ across sandbox, guard and README', linux, async t => {
  const fx = tempFixture(t)
  const kernelAbi = detectLandlockAbi()
  assert.ok(Number.isSafeInteger(kernelAbi) && kernelAbi >= 1, 'Expected detected Linux Landlock ABI')

  const onlyLandlock = tier => { if (tier !== 'landlock-seccomp') throw Error('bwrap unavailable') }
  for (const abi of [1, 2, 3, 4, 5, null]) {
    const resolved = await resolveSandbox(fx.policy, { probe: onlyLandlock, landlockAbi: abi })
    assert.equal(resolved.tier, 'landlock-seccomp')
    assert.equal(resolved.enforcement, 'partial', `ABI ${abi} must never report full`)
    assert.equal(resolved.landlockAbi, abi)
  }
  for (const abi of [6, 8]) {
    const resolved = await resolveSandbox(fx.policy, { probe: onlyLandlock, landlockAbi: abi })
    assert.equal(resolved.tier, 'landlock-seccomp')
    assert.equal(resolved.enforcement, 'full', `ABI ${abi} must report full`)
    assert.equal(resolved.landlockAbi, abi)
  }
  const bwrapResolved = await resolveSandbox(fx.policy, {
    probe(tier) { if (tier !== 'bwrap-seccomp') throw Error('skip') },
  })
  assert.equal(bwrapResolved.tier, 'bwrap-seccomp')
  assert.equal(bwrapResolved.enforcement, 'full')

  // Guard must propagate 'partial' from Landlock ABI < 6 both on guard.enforcement and confine().
  for (const [abi, expected] of [[5, 'partial'], [6, 'full']]) {
    const sandbox = { confine() { return { enforcement: 'none', argv: [] } } }
    const subprocess = { spawn(spec) { return spec } }
    const guard = await preparePrivatePathGuard({
      sandbox,
      subprocess,
      workspaceRoot: fx.workspace,
      protectedRoots: [fx.state],
      maskRoot: fx.state,
      sandboxOptions: { probe: onlyLandlock, landlockAbi: abi },
    })
    t.after(() => guard.close())
    assert.equal(guard.facts.backend, 'landlock-seccomp')
    assert.equal(guard.enforcement, expected)
    const confined = await guard.run(() => guard.confine(['/bin/true'], 'workspace-write'))
    assert.equal(confined.enforcement, expected)
  }

  // Verify linux.py honors optional minAbi floor when requested.
  const floorVec = ['/usr/bin/python3', '-IS', native('linux.py'), 'landlock',
    JSON.stringify({ workspace: fx.workspace, denied: [], storage: [], mode: 'read-only', minAbi: 999 }), '/bin/true']
  const floorRes = spawnSync(floorVec[0], floorVec.slice(1), { encoding: 'utf8' })
  assert.equal(floorRes.status, 125)
  assert.match(floorRes.stderr, /Landlock ABI 999 or later required/)

  // Verify README matches the ABI 6 (full) vs ABI 1-5 (partial) contract.
  const readme = fs.readFileSync(path.join(pkgRoot, 'README.md'), 'utf8')
  assert.match(readme, /Landlock with seccomp \(`full` on kernel ABI 6 or later[\s\S]*`partial` on ABI 1[–-]5/)
})

// ---------------------------------------------------------------------------
// [P1 #9] Declared absent privateReadRoots are preserved, denied pre-creation,
// and dynamically protected via backend rebuild when created mid-session.
// ---------------------------------------------------------------------------
test('[P1 #9] Declared absent privateReadRoots stay protected before and after mid-session creation', linux, async t => {
  const fx = tempFixture(t)
  const absentOutside = path.join(fx.base, 'created-later-outside')
  const absentNested = path.join(fx.workspace, 'created-later-nested')
  const config = { projectRoot: fx.workspace, storageRoot: fx.state, directory: fx.state }

  // workflowProtectedRoots must NOT drop absent privateReadRoots.
  const declared = workflowProtectedRoots(config, fx.workspace, [absentOutside, absentNested])
  assert.ok(declared.includes(fx.state))
  assert.ok(declared.includes(absentOutside))
  assert.ok(declared.includes(absentNested))

  const subprocess = {
    spawn(spec) {
      return spawnSync(spec.argv[0], spec.argv.slice(1), { cwd: fx.workspace, env: spec.env, encoding: 'utf8' })
    },
  }
  const guard = await preparePrivatePathGuard({
    subprocess,
    workspaceRoot: fx.workspace,
    protectedRoots: workflowProtectedRoots(config, fx.workspace, [absentOutside]),
    maskRoot: fx.state,
  })
  t.after(() => guard.close())

  // Simulate direct-runtime.mjs deepFreeze(facts) before mid-session creation.
  Object.freeze(guard.facts)
  Object.freeze(guard.facts.protectedRoots)

  // Before directory creation: assertPath must ALREADY deny targets under absent private root.
  assert.ok(guard.declaredProtectedRoots.includes(absentOutside))
  assert.throws(() => guard.assertPath(path.join(absentOutside, 'secret.txt')), /PRIVATE_PATH_DENIED/)

  // Now create the declared private directory mid-session with a secret file.
  fs.mkdirSync(absentOutside)
  const secretFile = path.join(absentOutside, 'secret.txt')
  fs.writeFileSync(secretFile, 'MID_SESSION_SECRET')

  // Trigger check() first (matching direct-runtime.mjs check() -> run() sequence).
  guard.check()
  assert.ok(guard.protectedRoots.includes(absentOutside))

  // Confined tool launched through guard.run() must rebuild backend and block reading the new dir.
  const readAttempt = await guard.run(() => subprocess.spawn({
    argv: ['/bin/sh', '-c', 'cat -- "$1" 2>/dev/null', '_', secretFile],
  }))
  assert.notEqual(readAttempt.stdout, 'MID_SESSION_SECRET')
  assert.notEqual(readAttempt.status, 0)

  // Verify Landlock-only guard fails closed IMMEDIATELY (even before creation) for an absent nested private root inside workspace.
  await assert.rejects(
    () => preparePrivatePathGuard({
      subprocess,
      workspaceRoot: fx.workspace,
      protectedRoots: [fx.state, absentNested],
      maskRoot: fx.state,
      sandboxOptions: {
        probe(tier, p) {
          if (tier !== 'landlock-seccomp') throw Error('no bwrap')
          return probeConfinement(p, (challenge, argv) => sandboxLaunch(tier, challenge, argv), { challengeEnvironment: true })
        },
      },
    }),
    error => error.code === 'DIRECT_SANDBOX_UNAVAILABLE',
  )
  // And non-isolated guard still denies assertPath before creation.
  const nestedGuard = createPrivatePathGuard({ workspaceRoot: fx.workspace, protectedRoots: [fx.state, absentNested] })
  t.after(() => nestedGuard.close())
  assert.throws(() => nestedGuard.assertPath('created-later-nested/key'), /PRIVATE_PATH_DENIED/)

  // Creating a regular file instead of a directory at a declared private root must fail closed.
  const badRoot = path.join(fx.base, 'file-not-dir')
  const fileGuard = createPrivatePathGuard({ workspaceRoot: fx.workspace, protectedRoots: [fx.state, badRoot] })
  t.after(() => fileGuard.close())
  fs.writeFileSync(badRoot, 'oops')
  assert.throws(() => fileGuard.check(), /DIRECT_PRIVATE_PATH_INVALID_ROOT/)
})

// ---------------------------------------------------------------------------
// [P2 #13] Lease acquisition fsyncs before hard-link publish and recovers
// crashed empty/truncated sentinels on volumes without hard links or under kernel lock.
// ---------------------------------------------------------------------------
test('[P2 #13] Lease recovers crashed incomplete sentinels on no-hardlink volumes and fsyncs temp before linkSync', t => {
  const fx = tempFixture(t)

  // 1) Verify fsyncSync runs before linkSync on hard-link volumes.
  const events = []
  const origFsync = fs.fsyncSync
  const origLink = fs.linkSync
  const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => { events.push('fsync'); return origFsync(fd) })
  const linkSpy = t.mock.method(fs, 'linkSync', (src, dst) => { events.push('link'); return origLink(src, dst) })
  const leaseFile1 = path.join(fx.state, 'hardlink.lock')
  const l1 = acquireFileLease(leaseFile1, { nativeLock: false })
  try {
    assert.ok(events.indexOf('fsync') >= 0 && events.indexOf('link') > events.indexOf('fsync'))
  } finally {
    l1.release()
    fsyncSpy.mock.restore()
    linkSpy.mock.restore()
  }

  // 2) Simulate a volume without hard links (linkSync throws ENOTSUP).
  const noHardLink = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(Error('hard links unsupported'), { code: 'ENOTSUP' })
  })
  t.after(() => noHardLink.mock.restore())

  const leaseFile2 = path.join(fx.state, 'nohardlink.lock')
  const sentinel2 = leaseFile2 + '.owner'

  for (const payload of ['', '{"host":"crashed","pid":123']) {
    fs.writeFileSync(sentinel2, payload, { mode: 0o600 })

    // wx-only with fresh mtime refuses while inside incompleteGraceMs (live peer may be mid-write).
    assert.throws(
      () => acquireFileLease(leaseFile2, { nativeLock: false, incompleteGraceMs: 60000 }),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
    )

    // Under proven exclusive kernel lock gate (flock on Linux), recovers immediately even with fresh mtime.
    if (process.platform === 'linux') {
      const kernelLease = acquireFileLease(leaseFile2, { nativeLock: true, incompleteGraceMs: 60000 })
      try {
        assert.equal(kernelLease.backend, 'flock')
        const owner = JSON.parse(fs.readFileSync(sentinel2, 'utf8'))
        assert.equal(owner.pid, process.pid)
      } finally { kernelLease.release() }
    }

    // Under wx-only, once mtime is past incompleteGraceMs, recovers cleanly instead of wedging forever.
    fs.writeFileSync(sentinel2, payload, { mode: 0o600 })
    fs.utimesSync(sentinel2, 1, 1)
    const wxLease = acquireFileLease(leaseFile2, { nativeLock: false, incompleteGraceMs: 5000 })
    try {
      assert.equal(wxLease.backend, 'wx')
      const owner = JSON.parse(fs.readFileSync(sentinel2, 'utf8'))
      assert.equal(owner.pid, process.pid)
    } finally { wxLease.release() }
  }

  // Schema-invalid valid JSON sentinel must still fail with LOCK_OWNERSHIP_CHANGED.
  for (const bad of ['{}', 'null', '{"token":"not-a-uuid","pid":1,"host":"x"}']) {
    fs.writeFileSync(sentinel2, bad, { mode: 0o600 })
    assert.throws(() => acquireFileLease(leaseFile2, { nativeLock: false }), { code: 'LOCK_OWNERSHIP_CHANGED' })
  }
  fs.rmSync(sentinel2, { force: true })
})

// ---------------------------------------------------------------------------
// [P2 #14] Windows restricted-token tier applies Low Integrity mandatory label
// (S-1-16-4096, LABEL_SECURITY_INFORMATION=0x10) on writable workspace and restores it.
// ---------------------------------------------------------------------------
test('[P2 #14] WindowsLauncher.cs applies and restores Low Integrity mandatory label on writable workspace in C# 5.0', () => {
  const source = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // Required Win32 MIC mandatory-label P/Invokes and constants.
  assert.match(source, /const uint LABEL_SECURITY_INFORMATION = 0x10;/)
  assert.match(source, /GetNamedSecurityInfoW/)
  assert.match(source, /SetNamedSecurityInfoW/)
  assert.match(source, /InitializeAcl/)
  assert.match(source, /AddMandatoryAce/)
  assert.match(source, /CONTAINER_INHERIT_ACE \| OBJECT_INHERIT_ACE/)
  assert.match(source, /SYSTEM_MANDATORY_LABEL_NO_WRITE_UP/)
  assert.match(source, /new SecurityIdentifier\("S-1-16-4096"\)/)

  // Applied only for restricted-token writable mode (!app && !readOnly), captured via ref-counted shared state, restored on 1 -> 0.
  assert.match(source, /bool setLabel = !app && !readOnly;/)
  assert.match(source, /state\.OriginalLabelSddl = GetMandatoryLabelSddl\(workspace\);/)
  assert.match(source, /if \(setLabel\) SetLowIntegrityLabel\(workspace, sharedState\.FileId\);/)
  assert.match(source, /RestoreMandatoryLabel\(targetPath, state\.OriginalLabelSddl\)/)
  assert.match(source, /Failed to apply Low Integrity mandatory label \(S-1-16-4096\) to workspace/)

  // Standalone Main(string[] args) entrypoint for direct cached .exe execution.
  assert.match(source, /public static int Main\(string\[\] args\)/)

  // Verify strict C# 5.0 compatibility (no C# 6+ string interpolation or null-conditional operator).
  assert.doesNotMatch(source, /\$"/)
  assert.doesNotMatch(source, /\?\./)
  assert.doesNotMatch(source, /\bout var\b/)

  // Verify balanced braces.
  const opens = (source.match(/\{/g) || []).length
  const closes = (source.match(/\}/g) || []).length
  assert.equal(opens, closes, 'WindowsLauncher.cs braces must be balanced')
})

// ---------------------------------------------------------------------------
// [P2 #15] Windows fallback launcher never runs `powershell.exe -File windows.ps1`;
// compiles/caches standalone .exe via csc.exe or falls back to -ExecutionPolicy Bypass -EncodedCommand.
// ---------------------------------------------------------------------------
test('[P2 #15] Windows launcher avoids -File windows.ps1, caches native .exe via csc.exe, and uses Bypass -EncodedCommand fallback', t => {
  const fx = tempFixture(t)
  const windowsSrc = fs.readFileSync(native('windows.mjs'), 'utf8')
  const windowsCode = windowsSrc.replace(/^\s*\/\/.*$/gm, '')
  assert.doesNotMatch(windowsCode, /['"]-File['"]/, 'windows.mjs must never launch PowerShell with -File')
  assert.doesNotMatch(windowsCode, /windows\.ps1/, 'windows.mjs must not depend on executing unsigned windows.ps1')

  const sampleSpec = {
    policy: {
      tier: 'restricted-token-acl-job',
      workspace: 'C:\\work',
      readOnly: false,
      privateRoots: ['C:\\state', 'C:\\keys'],
      stateDirectory: fx.state,
      readPaths: ['C:\\runtime'],
    },
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: '"C:\\Windows\\System32\\cmd.exe" /d /c echo ok',
    cwd: 'C:\\work',
    systemRoot: 'C:\\Windows',
  }

  // 1) Verify compiler discovery prefers Framework64 then Framework.
  assert.equal(
    findDotNetCompiler('C:\\Windows', p => p.includes('Framework64')),
    'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe',
  )
  assert.equal(
    findDotNetCompiler('C:\\Windows', p => p.includes('\\Framework\\')),
    'C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\csc.exe',
  )
  assert.equal(findDotNetCompiler('C:\\Windows', () => false), null)

  // 2) Direct csc.exe path compiles & caches <sha256>.exe once and invokes [exe, payload] directly (no PowerShell).
  let compiles = 0
  const compileStub = (_compiler, _src, out) => { compiles++; fs.writeFileSync(out, 'MZ-stub') }
  const direct1 = resolveWindowsLauncherCommand({
    ...sampleSpec,
    findCompiler: () => 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe',
    compile: compileStub,
  })
  const direct2 = resolveWindowsLauncherCommand({
    ...sampleSpec,
    findCompiler: () => 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe',
    compile: compileStub,
  })
  assert.equal(compiles, 1, 'Cached .exe must be reused without recompiling')
  assert.equal(direct1[0], direct2[0])
  assert.ok(direct1[0].endsWith('.exe'))
  assert.ok(fs.existsSync(direct1[0]))
  assert.equal(direct1.length, 3)
  assert.equal(direct1[1], '--payload-file')
  assert.ok(fs.existsSync(direct1[2]))

  // Verify binary payload file framing matches WindowsLauncher.Main(string[] args).
  const raw = fs.readFileSync(direct1[2])
  assert.equal(raw.subarray(0, 8).toString('ascii'), 'UFWL1BIN')
  let offset = 8
  const readInt = () => { const v = raw.readInt32LE(offset); offset += 4; return v }
  const readUtf8 = () => { const n = readInt(); const s = raw.subarray(offset, offset + n).toString('utf8'); offset += n; return s }
  const readArray = () => Array.from({ length: readInt() }, () => readUtf8())
  assert.equal(readInt(), 1)
  assert.equal(readUtf8(), sampleSpec.policy.tier)
  assert.equal(readUtf8(), sampleSpec.policy.workspace)
  assert.equal(raw[offset++], 0)
  assert.deepEqual(readArray(), sampleSpec.policy.privateRoots)
  assert.equal(readUtf8(), sampleSpec.program)
  assert.equal(readUtf8(), sampleSpec.commandLine)
  assert.equal(readUtf8(), sampleSpec.cwd)
  assert.equal(readUtf8(), sampleSpec.policy.stateDirectory)
  assert.deepEqual(readArray(), sampleSpec.policy.readPaths)
  assert.equal(offset, raw.length)
  assert.equal(encodeLauncherPayload(sampleSpec), raw.toString('base64'))

  // 3) PowerShell fallback (when csc.exe isn't at standard path) uses -ExecutionPolicy Bypass -EncodedCommand, NEVER -File.
  const fallback = resolveWindowsLauncherCommand({
    ...sampleSpec,
    findCompiler: () => null,
  })
  assert.equal(fallback[0], 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe')
  assert.deepEqual(fallback.slice(1, 7), ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand'])
  assert.ok(!fallback.includes('-File'))
  const decodedScript = Buffer.from(fallback[7], 'base64').toString('utf16le')
  assert.match(decodedScript, /LanguageMode -ne 'FullLanguage'/)
  assert.match(decodedScript, /MachinePolicy\/UserPolicy GPO/)
  assert.match(decodedScript, /\[UnitFlow\.WindowsLauncher\]::Run\(/)

  // Reject non-base64 request injection attempts.
  assert.throws(() => buildPowerShellFallbackCommand('powershell.exe', "'; whoami #", 'C:\\WindowsLauncher.cs'), /Invalid base64/)
})

// ---------------------------------------------------------------------------
// [P2 #16] macOS Seatbelt emits (allow file-write*) for danger-full-access while
// keeping protected denies, and probeConfinement positively checks outside writes.
// ---------------------------------------------------------------------------
test('[P2 #16] Seatbelt emits full write access for danger-full-access and probe rejects workspace-write disguised as danger-full-access', linux, async t => {
  const fx = tempFixture(t)
  const macBase = {
    platform: 'darwin',
    workspace: '/vault/work',
    directories: ['/vault', '/vault/work/nested-secret'],
    privateFiles: ['/keys/token'],
    locations: [],
    protect: true,
  }
  const ww = seatbeltProfile({ ...macBase, mode: 'workspace-write' })
  const dfa = seatbeltProfile({ ...macBase, mode: 'danger-full-access' })
  const ro = seatbeltProfile({ ...macBase, mode: 'read-only' })

  assert.notEqual(dfa, ww)
  assert.ok(!ww.split('\n').includes('(allow file-write*)'))
  assert.ok(!ro.split('\n').includes('(allow file-write*)'))
  const dfaLines = dfa.split('\n')
  const allowAllWriteIdx = dfaLines.indexOf('(allow file-write*)')
  const denyVaultIdx = dfaLines.indexOf('(deny file-read* file-write* (subpath "/vault"))')
  const denyNestedIdx = dfaLines.indexOf('(deny file-read* file-write* (subpath "/vault/work/nested-secret"))')
  const denyTokenIdx = dfaLines.indexOf('(deny file-read* file-write* (subpath "/keys/token"))')
  assert.ok(allowAllWriteIdx >= 0, 'danger-full-access must emit (allow file-write*)')
  assert.ok(denyVaultIdx > allowAllWriteIdx, 'protected storage deny must override (allow file-write*)')
  assert.ok(denyNestedIdx > allowAllWriteIdx, 'nested private deny must override (allow file-write*)')
  assert.ok(denyTokenIdx > allowAllWriteIdx, 'private file deny must override (allow file-write*)')

  // Live probe: a workspace-write sandbox MUST FAIL a danger-full-access confinement probe!
  const dfaPolicy = { ...fx.policy, mode: 'danger-full-access' }
  await assert.rejects(
    probeConfinement(dfaPolicy, (challenge, argv) =>
      sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv)),
    /canary exit 10 \(outside write denied in danger-full-access\)/,
  )

  // Live probe: genuine danger-full-access (with protect: true) MUST PASS while keeping private roots unreadable.
  await probeConfinement(dfaPolicy, (challenge, argv) =>
    sandboxLaunch('landlock-seccomp', challenge, argv))
})

// ---------------------------------------------------------------------------
// [P2 #17] macOS App Sandbox read-only.bookmark and workspace-write.bookmark
// agree across app-sandbox.mjs, AppSandboxHelper.swift, and README.md.
// ---------------------------------------------------------------------------
test('[P2 #17] macOS App Sandbox supports read-only.bookmark (with kernel W_OK check) and workspace-write.bookmark, rejecting danger-full-access', t => {
  const fx = tempFixture(t)
  assert.equal(bookmarkFilename('read-only'), 'read-only.bookmark')
  assert.equal(bookmarkFilename('workspace-write'), 'workspace-write.bookmark')
  assert.throws(() => bookmarkFilename('danger-full-access'), /read-only and workspace-write only/)

  assert.equal(
    resolveBookmarkPath({ workspace: fx.workspace, stateDirectory: fx.state, mode: 'read-only' }),
    path.join(fx.state, '.unitflow-bookmarks', 'read-only.bookmark'),
  )
  assert.equal(
    resolveBookmarkPath({ workspace: fx.workspace, stateDirectory: fx.state, mode: 'workspace-write' }),
    path.join(fx.state, '.unitflow-bookmarks', 'workspace-write.bookmark'),
  )

  fs.mkdirSync(path.join(fx.state, '.unitflow-bookmarks'), { recursive: true, mode: 0o700 })
  // CLI invocation for read-only reaches read-only.bookmark lookup (not rejected as unsupported mode).
  const roCli = spawnSync(process.execPath, [
    native('app-sandbox.mjs'),
    JSON.stringify({ workspace: fx.workspace, stateDirectory: fx.state, mode: 'read-only', privateRoots: [], excluded: [] }),
    '/usr/bin/true',
  ], { encoding: 'utf8' })
  assert.equal(roCli.status, 125)
  assert.match(roCli.stderr, /read-only\.bookmark/)

  const wwCli = spawnSync(process.execPath, [
    native('app-sandbox.mjs'),
    JSON.stringify({ workspace: fx.workspace, stateDirectory: fx.state, mode: 'workspace-write', privateRoots: [], excluded: [] }),
    '/usr/bin/true',
  ], { encoding: 'utf8' })
  assert.equal(wwCli.status, 125)
  assert.match(wwCli.stderr, /workspace-write\.bookmark/)

  const dfaCli = spawnSync(process.execPath, [
    native('app-sandbox.mjs'),
    JSON.stringify({ workspace: fx.workspace, stateDirectory: fx.state, mode: 'danger-full-access', privateRoots: [], excluded: [] }),
    '/usr/bin/true',
  ], { encoding: 'utf8' })
  assert.equal(dfaCli.status, 125)
  assert.match(dfaCli.stderr, /cannot enforce danger-full-access/)

  // Verify Swift helper enforces kernel W_OK check for read-only bookmarks before launching child.
  const swift = fs.readFileSync(native('AppSandboxHelper.swift'), 'utf8')
  assert.match(swift, /guard policy\.mode == "read-only" \|\| policy\.mode == "workspace-write"/)
  assert.match(swift, /if policy\.mode == "read-only"[\s\S]*access\(granted\.path, W_OK\) == 0[\s\S]*\.securityScopeAllowOnlyReadAccess/)
  assert.match(swift, /access\(canonicalGrant\.path, R_OK\) != 0/)

  // Verify README matches both bookmark filenames and read-only requirement.
  const readme = fs.readFileSync(path.join(pkgRoot, 'README.md'), 'utf8')
  assert.match(readme, /\.unitflow-bookmarks\/read-only\.bookmark[\s\S]*\.securityScopeAllowOnlyReadAccess/)
  assert.match(readme, /\.unitflow-bookmarks\/workspace-write\.bookmark/)
  assert.match(readme, /danger-full-access.*rejected/)
})

// ---------------------------------------------------------------------------
// [P2 #21] HTTPS proxy uses explicit SSL_CERT_FILE CA even when origin is plain http://,
// while plain direct/loopback http:// does not crash on absent SSL_CERT_FILE.
// ---------------------------------------------------------------------------
test('[P2 #21] HTTPS proxy retains explicit SSL_CERT_FILE CA for plain http:// origins while loopback/direct HTTP stays unaffected', async t => {
  const fx = tempFixture(t)
  const keyPath = path.join(fx.base, 'proxy-key.pem')
  const certPath = path.join(fx.base, 'proxy-cert.pem')
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath,
    '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1',
  ], { stdio: 'ignore' })

  let proxiedHits = 0
  const httpsProxy = https.createServer({
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath),
  }, (req, res) => {
    assert.match(req.url, /^http:\/\/unitflow\.invalid\/hello/)
    proxiedHits++
    res.end('via-https-proxy')
  })
  httpsProxy.listen(0, '127.0.0.1')
  await once(httpsProxy, 'listening')
  t.after(() => { httpsProxy.closeAllConnections(); httpsProxy.close() })

  const localHttp = http.createServer((_req, res) => res.end('local-direct'))
  localHttp.listen(0, '127.0.0.1')
  await once(localHttp, 'listening')
  t.after(() => { localHttp.closeAllConnections(); localHttp.close() })

  const keys = ['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'no_proxy', 'NO_PROXY', 'SSL_CERT_FILE']
  const saved = Object.fromEntries(keys.map(k => [k, process.env[k]]))
  t.after(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
  for (const k of keys) delete process.env[k]

  const proxyUrl = 'https://127.0.0.1:' + httpsProxy.address().port
  process.env.http_proxy = proxyUrl
  process.env.SSL_CERT_FILE = certPath

  // 1) Plain http:// origin over https:// proxy MUST trust custom SSL_CERT_FILE CA and succeed.
  const res = await platformFetch('http://unitflow.invalid/hello', { signal: AbortSignal.timeout(5000) })
  assert.equal(await res.text(), 'via-https-proxy')
  assert.equal(proxiedHits, 1)

  // 2) Without SSL_CERT_FILE, the same self-signed https:// proxy MUST fail TLS verification.
  delete process.env.SSL_CERT_FILE
  await assert.rejects(
    platformFetch('http://unitflow.invalid/hello', { signal: AbortSignal.timeout(5000) }),
    error => Boolean(error),
  )
  assert.equal(proxiedHits, 1)

  // 3) Direct loopback http:// must ignore absent SSL_CERT_FILE even when http_proxy is https://.
  process.env.SSL_CERT_FILE = path.join(fx.base, 'does-not-exist.pem')
  const direct = await platformFetch('http://127.0.0.1:' + localHttp.address().port, { signal: AbortSignal.timeout(5000) })
  assert.equal(await direct.text(), 'local-direct')

  // 4) Bypassed no_proxy='*' plain http:// must NOT stat absent SSL_CERT_FILE (no ENOENT).
  process.env.no_proxy = '*'
  await assert.rejects(
    platformFetch('http://unitflow.invalid/hello', { signal: AbortSignal.timeout(5000) }),
    error => error?.code !== 'ENOENT',
  )
})
