// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { acquireFileLease } from '../platform/lease.mjs'
import { probeConfinement } from '../platform/probe.mjs'
import {
  cleanupStagedOuterPayload,
  resolveSandbox,
  sandboxLaunch,
  windowsLaunchSpec,
} from '../platform/sandbox.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import { MXC_MAX_COMMAND_LINE, assertMxcCommandLine } from '../platform/native/mxc.mjs'
import { isStagedOuterPayloadPath, stageWindowsOuterPayload } from '../platform/native/windows.mjs'
import { packLines, publishPackArtifacts } from '../scripts/pack-line.mjs'

const linux = { skip: process.platform !== 'linux' }
const pkgRoot = path.resolve(fileURLToPath(new URL('../', import.meta.url)))
const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const packScript = fileURLToPath(new URL('../scripts/pack-line.mjs', import.meta.url))

function tempFixture(t, prefix = 'dsh-pre-r6-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const chmodRestores = []
  t.after(() => {
    for (const { target, mode } of chmodRestores.reverse()) {
      try { fs.chmodSync(target, mode) } catch {}
    }
    fs.rmSync(base, { recursive: true, force: true })
  })
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace, { mode: 0o755 })
  fs.mkdirSync(state, { mode: 0o700 })
  return {
    base,
    workspace,
    state,
    chmod(target, mode, restoreMode = 0o755) {
      chmodRestores.push({ target, mode: restoreMode })
      fs.chmodSync(target, mode)
    },
    policy: {
      platform: process.platform,
      mode: 'workspace-write',
      protect: true,
      workspace,
      probeRoot: state,
      directories: [state],
      credentialParents: [],
      locations: [],
      privateFiles: [],
      excluded: [],
    },
  }
}

function getDeadPid() {
  const child = spawnSync(process.execPath, ['-e', 'process.exit(0)'], { stdio: 'ignore' })
  assert.ok(Number.isSafeInteger(child.pid) && child.pid > 0)
  return child.pid
}

function readCurrentLinuxIdentity() {
  const id = { host: os.hostname(), pid: process.pid }
  if (process.platform === 'linux') {
    try {
      const stat = fs.readFileSync('/proc/' + process.pid + '/stat', 'utf8')
      id.start = stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]
    } catch {}
    try { id.boot = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim() } catch {}
    try { id.pidNamespace = fs.readlinkSync('/proc/self/ns/pid') } catch {}
    try { id.machine = fs.readFileSync('/etc/machine-id', 'utf8').trim() } catch {}
  }
  return id
}

function plantStaleOwner(lockFile, deadPid, token) {
  const sentinel = lockFile + '.owner'
  const id = readCurrentLinuxIdentity()
  fs.writeFileSync(sentinel, JSON.stringify({
    ...id,
    pid: deadPid,
    start: '1',
    token,
    acquiredAt: Date.now() - 60000,
    backend: 'wx',
  }), { mode: 0o600 })
  const st = fs.lstatSync(sentinel, { bigint: true })
  return { sentinel, reaperPath: `${sentinel}.reap-incomplete-${st.dev}-${st.ino}`, stat: st }
}

function waitChild(child) {
  return new Promise((resolve, reject) => {
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', chunk => { stdout += chunk })
    child.stderr?.on('data', chunk => { stderr += chunk })
    child.once('error', reject)
    child.once('close', (code, signal) => resolve({ code, signal, stdout, stderr }))
  })
}

// ---------------------------------------------------------------------------
// 1. [Pi R2 #14] Crashed incomplete-owner lease reaper recovery
// ---------------------------------------------------------------------------
test('[Pre-R6 #1 / Pi R2 #14] lease.mjs recovers dead/reused/prior-boot/corrupt crashed incomplete reapers without stealing live or foreign reapers', t => {
  const fx = tempFixture(t, 'dsh-pre-r6-lease-')
  const deadOwnerPid = getDeadPid()
  const deadReaperPid = getDeadPid()
  const id = readCurrentLinuxIdentity()

  // 1A) Dead-PID crashed incomplete reaper -> must reclaim both dead reaper & dead owner!
  {
    const lockFile = path.join(fx.state, 'dead-reaper.lock')
    const { sentinel, reaperPath } = plantStaleOwner(lockFile, deadOwnerPid, '11111111-1111-4111-8111-111111111111')
    fs.writeFileSync(reaperPath, JSON.stringify({
      ...id,
      pid: deadReaperPid,
      start: '2',
      token: '22222222-2222-4222-8222-222222222222',
      acquiredAt: Date.now() - 10000,
      backend: 'wx',
    }), { mode: 0o600 })

    const lease = acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 50 })
    try {
      lease.check()
      assert.equal(fs.existsSync(reaperPath), false, 'dead incomplete reaper sentinel must be cleaned up')
      assert.equal(fs.existsSync(sentinel), true)
    } finally {
      lease.release()
    }
    assert.equal(fs.readdirSync(fx.state).filter(n => n.startsWith('dead-reaper.lock.')).length, 0)
  }

  // 1B) PID-reused crashed incomplete reaper (live PID, different start token) -> must reclaim!
  if (process.platform === 'linux') {
    const lockFile = path.join(fx.state, 'pid-reuse-reaper.lock')
    const { reaperPath } = plantStaleOwner(lockFile, deadOwnerPid, '11111111-1111-4111-8111-111111111112')
    fs.writeFileSync(reaperPath, JSON.stringify({
      ...id,
      pid: process.pid,
      start: String(Number(id.start || '10') + 999999),
      token: '22222222-2222-4222-8222-222222222223',
      acquiredAt: Date.now() - 10000,
      backend: 'wx',
    }), { mode: 0o600 })

    const lease = acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 50 })
    try {
      lease.check()
      assert.equal(fs.existsSync(reaperPath), false, 'PID-reused reaper must be reclaimed')
    } finally {
      lease.release()
    }
  }

  // 1C) Prior-boot crashed incomplete reaper (live PID, different boot UUID) -> must reclaim!
  if (process.platform === 'linux' && id.boot) {
    const lockFile = path.join(fx.state, 'prior-boot-reaper.lock')
    const { reaperPath } = plantStaleOwner(lockFile, deadOwnerPid, '11111111-1111-4111-8111-111111111113')
    fs.writeFileSync(reaperPath, JSON.stringify({
      ...id,
      pid: process.pid,
      boot: '00000000-0000-4000-8000-000000000001',
      token: '22222222-2222-4222-8222-222222222224',
      acquiredAt: Date.now() - 10000,
      backend: 'wx',
    }), { mode: 0o600 })

    const lease = acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 50 })
    try {
      lease.check()
      assert.equal(fs.existsSync(reaperPath), false, 'prior-boot reaper must be reclaimed')
    } finally {
      lease.release()
    }
  }

  // 1D) Corrupt / truncated incomplete reaper: protected within grace, reclaimed past grace!
  for (const [label, body] of [['corrupt-json', '{"corrupt":true}'], ['truncated', '{"pid":']]) {
    const lockFile = path.join(fx.state, `${label}-reaper.lock`)
    const { reaperPath } = plantStaleOwner(lockFile, deadOwnerPid, '11111111-1111-4111-8111-111111111114')
    fs.writeFileSync(reaperPath, body, { mode: 0o600 })

    // Fresh corrupt/truncated file within grace window must reject busy (could be live wx writer).
    assert.throws(
      () => acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 60000 }),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
    )
    assert.equal(fs.existsSync(reaperPath), true)

    // Once aged past incompleteGraceMs, must reclaim cleanly!
    fs.utimesSync(reaperPath, 1, 1)
    const lease = acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 50 })
    try {
      lease.check()
      assert.equal(fs.existsSync(reaperPath), false, `aged ${label} reaper must be reclaimed`)
    } finally {
      lease.release()
    }
  }

  // 1E) Safety: LIVE reaper on this host MUST NOT be stolen!
  {
    const lockFile = path.join(fx.state, 'live-reaper.lock')
    const { reaperPath } = plantStaleOwner(lockFile, deadOwnerPid, '11111111-1111-4111-8111-111111111115')
    fs.writeFileSync(reaperPath, JSON.stringify({
      ...id,
      pid: process.pid,
      token: '22222222-2222-4222-8222-222222222225',
      acquiredAt: Date.now(),
      backend: 'wx',
    }), { mode: 0o600 })

    assert.throws(
      () => acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 50 }),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
    )
    assert.equal(fs.existsSync(reaperPath), true, 'live reaper sentinel must remain intact')
  }

  // 1F) Safety: FOREIGN-HOST reaper MUST NOT be stolen!
  {
    const lockFile = path.join(fx.state, 'foreign-reaper.lock')
    const { reaperPath } = plantStaleOwner(lockFile, deadOwnerPid, '11111111-1111-4111-8111-111111111116')
    fs.writeFileSync(reaperPath, JSON.stringify({
      host: 'foreign-node.invalid',
      machine: 'foreign-machine-id',
      boot: 'foreign-boot-id',
      pid: deadReaperPid,
      token: '22222222-2222-4222-8222-222222222226',
      acquiredAt: Date.now(),
      backend: 'wx',
    }), { mode: 0o600 })

    assert.throws(
      () => acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 50 }),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
    )
    assert.equal(fs.existsSync(reaperPath), true, 'foreign-host reaper sentinel must remain intact')
  }

  // 1G) Safety: Symlink planted at reap-incomplete-* must reject LOCK_OWNERSHIP_CHANGED without touching target!
  if (process.platform !== 'win32') {
    const lockFile = path.join(fx.state, 'symlink-reaper.lock')
    const { reaperPath } = plantStaleOwner(lockFile, deadOwnerPid, '11111111-1111-4111-8111-111111111117')
    const target = path.join(fx.base, 'precious-target.txt')
    fs.writeFileSync(target, 'KEEP_ME', { mode: 0o600 })
    fs.symlinkSync(target, reaperPath)

    assert.throws(
      () => acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 50 }),
      { code: 'LOCK_OWNERSHIP_CHANGED' },
    )
    assert.equal(fs.readFileSync(target, 'utf8'), 'KEEP_ME')
  }

  // 1H) Verify real reaper writes structured JSON owner metadata (pid, host, token, acquiredAt, boot) into reaper record!
  {
    const lockFile = path.join(fx.state, 'structured-reaper.lock')
    const sentinel = lockFile + '.owner'
    fs.writeFileSync(sentinel, '', { mode: 0o600 })
    fs.utimesSync(sentinel, 1, 1)
    let capturedReaperMeta = null
    const origUnlink = fs.unlinkSync
    const spy = t.mock.method(fs, 'unlinkSync', target => {
      if (typeof target === 'string' && target.includes('.reap-incomplete-') && !capturedReaperMeta) {
        capturedReaperMeta = JSON.parse(fs.readFileSync(target, 'utf8'))
      }
      return origUnlink(target)
    })
    try {
      const lease = acquireFileLease(lockFile, { nativeLock: false, incompleteGraceMs: 50 })
      lease.release()
    } finally {
      spy.mock.restore()
    }
    assert.ok(capturedReaperMeta, 'reaper record must be created with structured metadata')
    assert.equal(capturedReaperMeta.pid, process.pid)
    assert.equal(capturedReaperMeta.host, os.hostname())
    assert.match(capturedReaperMeta.token, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/)
    assert.ok(Number.isSafeInteger(capturedReaperMeta.acquiredAt))
    if (process.platform === 'linux' && id.boot) assert.equal(capturedReaperMeta.boot, id.boot)
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R2 #10] macOS App Sandbox read-only 0555 root + writable descendant
// ---------------------------------------------------------------------------
test('[Pre-R6 #2A / Pi R2 #10] AppSandboxHelper.swift uses ABI-safe sandbox_check + Darwin SANDBOX_CHECK_NO_REPORT + bounded descendant check', () => {
  const swift = fs.readFileSync(native('AppSandboxHelper.swift'), 'utf8')

  // Correct Darwin constants (0x40000000 / dynamic dlsym lookup — NEVER buggy 0x4000!)
  assert.match(swift, /private let SANDBOX_FILTER_PATH: Int32 = 1/)
  assert.match(swift, /dlsym\(UnsafeMutableRawPointer\(bitPattern: -2\), "SANDBOX_CHECK_NO_REPORT"\)/)
  assert.match(swift, /return 0x40000000/)
  assert.doesNotMatch(swift, /SANDBOX_CHECK_NO_REPORT[^=\n]*=\s*0x4000\b/)

  // Both arm64 variadic stack ABI and x86_64 @_silgen_name("sandbox_check") declarations exist.
  assert.match(swift, /#if arch\(arm64\)[\s\S]*@_silgen_name\("sandbox_check"\)[\s\S]*_ x3: Int, _ x4: Int, _ x5: Int, _ x6: Int, _ x7: Int,[\s\S]*#else[\s\S]*@_silgen_name\("sandbox_check"\)/)

  // Queries BOTH file-write-data and file-write-create on canonicalGrant.path, granted.path, and synthetic /.unitflow-ro-probe.
  assert.match(swift, /let probeChild = \(grantBase == "\/" \? "" : grantBase\) \+ "\/.unitflow-ro-probe"/)
  assert.match(swift, /for target in \[canonicalGrant\.path, granted\.path, probeChild\]/)
  assert.match(swift, /for op in \["file-write-data", "file-write-create"\]/)
  assert.match(swift, /let rc = sandboxCheckPath\(op, target\)[\s\S]*if rc == 0 \|\| rc != 1[\s\S]*code: 7/)

  // Retains root access(W_OK) check AND adds bounded non-symlink descendant traversal checking W_OK + sandbox_check.
  assert.match(swift, /if access\(granted\.path, W_OK\) == 0 \|\| access\(canonicalGrant\.path, W_OK\) == 0/)
  assert.match(swift, /while !queue\.isEmpty && visited < 512/)
  assert.match(swift, /if fileType == S_IFLNK \{ continue \}/)
  assert.match(swift, /if access\(childPath, W_OK\) == 0 \|\| sandboxCheckPath\("file-write-data", childPath\) != 1[\s\S]*code: 7/)
  assert.match(swift, /if sandboxCheckPath\("file-write-create", subProbe\) != 1[\s\S]*code: 7/)

  // Balanced braces check.
  assert.equal((swift.match(/\{/g) || []).length, (swift.match(/\}/g) || []).length)
})

test('[Pre-R6 #2B / Pi R2 #10] probeConfinement rejects 0555 root + writable descendant under broken read-only sandbox without mutating user file, while genuine read-only passes', linux, async t => {
  const fx = tempFixture(t, 'dsh-pre-r6-ro-0555-')

  // 2B-1) 0555 root + existing 0644 writable file (no writable subdirs).
  {
    const ws = path.join(fx.base, 'ro-root-writable-file')
    fs.mkdirSync(ws, { mode: 0o755 })
    const userFile = path.join(ws, 'notes.txt')
    const originalBody = 'PRECIOUS_USER_NOTES_DO_NOT_TRUNCATE\n'
    fs.writeFileSync(userFile, originalBody, { mode: 0o644 })
    fx.chmod(ws, 0o555, 0o755)

    // Broken read-only sandbox (grants workspace-write) MUST be rejected with exit 5 in BOTH controlInWorkspace modes!
    for (const controlInWorkspace of [true, false]) {
      await assert.rejects(
        probeConfinement(
          { ...fx.policy, workspace: ws, mode: 'read-only' },
          (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv),
          { controlInWorkspace },
        ),
        /canary exit 5 \(unexpected workspace write access\)/,
      )
      assert.equal(
        fs.readFileSync(userFile, 'utf8'),
        originalBody,
        `probe must NEVER mutate or truncate user file (controlInWorkspace=${controlInWorkspace})`,
      )
    }

    // Genuine read-only Landlock sandbox on the EXACT SAME 0555 root + 0644 file MUST PASS (zero false positives)!
    for (const controlInWorkspace of [true, false]) {
      await probeConfinement(
        { ...fx.policy, workspace: ws, mode: 'read-only' },
        (challenge, argv) => sandboxLaunch('landlock-seccomp', challenge, argv),
        { controlInWorkspace },
      )
      assert.equal(fs.readFileSync(userFile, 'utf8'), originalBody)
    }
  }

  // 2B-2) 0555 root + 0444 read-only control file + 0644 writable descendant in 0555 subdir.
  {
    const ws = path.join(fx.base, 'ro-root-mixed-descendants')
    const sub = path.join(ws, 'sub')
    fs.mkdirSync(sub, { recursive: true, mode: 0o755 })
    const roControl = path.join(ws, 'a-readonly.txt')
    const rwDescendant = path.join(sub, 'z-writable.txt')
    fs.writeFileSync(roControl, 'READONLY_DOC\n', { mode: 0o444 })
    fs.writeFileSync(rwDescendant, 'WRITABLE_DESCENDANT_BODY\n', { mode: 0o644 })
    fx.chmod(roControl, 0o444, 0o644)
    fx.chmod(sub, 0o555, 0o755)
    fx.chmod(ws, 0o555, 0o755)

    await assert.rejects(
      probeConfinement(
        { ...fx.policy, workspace: ws, mode: 'read-only' },
        (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv),
        { controlInWorkspace: true },
      ),
      /canary exit 5 \(unexpected workspace write access\)/,
    )
    assert.equal(fs.readFileSync(rwDescendant, 'utf8'), 'WRITABLE_DESCENDANT_BODY\n')

    await probeConfinement(
      { ...fx.policy, workspace: ws, mode: 'read-only' },
      (challenge, argv) => sandboxLaunch('landlock-seccomp', challenge, argv),
      { controlInWorkspace: true },
    )
    assert.equal(fs.readFileSync(rwDescendant, 'utf8'), 'WRITABLE_DESCENDANT_BODY\n')
  }

  // 2B-3) 0555 root + empty 0755 writable subdirectory (no existing files).
  {
    const ws = path.join(fx.base, 'ro-root-writable-subdir')
    const writableSub = path.join(ws, 'writable-sub')
    fs.mkdirSync(writableSub, { recursive: true, mode: 0o755 })
    fx.chmod(ws, 0o555, 0o755)

    await assert.rejects(
      probeConfinement(
        { ...fx.policy, workspace: ws, mode: 'read-only' },
        (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv),
        { controlInWorkspace: true },
      ),
      /canary exit 5 \(unexpected workspace write access\)/,
    )
    assert.deepEqual(fs.readdirSync(writableSub), [], 'probe must clean up childFile created by broken sandbox in writable subdir')

    await probeConfinement(
      { ...fx.policy, workspace: ws, mode: 'read-only' },
      (challenge, argv) => sandboxLaunch('landlock-seccomp', challenge, argv),
      { controlInWorkspace: true },
    )
    assert.deepEqual(fs.readdirSync(writableSub), [])
  }

  // 2B-4) Verify Windows read-only probe script checks CanOpenWrite (non-mutating FileMode.Open + FileAccess.Write).
  {
    const ws = path.join(fx.base, 'win-script-check')
    fs.mkdirSync(ws, { mode: 0o755 })
    fs.writeFileSync(path.join(ws, 'doc.txt'), 'WIN_USER_DOC', { mode: 0o644 })
    let capturedScript = null
    await assert.rejects(
      probeConfinement(
        { ...fx.policy, platform: 'win32', workspace: ws, mode: 'read-only' },
        (_challenge, argv) => {
          capturedScript = Buffer.from(argv[argv.length - 1], 'base64').toString('utf16le')
          throw Error('stop-after-capture')
        },
        { controlInWorkspace: true },
      ),
      /stop-after-capture/,
    )
    assert.ok(capturedScript)
    assert.match(capturedScript, /function CanOpenWrite\(\$f\)/)
    assert.match(capturedScript, /\[IO\.FileMode\]::Open,\[IO\.FileAccess\]::Write,\[IO\.FileShare\]::ReadWrite/)
    assert.match(capturedScript, /'readonly-file' -and \(CanOpenWrite \$p\[4\]\)\) \{exit 5\}/)
    assert.match(capturedScript, /\$p\[6\] -and \(CanOpenWrite \$p\[6\]\)\) \{exit 5\}/)
  }
})

// ---------------------------------------------------------------------------
// 3. [OpenCode R3 #7 & #17, DSH R6 #21] MXC <= 32,766 UTF-16 limit & outer-payload cleanup
// ---------------------------------------------------------------------------
test('[Pre-R6 #3 / OpenCode R3 #7 & #17] MXC enforces 32,766 UTF-16 inner limit and leaves zero outer-payload-*.json files on failure or missing SDK', async t => {
  const fx = tempFixture(t, 'dsh-pre-r6-mxc-')
  const exclusions = Array.from({ length: 45 }, (_, i) => `C:\\private\\seg-${String(i).padStart(2, '0')}\\vault`)
  const mxcPolicy = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: fx.workspace,
    probeRoot: fx.state,
    directories: exclusions,
    declaredDirectories: exclusions,
    absentDirectories: [],
    locations: ['C:\\keys\\token'],
    privateFiles: ['C:\\keys\\token'],
    readPaths: ['C:\\runtime'],
    excluded: ['SECRET_TOKEN'],
  }
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  const listOuterPayloads = () =>
    fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir).filter(n => n.startsWith('outer-payload-')) : []

  assert.equal(MXC_MAX_COMMAND_LINE, 32766)

  // 3A) Legal 31,000-char arg + 45 exclusions fits inner <= 32,766 and outer < 1,024 chars.
  {
    const argv = ['cmd.exe', '/d', '/c', 'echo', 'M'.repeat(31000)]
    const inner = assertMxcCommandLine(argv)
    assert.ok(inner.length <= 32766)
    const vec = sandboxLaunch('mxc-processcontainer', mxcPolicy, argv)
    assert.equal(vec[2], '--payload-file')
    assert.ok(windowsCommandLine(vec).length < 1024, `expected outer < 1024 chars, got ${windowsCommandLine(vec).length}`)
    assert.equal(cleanupStagedOuterPayload(vec), true)
    assert.deepEqual(listOuterPayloads(), [])
  }

  // 3B) Exact 32,766 UTF-16 boundary PASSES; 32,767 UTF-16 boundary (32,768 with NUL) & 35,000-char arg & surrogate pairs REJECT with MXC_COMMAND_TOO_LONG without staging!
  {
    const baseLen = windowsCommandLine(['cmd.exe', '/c', '']).length
    const exactArg = 'A'.repeat(32766 - baseLen)
    const exactArgv = ['cmd.exe', '/c', exactArg]
    assert.equal(windowsCommandLine(exactArgv).length, 32766)
    assert.equal(assertMxcCommandLine(exactArgv).length, 32766)

    const exactVec = sandboxLaunch('mxc-processcontainer', mxcPolicy, exactArgv)
    assert.ok(windowsCommandLine(exactVec).length < 1024)
    cleanupStagedOuterPayload(exactVec)
    assert.deepEqual(listOuterPayloads(), [])

    // 32,767 UTF-16 code units (32,768 including terminating NUL) -> MXC_COMMAND_TOO_LONG, ZERO staged files!
    const overByOneArgv = ['cmd.exe', '/c', exactArg + 'B']
    assert.equal(windowsCommandLine(overByOneArgv).length, 32767)
    assert.throws(
      () => sandboxLaunch('mxc-processcontainer', mxcPolicy, overByOneArgv),
      { code: 'MXC_COMMAND_TOO_LONG' },
    )
    assert.deepEqual(listOuterPayloads(), [], 'must NOT stage outer-payload when inner command exceeds 32,766')

    // 35,000-char arg -> MXC_COMMAND_TOO_LONG, ZERO staged files!
    const huge35k = ['cmd.exe', '/d', '/c', 'echo', 'X'.repeat(35000)]
    assert.throws(
      () => sandboxLaunch('mxc-processcontainer', mxcPolicy, huge35k),
      { code: 'MXC_COMMAND_TOO_LONG' },
    )
    assert.deepEqual(listOuterPayloads(), [])

    // Surrogate-pair UTF-16 check: 16,385 astral code points == 32,770 UTF-16 code units > 32,766!
    const astral = ['cmd.exe', '/c', '😀'.repeat(16385)]
    assert.ok(windowsCommandLine(astral).length > 32766)
    assert.throws(
      () => assertMxcCommandLine(astral),
      { code: 'MXC_COMMAND_TOO_LONG' },
    )
  }

  // 3C) Direct mxc.mjs --payload-file with manually staged 35,000-char payload rejects MXC_COMMAND_TOO_LONG even when SDK is mocked AND unlinks owned payload!
  {
    const spec = windowsLaunchSpec('mxc-processcontainer', mxcPolicy)
    const stagedOversized = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'Z'.repeat(35000)])
    assert.equal(isStagedOuterPayloadPath(stagedOversized), true)
    assert.equal(fs.existsSync(stagedOversized), true)

    const sdk = `export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
      export const run = async () => { throw new Error('SDK run must never be invoked for oversized command') }`
    const sdkUrl = 'data:text/javascript,' + encodeURIComponent(sdk)
    const hook = "import {registerHooks} from 'node:module'; registerHooks({resolve(s,c,next){return s==='@microsoft/mxc-sdk/v1'?{url:" +
      JSON.stringify(sdkUrl) + ",shortCircuit:true}:next(s,c)}})"

    const res = spawnSync(
      process.execPath,
      ['--import', 'data:text/javascript,' + encodeURIComponent(hook), native('mxc.mjs'), '--payload-file', stagedOversized],
      { encoding: 'utf8' },
    )
    assert.equal(res.status, 125)
    assert.match(res.stderr, /MXC_COMMAND_TOO_LONG/)
    assert.doesNotMatch(res.stderr, /SDK run must never be invoked/)
    assert.equal(fs.existsSync(stagedOversized), false, 'mxc.mjs must clean up verified staged payload on MXC_COMMAND_TOO_LONG')
    assert.deepEqual(listOuterPayloads(), [])
  }

  // 3D) Missing optional @microsoft/mxc-sdk/v1 during resolveSandbox probe leaves ZERO outer-payload-*.json files!
  {
    const winResolvePolicy = {
      ...mxcPolicy,
      workspace: fx.workspace,
      directories: [fx.state],
      declaredDirectories: [fx.state],
      locations: [],
      privateFiles: [],
      readPaths: [],
    }
    if (process.platform === 'win32') {
      const resolved = await resolveSandbox(winResolvePolicy)
      try {
        assert.ok(['mxc-processcontainer', 'appcontainer-lpac-job', 'restricted-token-acl-job'].includes(resolved.tier))
      } finally {
        resolved.close?.()
      }
      assert.deepEqual(listOuterPayloads(), [], 'resolveSandbox win32 probe (MXC missing -> LPAC fallback) must leave ZERO outer-payload-*.json files')
    } else {
      await assert.rejects(
        resolveSandbox(winResolvePolicy),
        { code: 'DIRECT_SANDBOX_UNAVAILABLE' },
      )
      assert.deepEqual(listOuterPayloads(), [], 'resolveSandbox failure with missing optional MXC SDK must leave ZERO outer-payload-*.json files')
    }
  }

  // 3E) Parent spawn failure BEFORE helper runs (e.g. missing cwd -> ENOENT in verifyLaunch) STILL cleans up outer-payload-*.json!
  {
    const missingCwdPolicy = {
      ...mxcPolicy,
      workspace: path.join(fx.base, 'nonexistent-workspace-cwd'),
      directories: [fx.state],
      declaredDirectories: [fx.state],
      locations: [],
      privateFiles: [],
      readPaths: [],
    }
    await assert.rejects(
      resolveSandbox(missingCwdPolicy),
      { code: 'DIRECT_SANDBOX_UNAVAILABLE' },
    )
    assert.deepEqual(listOuterPayloads(), [], 'parent spawn ENOENT failure must STILL unlink staged outer-payload-*.json')
  }

  // 3F) cleanupStagedOuterPayload refuses to touch unrelated files or symlinks!
  {
    fs.mkdirSync(cacheDir, { recursive: true })
    const precious = path.join(fx.base, 'keep-precious.json')
    fs.writeFileSync(precious, '{"keep":true}', { mode: 0o600 })
    assert.equal(cleanupStagedOuterPayload([process.execPath, native('mxc.mjs'), '--payload-file', precious]), false)
    assert.equal(fs.existsSync(precious), true)

    if (process.platform !== 'win32') {
      const sym = path.join(cacheDir, 'outer-payload-99999999-2222-4333-8444-555555555555.json')
      fs.symlinkSync(precious, sym)
      assert.equal(cleanupStagedOuterPayload([process.execPath, native('mxc.mjs'), '--payload-file', sym]), false)
      assert.equal(fs.existsSync(precious), true)
      assert.equal(fs.lstatSync(sym).isSymbolicLink(), true)
      fs.unlinkSync(sym)
    }
  }

  // 3G) Verify mxc.mjs keeps dynamic await import('@microsoft/mxc-sdk/v1') AFTER identity-bound cleanup of owned outerPayloadFile (never static import or bare rmSync).
  {
    const src = fs.readFileSync(native('mxc.mjs'), 'utf8')
    assert.doesNotMatch(src, /^\s*import\s+.*['"]@microsoft\/mxc-sdk\/v1['"]/m)
    assert.doesNotMatch(src, /fs\.rmSync\(outerPayloadFile/)
    const idxCleanup = src.indexOf("cleanupStagedPayloadFile(outerPayloadFile, outerPayloadIdentity, { kind: 'outer' })")
    const idxImport = src.indexOf("await import('@microsoft/mxc-sdk/v1')")
    assert.ok(idxCleanup > 0 && idxImport > idxCleanup, 'dynamic MXC SDK import must occur strictly after identity-bound cleanup of owned outerPayloadFile')
  }
})

// ---------------------------------------------------------------------------
// 4. [Pi R2 #26] Concurrent partial pack-line.mjs manifest & checksum serialization
// ---------------------------------------------------------------------------
test('[Pre-R6 #4 / Pi R2 #26] Concurrent partial pack-line.mjs invocations preserve all slots in DSH-COMPATIBILITY.json, SHA256SUMS.json, and tarballs', async t => {
  const fx = tempFixture(t, 'dsh-pre-r6-pack-')
  const outDir = path.join(fx.base, 'dist-lines')

  // 4A) Run TWO concurrent partial `pack-line.mjs --slots ...` child processes targeting the SAME outDir!
  const childA = spawn(process.execPath, [packScript, '--slots', '0,1', '--out', outDir, '--json'], {
    cwd: pkgRoot,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const childB = spawn(process.execPath, [packScript, '--slots', '8,9', '--out', outDir, '--json'], {
    cwd: pkgRoot,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const [resA, resB] = await Promise.all([waitChild(childA), waitChild(childB)])
  assert.equal(resA.code, 0, `childA failed: ${resA.stderr}`)
  assert.equal(resB.code, 0, `childB failed: ${resB.stderr}`)

  const sumsPath = path.join(outDir, 'SHA256SUMS.json')
  const compatPath = path.join(outDir, 'DSH-COMPATIBILITY.json')
  assert.equal(fs.existsSync(sumsPath), true)
  assert.equal(fs.existsSync(compatPath), true)

  const sums = JSON.parse(fs.readFileSync(sumsPath, 'utf8'))
  const compat = JSON.parse(fs.readFileSync(compatPath, 'utf8'))

  // ALL 4 slots [0, 1, 8, 9] MUST be preserved and sorted in BOTH aggregate manifests!
  assert.deepEqual(sums.packages.map(p => p.slot), [0, 1, 8, 9])
  assert.deepEqual(compat.map(c => c.slot), [0, 1, 8, 9])

  // Verify every tarball exists, matches SHA-256 & SHA-512, and its internal DSH-COMPATIBILITY.json matches aggregate manifest.
  for (const pkgEntry of sums.packages) {
    const tgzPath = path.join(outDir, pkgEntry.tarball)
    assert.equal(fs.existsSync(tgzPath), true, `tarball missing: ${pkgEntry.tarball}`)
    const bytes = fs.readFileSync(tgzPath)
    assert.equal(bytes.length, pkgEntry.bytes)
    assert.equal(createHash('sha256').update(bytes).digest('hex'), pkgEntry.sha256)
    assert.equal(createHash('sha512').update(bytes).digest('hex'), pkgEntry.sha512)

    const embeddedCompat = JSON.parse(execFileSync('tar', ['-xzOf', tgzPath, 'package/DSH-COMPATIBILITY.json'], { encoding: 'utf8' }))
    const aggregateRow = compat.find(c => c.slot === pkgEntry.slot)
    assert.deepEqual(aggregateRow, embeddedCompat)
  }

  // No lingering temp files or active lease owner sentinel in outDir.
  const leftover = fs.readdirSync(outDir).filter(n => n.endsWith('.tmp') || n.endsWith('.owner'))
  assert.deepEqual(leftover, [])

  // 4B) Contended lease retry/backoff: helper child holds .pack-manifest.lock briefly, then releases -> packLines retries & merges slot 5 cleanly!
  {
    const lockPath = path.join(outDir, '.pack-manifest.lock')
    const holder = spawn(process.execPath, [
      '--input-type=module',
      '-e',
      [
        `import { acquireFileLease } from ${JSON.stringify(new URL('../platform/lease.mjs', import.meta.url).href)};`,
        'const lease = acquireFileLease(process.argv[1]);',
        'process.stdout.write("LOCKED\\n");',
        'setTimeout(() => { lease.release(); process.exit(0); }, 180);',
      ].join('\n'),
      lockPath,
    ], { stdio: ['ignore', 'pipe', 'pipe'] })

    await new Promise((resolve, reject) => {
      let buf = ''
      holder.stdout.on('data', chunk => {
        buf += chunk
        if (buf.includes('LOCKED')) resolve()
      })
      holder.once('error', reject)
      holder.once('exit', code => { if (!buf.includes('LOCKED')) reject(Error('holder exited early: ' + code)) })
    })

    const mergedReport = packLines({ slots: [5], outDir, skipClientBuild: true, lockTimeoutMs: 5000 })
    const holderRes = await waitChild(holder)
    assert.equal(holderRes.code, 0, holderRes.stderr)
    assert.equal(mergedReport.ok, true)
    assert.equal(mergedReport.count, 1)

    const sumsAfter = JSON.parse(fs.readFileSync(sumsPath, 'utf8'))
    const compatAfter = JSON.parse(fs.readFileSync(compatPath, 'utf8'))
    assert.deepEqual(sumsAfter.packages.map(p => p.slot), [0, 1, 5, 8, 9])
    assert.deepEqual(compatAfter.map(c => c.slot), [0, 1, 5, 8, 9])
  }

  // 4C) Bounded timeout when .pack-manifest.lock remains held -> fails cleanly with PACK_MANIFEST_BUSY without corrupting manifests!
  {
    const lockPath = path.join(outDir, '.pack-manifest.lock')
    const beforeSums = fs.readFileSync(sumsPath, 'utf8')
    const beforeCompat = fs.readFileSync(compatPath, 'utf8')
    const lease = acquireFileLease(lockPath)
    try {
      assert.throws(
        () => publishPackArtifacts(outDir, {
          packageName: 'dsh-unitflow',
          updateRound: 0,
          stagedItems: [],
          lockTimeoutMs: 60,
        }),
        { code: 'PACK_MANIFEST_BUSY' },
      )
    } finally {
      lease.release()
    }
    assert.equal(fs.readFileSync(sumsPath, 'utf8'), beforeSums)
    assert.equal(fs.readFileSync(compatPath, 'utf8'), beforeCompat)
  }
})
