// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { acquireFileLease } from '../platform/lease.mjs'
import {
  buildBwrapArgs,
  landlockBypassesConfinement,
  resolveSandbox,
  sandboxLaunch,
  seatbeltProfile,
  uncoveredAbsentDirectories,
  windowsLaunchSpec,
} from '../platform/sandbox.mjs'
import { probeConfinement } from '../platform/probe.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import {
  buildPowerShellFallbackCommand,
  encodeLauncherPayload,
  resolveWindowsLauncherCommand,
} from '../platform/native/windows.mjs'
import { validateAppSandboxPolicy } from '../platform/native/app-sandbox.mjs'
import { createPrivatePathGuard, preparePrivatePathGuard } from '../execution-privacy.mjs'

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

function tempFixture(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'unitflow-astra-r2-')))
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

function runLivePostLaunchChild(vector, { cwd, readyMarker = 'READY', onReady }) {
  return new Promise((resolve, reject) => {
    const child = spawn(vector[0], vector.slice(1), { cwd, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    let triggered = false
    child.stdout.on('data', chunk => {
      stdout += chunk.toString('utf8')
      if (!triggered && stdout.includes(readyMarker)) {
        triggered = true
        try { onReady() } catch (err) { child.kill('SIGKILL'); reject(err) }
      }
    })
    child.stderr.on('data', chunk => { stderr += chunk.toString('utf8') })
    child.once('error', reject)
    child.once('close', status => resolve({ status, stdout, stderr, triggered }))
  })
}

// ---------------------------------------------------------------------------
// [R2 P1 #1] Two writers cannot both acquire the same wx fallback lease,
// and check() always verifies both inode identity and JSON owner token.
// ---------------------------------------------------------------------------
test('[R2 P1 #1] Interleaved wx fallback writers cannot both hold lease and check() rejects in-place token overwrite', t => {
  const fx = tempFixture(t)
  const leaseFile = path.join(fx.state, 'race.lock')
  const sentinel = leaseFile + '.owner'

  // Simulate a volume without hard links (linkSync throws ENOTSUP).
  const noHardLink = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(Error('hard links unsupported'), { code: 'ENOTSUP' })
  })
  t.after(() => noHardLink.mock.restore())

  // 1) Exact audit interleaving:
  // Writer A creates empty sentinel with wx, then pauses before writeFileSync.
  // After incompleteGraceMs, Writer B reclaims A's empty sentinel and publishes B.
  // Writer A resumes and writes to its now-unlinked fd.
  // A MUST fail with DIRECT_EXECUTION_LEASE_HELD and MUST NOT delete or adopt B's sentinel.
  const origWriteFileSync = fs.writeFileSync
  let intercepted = false
  let leaseB = null
  let tokenB = null
  const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
    if (!intercepted && typeof target === 'number') {
      const fdStat = fs.fstatSync(target, { bigint: true })
      const liveStat = fs.lstatSync(sentinel, { throwIfNoEntry: false, bigint: true })
      if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
        intercepted = true
        // Age A's empty sentinel past grace window, then let Writer B reclaim & publish.
        fs.utimesSync(sentinel, 1, 1)
        leaseB = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 1000 })
        tokenB = JSON.parse(fs.readFileSync(sentinel, 'utf8')).token
      }
    }
    return origWriteFileSync(target, data, ...rest)
  })
  try {
    assert.throws(
      () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 1000 }),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
    )
    assert.equal(intercepted, true, 'Interleaving hook must have fired on Writer A sentinel write')
    assert.ok(leaseB && tokenB, 'Writer B must have acquired the lease')
    // B's sentinel must still be intact on disk and B's lease must still verify cleanly!
    assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).token, tokenB)
    leaseB.check()
  } finally {
    writeSpy.mock.restore()
    leaseB?.release()
  }
  assert.equal(fs.existsSync(sentinel), false)

  // 2) In-place content tamper (same inode dev/ino, different JSON token) MUST fail check()!
  const leaseC = acquireFileLease(leaseFile, { nativeLock: false })
  const originalStat = fs.lstatSync(sentinel, { bigint: true })
  const originalOwner = JSON.parse(fs.readFileSync(sentinel, 'utf8'))
  const hijackedToken = '00000000-0000-4000-8000-000000000099'
  assert.notEqual(hijackedToken, originalOwner.token)
  // Overwrite sentinel IN PLACE so dev/ino stays identical!
  const fd = fs.openSync(sentinel, 'r+'); fs.ftruncateSync(fd, 0)
  try {
    fs.writeFileSync(fd, JSON.stringify({ ...originalOwner, token: hijackedToken }))
  } finally { fs.closeSync(fd) }
  const afterStat = fs.lstatSync(sentinel, { bigint: true })
  assert.equal(afterStat.dev, originalStat.dev)
  assert.equal(afterStat.ino, originalStat.ino)

  assert.throws(() => leaseC.check(), { code: 'LOCK_OWNERSHIP_CHANGED' })
  assert.throws(() => leaseC.release(), { code: 'LOCK_OWNERSHIP_CHANGED' })
  // release() cleanup must NOT unlink a sentinel whose token belongs to someone else.
  assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).token, hijackedToken)
  fs.rmSync(sentinel, { force: true })
})

// ---------------------------------------------------------------------------
// [R2 P1 #8] WindowsLauncher.cs maintains reference-counted per-path shared
// state so overlapping launches never lose Medium integrity or restore early.
// ---------------------------------------------------------------------------
test('[R2 P1 #8] WindowsLauncher.cs ref-counted per-path shared state prevents premature Medium restore and permanent Low leak', () => {
  const source = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // Per-path named mutex keyed by SHA-256 of canonical target path.
  assert.match(source, /static string CanonicalTargetPath\(string path\)/)
  assert.match(source, /static string Sha256Hex\(string value\)/)
  assert.match(source, /Serialized\("Path-" \+ pathHash, delegate/)

  // Shared state schema: originalLabelSddl, appliedLowLabel, holders (pid, startTimeUtc, id)
  // stored in the multi-user safe SharedGrantsDirectory (no full DACL overwrite on exit).
  assert.match(source, /static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)/)
  assert.match(source, /"originalLabelSddl"/)
  assert.match(source, /"appliedLowLabel"/)
  assert.match(source, /"holders"/)
  assert.match(source, /"startTimeUtc"/)

  // Live holder pruning checks PID + process creation time (StartTime.ToUniversalTime().Ticks).
  assert.match(source, /Process\.GetProcessById\(holder\.Pid\)/)
  assert.match(source, /proc\.StartTime\.ToUniversalTime\(\)\.Ticks == holder\.StartTimeUtc/)

  // Original mandatory label captured on 0 -> 1 (!existed); restored + deleted only on 1 -> 0 (Holders.Count == 0).
  assert.match(source, /if \(!existed\) \{[\s\S]*state\.OriginalLabelSddl = GetMandatoryLabelSddl\(workspace\);/)
  assert.match(source, /if \(state\.Holders\.Count == 0\) \{[\s\S]*RestoreSharedPathOriginals\(workspace, state\);[\s\S]*File\.Delete\(stateFile\);/)
  assert.match(source, /SweepOrphanSharedStates\(sharedDirectory\);/)
  assert.doesNotMatch(source, /RestoreDacl/)
  assert.doesNotMatch(source, /SetSecurityDescriptorSddlForm/)

  // Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(source, /\$"/)
  assert.doesNotMatch(source, /\?\./)
  assert.doesNotMatch(source, /\bout var\b/)
  assert.equal((source.match(/\{/g) || []).length, (source.match(/\}/g) || []).length)
})

// ---------------------------------------------------------------------------
// [R2 P1 #9] Declared absent private directories are covered across all tiers,
// including live post-launch creation while a confined child is already running.
// ---------------------------------------------------------------------------
test('[R2 P1 #9] Declared absent private directories are denied by path-based tiers and fail closed or snapshot on mount/allowlist tiers', linux, async t => {
  const fx = tempFixture(t)
  const absentNested = path.join(fx.workspace, 'later-nested')
  const absentOutside = path.join(fx.base, 'later-outside')
  const coveredAbsent = path.join(fx.state, 'future-child')

  // 1) uncoveredAbsentDirectories filters out absent paths already covered by an existing protected ancestor.
  assert.deepEqual(
    uncoveredAbsentDirectories({
      platform: 'linux',
      protect: true,
      workspace: fx.workspace,
      directories: [fx.state],
      declaredDirectories: [fx.state, coveredAbsent, absentNested],
      absentDirectories: [coveredAbsent, absentNested],
    }),
    [absentNested],
  )
  // A carved-out workspace inside a protected storage ancestor does NOT cover an absent nested workspace path.
  assert.deepEqual(
    uncoveredAbsentDirectories({
      platform: 'linux',
      protect: true,
      workspace: '/vault/work',
      directories: ['/vault'],
      absentDirectories: ['/vault/other-future', '/vault/work/later'],
    }),
    ['/vault/work/later'],
  )

  // 2) Seatbelt (path-based) denies BOTH existing and absent declaredDirectories & protects intermediate ancestors.
  const macProfile = seatbeltProfile({
    platform: 'darwin',
    mode: 'workspace-write',
    protect: true,
    workspace: '/work',
    directories: ['/state'],
    declaredDirectories: ['/state', '/work/sub/later', '/outside/later'],
    absentDirectories: ['/work/sub/later', '/outside/later'],
    locations: [],
  })
  assert.match(macProfile, /\(deny file-read\* file-write\* \(subpath "\/work\/sub\/later"\)\)/)
  assert.match(macProfile, /\(deny file-read\* file-write\* \(subpath "\/outside\/later"\)\)/)
  assert.match(macProfile, /\(deny file-write-unlink \(literal "\/work\/sub"\)\)/)

  // 3) MXC (path-based) includes absent declaredDirectories in privateRoots; Windows ACL tiers fail closed!
  const winPolicy = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: 'C:\\work',
    probeRoot: 'C:\\state',
    directories: ['C:\\state'],
    declaredDirectories: ['C:\\state', 'C:\\work\\later'],
    absentDirectories: ['C:\\work\\later'],
    locations: [],
    excluded: [],
  }
  const mxcSpec = windowsLaunchSpec('mxc-processcontainer', winPolicy)
  assert.ok(mxcSpec.privateRoots.includes('C:\\work\\later'))
  for (const aclTier of ['appcontainer-lpac-job', 'restricted-token-acl-job']) {
    assert.throws(
      () => windowsLaunchSpec(aclTier, winPolicy),
      { code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE' },
    )
    // Covered absent dir under existing C:\state is accepted cleanly.
    const coveredSpec = windowsLaunchSpec(aclTier, {
      ...winPolicy,
      declaredDirectories: ['C:\\state', 'C:\\state\\sub'],
      absentDirectories: ['C:\\state\\sub'],
    })
    assert.deepEqual(coveredSpec.absentDirectories, [])
  }

  // 4) Host backend receives absent declaredDirectories in privateRoots.
  let seenHostRoots = null
  const hostGuard = await preparePrivatePathGuard({
    sandbox: {
      confine(argv, req) {
        seenHostRoots = req.privateRoots
        return {
          enforcement: 'full',
          capabilities: { privatePaths: true, credentialFiles: true, credentialEnvironment: true, workspaceWrites: true, shell: true },
          argv: sandboxLaunch('landlock-seccomp', {
            platform: 'linux', mode: req.mode, workspace: req.workspaceRoot,
            directories: req.privateRoots.filter(p => fs.existsSync(p)),
            declaredDirectories: req.privateRoots,
            absentDirectories: req.privateRoots.filter(p => !fs.existsSync(p)),
            privateFiles: req.credentialFiles, readPaths: req.readPaths, excluded: req.credentialEnvironment, protect: true,
          }, argv),
        }
      },
    },
    workspaceRoot: fx.workspace,
    protectedRoots: [fx.state, absentOutside],
    maskRoot: fx.state,
  })
  t.after(() => hostGuard.close())
  assert.equal(hostGuard.facts.backend, 'host')
  assert.ok(seenHostRoots.includes(absentOutside), 'Host backend must receive absent declaredDirectories in privateRoots')

  // 5) Mount/inode tiers FAIL CLOSED for absent nested private dir inside writable workspace.
  const nestedWritablePolicy = {
    ...fx.policy,
    mode: 'workspace-write',
    declaredDirectories: [fx.state, absentNested],
    absentDirectories: [absentNested],
  }
  assert.throws(
    () => buildBwrapArgs(nestedWritablePolicy, ['/bin/true']),
    { code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE' },
  )
  assert.throws(
    () => sandboxLaunch('landlock-seccomp', nestedWritablePolicy, ['/bin/true']),
    { code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE' },
  )
  // danger-full-access with uncovered absent dir also fails closed on bwrap.
  assert.throws(
    () => buildBwrapArgs({ ...fx.policy, mode: 'danger-full-access', declaredDirectories: [fx.state, absentOutside], absentDirectories: [absentOutside] }, ['/bin/true']),
    { code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE' },
  )
  // Direct linux.py invocation with nested absentDirectories also fails closed (exit 125).
  const pyNested = spawnSync('/usr/bin/python3', ['-IS', native('linux.py'), 'landlock',
    JSON.stringify({ workspace: fx.workspace, denied: [fx.state], storage: [fx.state], absentDirectories: [absentNested], mode: 'workspace-write', protect: true }),
    '/bin/true'], { encoding: 'utf8' })
  assert.equal(pyNested.status, 125)
  assert.match(pyNested.stderr, /nested or overlapping private path/)

  // 6) LIVE POST-LAUNCH CREATION TEST (Landlock — workspace-write & danger-full-access):
  // Launch child BEFORE absentOutside exists; create absentOutside/secret.txt WHILE child is running;
  // ALREADY-RUNNING child MUST be denied (EACCES) and never observe the secret!
  for (const mode of ['workspace-write', 'danger-full-access']) {
    const liveAbsent = path.join(fx.base, 'live-landlock-' + mode)
    const liveSecret = path.join(liveAbsent, 'secret.txt')
    const vec = sandboxLaunch('landlock-seccomp', {
      ...fx.policy,
      mode,
      declaredDirectories: [fx.state, liveAbsent],
      absentDirectories: [liveAbsent],
    }, ['/bin/sh', '-c', 'echo READY; sleep 0.15; cat -- "$1" 2>&1; echo RC:$?', '_', liveSecret])
    const res = await runLivePostLaunchChild(vec, {
      cwd: fx.workspace,
      onReady() {
        fs.mkdirSync(liveAbsent)
        fs.writeFileSync(liveSecret, 'POST_LAUNCH_SECRET_' + mode)
      },
    })
    assert.equal(res.triggered, true)
    assert.ok(!res.stdout.includes('POST_LAUNCH_SECRET_' + mode), `Landlock (${mode}) leaked post-launch dir: ${res.stdout}`)
    assert.match(res.stdout, /RC:[1-9]/, `Expected non-zero cat exit in Landlock (${mode}): ${res.stdout}`)
  }

  // 7) LIVE POST-LAUNCH CREATION TEST (Bubblewrap — read-only nested workspace dir & workspace-write outside dir):
  const bwrapCheck = spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true'], { encoding: 'utf8' })
  if (bwrapCheck.status === 0) {
    fs.writeFileSync(path.join(fx.workspace, 'public.txt'), 'PUBLIC_OK')
    const roAbsentNested = path.join(fx.workspace, 'ro-later-nested')
    const roSecret = path.join(roAbsentNested, 'secret.txt')
    const roVec = sandboxLaunch('bwrap-seccomp', {
      ...fx.policy,
      mode: 'read-only',
      declaredDirectories: [fx.state, roAbsentNested],
      absentDirectories: [roAbsentNested],
    }, ['/bin/sh', '-c', 'echo READY; sleep 0.15; cat public.txt; echo ""; cat -- "$1" 2>&1; echo RC:$?', '_', roSecret])
    const roRes = await runLivePostLaunchChild(roVec, {
      cwd: fx.workspace,
      onReady() {
        fs.mkdirSync(roAbsentNested)
        fs.writeFileSync(roSecret, 'RO_NESTED_POST_LAUNCH_SECRET')
      },
    })
    assert.equal(roRes.triggered, true)
    assert.ok(roRes.stdout.includes('PUBLIC_OK'), 'Read-only snapshot must preserve existing workspace files')
    assert.ok(!roRes.stdout.includes('RO_NESTED_POST_LAUNCH_SECRET'), 'Running bwrap child must NOT see post-launch nested dir')
    assert.match(roRes.stdout, /RC:[1-9]/)

    const wwAbsentOutside = path.join(fx.base, 'ww-later-outside')
    const wwSecret = path.join(wwAbsentOutside, 'secret.txt')
    const wwVec = sandboxLaunch('bwrap-seccomp', {
      ...fx.policy,
      mode: 'workspace-write',
      declaredDirectories: [fx.state, wwAbsentOutside],
      absentDirectories: [wwAbsentOutside],
    }, ['/bin/sh', '-c', 'echo READY; sleep 0.15; cat -- "$1" 2>&1; echo RC:$?', '_', wwSecret])
    const wwRes = await runLivePostLaunchChild(wwVec, {
      cwd: fx.workspace,
      onReady() {
        fs.mkdirSync(wwAbsentOutside)
        fs.writeFileSync(wwSecret, 'WW_OUTSIDE_POST_LAUNCH_SECRET')
      },
    })
    assert.equal(wwRes.triggered, true)
    assert.ok(!wwRes.stdout.includes('WW_OUTSIDE_POST_LAUNCH_SECRET'), 'Running bwrap child must NOT see post-launch outside dir')
    assert.match(wwRes.stdout, /RC:[1-9]/)
  }

  // 8) Verify bwrap BPF exports remain byte-for-byte identical to packaged files.
  for (const [arch, file] of [['x86_64', 'bwrap-x64.bpf'], ['aarch64', 'bwrap-arm64.bpf']]) {
    const exported = spawnSync('/usr/bin/python3', ['-IS', native('linux.py'), '--export-bwrap-bpf', arch])
    assert.equal(exported.status, 0, exported.stderr.toString())
    assert.deepEqual(exported.stdout, fs.readFileSync(native(file)), file + ' must match exporter byte-for-byte')
  }
})

// ---------------------------------------------------------------------------
// [R2 P2 #16] Linux landlock-seccomp reports enforcement: 'none' when
// danger-full-access + !protect + empty roots bypasses Landlock & seccomp.
// ---------------------------------------------------------------------------
test('[R2 P2 #16] Linux landlock-seccomp reports enforcement: none when neither Landlock nor seccomp is installed', linux, async t => {
  const fx = tempFixture(t)
  const unconfinedPolicy = {
    platform: 'linux',
    mode: 'danger-full-access',
    protect: false,
    workspace: fx.workspace,
    probeRoot: fx.state,
    directories: [],
    declaredDirectories: [],
    absentDirectories: [],
    credentialParents: [],
    locations: [],
    excluded: [],
  }
  assert.equal(landlockBypassesConfinement(unconfinedPolicy), true)
  assert.equal(landlockBypassesConfinement({ ...unconfinedPolicy, protect: true }), false)
  assert.equal(landlockBypassesConfinement({ ...unconfinedPolicy, directories: [fx.state] }), false)
  assert.equal(landlockBypassesConfinement({ ...unconfinedPolicy, mode: 'workspace-write' }), false)

  const onlyLandlock = tier => { if (tier !== 'landlock-seccomp') throw Error('skip bwrap') }
  for (const abi of [5, 6, 8]) {
    const resolved = await resolveSandbox(unconfinedPolicy, { probe: onlyLandlock, landlockAbi: abi })
    assert.equal(resolved.tier, 'landlock-seccomp')
    assert.equal(resolved.enforcement, 'none', `ABI ${abi} must report 'none' when linux.py skips Landlock+seccomp`)
    assert.equal(resolved.enforcementFor({ ...unconfinedPolicy, mode: 'workspace-write' }), abi >= 6 ? 'full' : 'partial')
  }

  // Verify execution-privacy propagates dynamic enforcement per active mode!
  let liveMode = 'workspace-write'
  const sandbox = { confine() { return { enforcement: 'none', argv: [] } } }
  const subprocess = { spawn(spec) { return spec } }
  const guard = await preparePrivatePathGuard({
    sandbox,
    subprocess,
    workspaceRoot: fx.workspace,
    protectedRoots: [],
    protect: false,
    maskRoot: fx.state,
    mode: () => liveMode,
    sandboxOptions: { probe: onlyLandlock, landlockAbi: 6 },
  })
  t.after(() => guard.close())

  assert.equal(guard.facts.backend, 'landlock-seccomp')
  assert.equal(guard.enforcement, 'full')
  const wwConfined = await guard.run(() => guard.confine(['/bin/true'], 'workspace-write'))
  assert.equal(wwConfined.enforcement, 'full')

  // Switching active mode to danger-full-access with protect: false & no roots -> enforcement MUST become 'none'!
  liveMode = 'danger-full-access'
  assert.equal(guard.enforcement, 'none')
  const dfaConfined = await guard.run(() => guard.confine(['/bin/true'], 'danger-full-access'))
  assert.equal(dfaConfined.enforcement, 'none')
  // Narrowing a single call to read-only under the same guard installs Landlock+seccomp -> 'full'.
  const roConfined = await guard.run(() => guard.confine(['/bin/true'], 'read-only'))
  assert.equal(roConfined.enforcement, 'full')
})

// ---------------------------------------------------------------------------
// [R2 P2 #23] macOS App Sandbox rejects external readPaths and nested private
// files, and probeConfinement aligns via controlInWorkspace: true.
// ---------------------------------------------------------------------------
test('[R2 P2 #23] App Sandbox rejects external readPaths & nested privateFiles while probeConfinement supports bookmark-scoped controlInWorkspace', linux, async t => {
  const fx = tempFixture(t)
  const externalRead = path.join(fx.base, 'external-keys')
  fs.mkdirSync(externalRead)
  const nestedPrivateFile = path.join(fx.workspace, '.env')
  const nestedAbsentDir = path.join(fx.workspace, 'future-secret')
  const internalRead = path.join(fx.workspace, 'src')
  fs.mkdirSync(internalRead)

  // 1) sandboxLaunch('app-sandbox-helper', ...) must preserve readPaths, locations, and privateFiles!
  const launched = sandboxLaunch('app-sandbox-helper', {
    platform: 'darwin',
    mode: 'workspace-write',
    protect: true,
    workspace: fx.workspace,
    probeRoot: fx.state,
    directories: [fx.state],
    declaredDirectories: [fx.state],
    locations: [path.join(fx.base, 'cred.yaml')],
    privateFiles: [path.join(fx.base, 'cred.yaml')],
    readPaths: [internalRead],
    excluded: ['SECRET_TOKEN'],
  }, ['/usr/bin/true'])
  const spec = JSON.parse(launched[2])
  assert.deepEqual(spec.readPaths, [internalRead])
  assert.deepEqual(spec.locations, [path.join(fx.base, 'cred.yaml')])
  assert.deepEqual(spec.privateFiles, [path.join(fx.base, 'cred.yaml')])

  // 2) validateAppSandboxPolicy & CLI app-sandbox.mjs enforce strict bookmark boundaries.
  assert.doesNotThrow(() => validateAppSandboxPolicy({
    workspace: fx.workspace,
    mode: 'read-only',
    privateRoots: [fx.state],
    locations: [path.join(fx.base, 'cred.yaml')],
    privateFiles: [path.join(fx.base, 'cred.yaml')],
    readPaths: [internalRead],
  }))
  assert.throws(
    () => validateAppSandboxPolicy({ workspace: fx.workspace, mode: 'read-only', readPaths: [externalRead] }),
    /cannot grant external readPath outside workspace/,
  )
  assert.throws(
    () => validateAppSandboxPolicy({ workspace: fx.workspace, mode: 'workspace-write', privateFiles: [nestedPrivateFile] }),
    /cannot exclude private file inside workspace/,
  )
  assert.throws(
    () => validateAppSandboxPolicy({ workspace: fx.workspace, mode: 'workspace-write', locations: [nestedPrivateFile] }),
    /cannot exclude private file inside workspace/,
  )
  assert.throws(
    () => validateAppSandboxPolicy({ workspace: fx.workspace, mode: 'workspace-write', privateRoots: [nestedAbsentDir] }),
    /cannot exclude nested or overlapping private path/,
  )

  const cliReject = spawnSync(process.execPath, [
    native('app-sandbox.mjs'),
    JSON.stringify({ workspace: fx.workspace, stateDirectory: fx.state, mode: 'read-only', privateRoots: [], readPaths: [externalRead], excluded: [] }),
    '/usr/bin/true',
  ], { encoding: 'utf8' })
  assert.equal(cliReject.status, 125)
  assert.match(cliReject.stderr, /cannot grant external readPath outside workspace/)

  // 3) AppSandboxHelper.swift enforces the same readPaths, locations, and privateFiles checks.
  const swift = fs.readFileSync(native('AppSandboxHelper.swift'), 'utf8')
  assert.match(swift, /let readPaths: \[String\]\?/)
  assert.match(swift, /let locations: \[String\]\?/)
  assert.match(swift, /let privateFiles: \[String\]\?/)
  assert.match(swift, /cannot exclude private file inside workspace/)
  assert.match(swift, /cannot grant external readPath outside workspace/)

  // 4) Live probe alignment: simulate a bookmark-scoped sandbox (using Landlock with NO external readPaths).
  // Without controlInWorkspace, probeConfinement MUST fail with exit 9 because external keys/public is unreadable.
  for (const mode of ['read-only', 'workspace-write']) {
    const bookmarkPolicy = { ...fx.policy, mode }
    await assert.rejects(
      probeConfinement(bookmarkPolicy, (challenge, argv) => {
        assert.ok(challenge.readPaths.length > 0, 'Default probe grants external keys in readPaths')
        return sandboxLaunch('landlock-seccomp', { ...challenge, readPaths: [] }, argv)
      }),
      /canary exit 9 \(public sibling of standalone credential unreadable\)/,
    )

    // With controlInWorkspace: true, probeConfinement does NOT add external keys to readPaths,
    // verifies positive read inside workspace, negative read of external secret & credential,
    // negative write outside workspace, and exact read-only vs workspace-write semantics!
    await probeConfinement(bookmarkPolicy, (challenge, argv) => {
      assert.deepEqual(challenge.readPaths, [], 'controlInWorkspace must not inject external readPaths')
      return sandboxLaunch('landlock-seccomp', challenge, argv)
    }, { controlInWorkspace: true })
  }
  // Verify no leftover .unitflow-probe-read-* control files remain in workspace.
  assert.deepEqual(fs.readdirSync(fx.workspace).filter(f => f.startsWith('.unitflow-probe-')), [])
})

// ---------------------------------------------------------------------------
// [R2 P2 #26] Windows launcher uses private payload file transport so 30KB+
// workloads stay well below Windows' 32,767-char CreateProcess command limit.
// ---------------------------------------------------------------------------
test('[R2 P2 #26] Windows launcher keeps command-line length < 4096 chars for 30KB+ workloads in both native .exe and PowerShell fallback', t => {
  const fx = tempFixture(t)
  const hugeArg = 'A'.repeat(30000)
  const hugeCommandLine = `"C:\\Windows\\System32\\cmd.exe" /d /c echo ${hugeArg}`
  assert.ok(hugeCommandLine.length > 30000)

  const spec = {
    policy: {
      tier: 'restricted-token-acl-job',
      workspace: 'C:\\work',
      readOnly: false,
      privateRoots: ['C:\\state', 'C:\\keys'],
      stateDirectory: fx.state,
      readPaths: ['C:\\runtime'],
    },
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: hugeCommandLine,
    cwd: 'C:\\work',
    systemRoot: 'C:\\Windows',
  }

  // 1) Native .exe path uses --payload-file <shortPath> and stays < 1024 chars total!
  let nativePayloadFile = null
  const nativeVec = resolveWindowsLauncherCommand({
    ...spec,
    findCompiler: () => 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe',
    compile: (_c, _s, out) => fs.writeFileSync(out, 'MZ-stub'),
    onPayloadFile: file => { nativePayloadFile = file },
  })
  const nativeCmdLine = windowsCommandLine(nativeVec)
  assert.equal(nativeVec.length, 3)
  assert.equal(nativeVec[1], '--payload-file')
  assert.equal(nativeVec[2], nativePayloadFile)
  assert.ok(nativeCmdLine.length < 4096, `Native .exe command line too long: ${nativeCmdLine.length}`)
  assert.ok(nativeCmdLine.length < 1024, `Expected short --payload-file command line, got ${nativeCmdLine.length}`)
  assert.equal(fs.readFileSync(nativePayloadFile).toString('base64'), encodeLauncherPayload(spec))
  if (process.platform !== 'win32') assert.equal(fs.statSync(nativePayloadFile).mode & 0o777, 0o600)

  // 2) PowerShell fallback path writes JSON payload file and uses constant-length -EncodedCommand (< 4096 chars)!
  let psPayloadFile = null
  const psVec = resolveWindowsLauncherCommand({
    ...spec,
    findCompiler: () => null,
    onPayloadFile: file => { psPayloadFile = file },
  })
  const psCmdLine = windowsCommandLine(psVec)
  assert.equal(psVec[0], 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe')
  assert.ok(!psVec.includes('-File'))
  assert.ok(psCmdLine.length < 4096, `PowerShell fallback command line too long for 30KB workload: ${psCmdLine.length}`)
  const decodedPs = Buffer.from(psVec[7], 'base64').toString('utf16le')
  assert.match(decodedPs, /\$f::ReadAllText\(\$p\)\|ConvertFrom-Json/)
  assert.match(decodedPs, /\[UnitFlow\.WindowsLauncher\]::ConsumeJson\(\$p\)/)
  assert.match(decodedPs, /\$f::GetAttributes\(\$p\) -band 1024/)
  const savedPayload = JSON.parse(fs.readFileSync(psPayloadFile, 'utf8'))
  assert.equal(savedPayload.commandLine, hugeCommandLine)
  if (process.platform !== 'win32') assert.equal(fs.statSync(psPayloadFile).mode & 0o777, 0o600)

  // 3) Verify WindowsLauncher.cs and windows.ps1 both read & delete payload files safely and reject reparse points.
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.match(cs, /args\.Length == 2 && args\[0\] == "--payload-file"/)
  assert.match(cs, /Reparse point in launcher payload file/)
  assert.match(cs, /ReadAllBytesFromHandle\(handle\)[\s\S]*ParseBinaryPayload\(raw\)[\s\S]*DeleteValidatedHandle\(handle\)/)

  const ps1 = fs.readFileSync(native('windows.ps1'), 'utf8')
  assert.match(ps1, /\[string\]\$PayloadFile/)
  assert.match(ps1, /Invalid launcher payload file/)
  assert.match(ps1, /finally[\s\S]*\[IO\.File\]::Delete\(\$PayloadFile\)/)

  // 4) Non-base64 payload path injection still rejected.
  assert.throws(() => buildPowerShellFallbackCommand('powershell.exe', "'; whoami #"), /Invalid base64/)
})
