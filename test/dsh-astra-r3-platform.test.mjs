// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { acquireFileLease } from '../platform/lease.mjs'
import {
  buildBwrapArgs,
  sandboxLaunch,
  windowsLaunchSpec,
} from '../platform/sandbox.mjs'
import { probeConfinement } from '../platform/probe.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import {
  encodeLauncherPayload,
  readWindowsOuterPayload,
  resolveWindowsLauncherCommand,
  stageWindowsOuterPayload,
} from '../platform/native/windows.mjs'
import {
  resolveBookmarkPath,
  validateAppSandboxPolicy,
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
const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))

function tempFixture(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'unitflow-astra-r3-')))
  const restoreModes = []
  t.after(() => {
    for (const entry of restoreModes.reverse()) {
      try { fs.chmodSync(entry.target, entry.mode) } catch {}
    }
    fs.rmSync(base, { recursive: true, force: true })
  })
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace)
  fs.mkdirSync(state)
  return {
    base,
    workspace,
    state,
    chmod(target, mode, restore = 0o755) {
      fs.chmodSync(target, mode)
      restoreModes.push({ target, mode: restore })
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
      excluded: [],
    },
  }
}

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

// ---------------------------------------------------------------------------
// [R3 P1 #1] wx fallback reaper cannot remove a lease AFTER acquisition
// succeeds; slow publishers exceeding incompleteGraceMs / 2 abort & retry
// safely, and reapers verify inode + size + mtimeNs + ctimeNs before unlink.
// ---------------------------------------------------------------------------
test('[R3 P1 #1] wx fallback prevents post-acquisition reaper unlink, aborts slow publishers, and re-verifies full stat before unlink', t => {
  const fx = tempFixture(t)
  const noHardLink = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(Error('hard links unsupported'), { code: 'ENOTSUP' })
  })
  t.after(() => noHardLink.mock.restore())

  // 1A) Exact R3 race:
  // Owner A opens empty sentinel with wx, then pauses before writeFileSync.
  // Reaper B sees aged empty sentinel, acquires .reap-incomplete-<dev>-<ino>,
  // passes its re-check, and pauses right BEFORE unlink(sentinel).
  // Owner A resumes, writes its metadata & fsyncs.
  // Owner A MUST NOT succeed (must fail closed with DIRECT_EXECUTION_LEASE_HELD
  // without unlinking sentinel or Reaper B's lock), so Reaper B can safely unlink
  // that dead inode and acquire the lease exclusively.
  {
    const leaseFile = path.join(fx.state, 'r3-reaper-race.lock')
    const sentinel = leaseFile + '.owner'
    const origWriteFileSync = fs.writeFileSync
    let reaperPath = null
    let ownerInode = null
    let intercepted = false
    const reaperToken = '00000000-0000-4000-8000-0000000000b1'

    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (!intercepted && typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = fs.lstatSync(sentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
          intercepted = true
          ownerInode = liveStat
          // Age Owner A's empty sentinel and simulate Reaper B holding the
          // per-inode reaper lock right before calling unlinkLease(sentinel).
          fs.utimesSync(sentinel, 1, 1)
          reaperPath = sentinel + '.reap-incomplete-' + liveStat.dev + '-' + liveStat.ino
          origWriteFileSync(reaperPath, JSON.stringify({
            host: os.hostname(),
            pid: process.pid,
            token: reaperToken,
            acquiredAt: Date.now(),
            backend: 'wx',
          }), { mode: 0o600, flag: 'wx' })
        }
      }
      return origWriteFileSync(target, data, ...rest)
    })

    try {
      assert.throws(
        () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 }),
        { code: 'DIRECT_EXECUTION_LEASE_HELD' },
      )
      assert.equal(intercepted, true, 'Interleaving hook must have fired on Owner A sentinel write')
      assert.ok(reaperPath && fs.existsSync(reaperPath), 'Owner A must not disturb active Reaper B lock')
      // While Reaper B still holds its lock, Owner A leaves the inode in place (marked aborted)
      // so it never races Reaper B's pending unlink.
      const stBeforeReaperRelease = fs.lstatSync(sentinel, { bigint: true })
      assert.equal(stBeforeReaperRelease.dev, ownerInode.dev)
      assert.equal(stBeforeReaperRelease.ino, ownerInode.ino)
    } finally {
      writeSpy.mock.restore()
    }

    // Even if Reaper B backs off and ONLY releases its reaper lock (ZERO manual
    // unlink of `sentinel`!), subsequent acquisition immediately succeeds cleanly.
    fs.unlinkSync(reaperPath)
    const leaseB = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 })
    try {
      leaseB.check()
    } finally {
      leaseB.release()
    }
    assert.equal(fs.existsSync(sentinel), false)
  }

  // 1B) Slow publisher taking >= incompleteGraceMs / 2 with NO reaper present
  // MUST abort its first slow inode, retract it cleanly under the per-inode
  // reaper lock, retry, and succeed only when fast (< incompleteGraceMs / 2).
  {
    const leaseFile = path.join(fx.state, 'r3-slow-owner.lock')
    const sentinel = leaseFile + '.owner'
    const origWriteFileSync = fs.writeFileSync
    let sentinelWrites = 0
    const seenInodes = []

    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = fs.lstatSync(sentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
          sentinelWrites++
          seenInodes.push(liveStat.ino)
          if (sentinelWrites === 1) {
            // Exceed incompleteGraceMs / 2 (120 / 2 = 60ms) on first attempt.
            sleepSync(80)
          }
        }
      }
      return origWriteFileSync(target, data, ...rest)
    })

    let lease = null
    try {
      lease = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 120 })
      lease.check()
      assert.equal(sentinelWrites, 2, 'Slow first wx publish must abort and retry cleanly on a fast second attempt')
      assert.equal(seenInodes.length, 2)
      const leftoverReapers = fs.readdirSync(fx.state).filter(n => n.includes('.reap-incomplete-'))
      assert.deepEqual(leftoverReapers, [])
    } finally {
      writeSpy.mock.restore()
      lease?.release()
    }
  }

  // 1C) Reaper post-lock re-check checks inode + size + mtimeNs + ctimeNs:
  // if the empty sentinel changes size/timestamps while reaper is acquiring its
  // reaper lock (even to a live owner OR non-zero partial write), reaper MUST NOT unlink it!
  {
    const leaseFile = path.join(fx.state, 'r3-reaper-recheck.lock')
    const sentinel = leaseFile + '.owner'
    // Seed an aged 0-byte sentinel.
    fs.writeFileSync(sentinel, '', { mode: 0o600 })
    fs.utimesSync(sentinel, 1, 1)
    const initialStat = fs.lstatSync(sentinel, { bigint: true })

    // Intercept when Reaper B publishes its .reap-incomplete-* file, and write
    // live valid owner metadata into `sentinel` IN PLACE right before Reaper B
    // runs its post-lock re-check.
    const liveOwnerToken = '00000000-0000-4000-8000-0000000000a1'
    const origOpenSync = fs.openSync
    let mutatedDuringReap = false
    const openSpy = t.mock.method(fs, 'openSync', (target, ...rest) => {
      const fd = origOpenSync(target, ...rest)
      if (!mutatedDuringReap && typeof target === 'string' && target.includes('.reap-incomplete-')) {
        mutatedDuringReap = true
        // Write a non-empty truncated payload in-place so size & mtimeNs & ctimeNs
        // change even though JSON is still incomplete!
        const sfd = origOpenSync(sentinel, fs.constants.O_RDWR)
        try {
          fs.writeFileSync(sfd, '{"host":"' + os.hostname() + '","pid":' + process.pid + ',"token":"' + liveOwnerToken + '","acquiredAt":' + Date.now() + '}')
        } finally {
          fs.closeSync(sfd)
        }
      }
      return fd
    })

    try {
      assert.throws(
        () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 }),
        { code: 'DIRECT_EXECUTION_LEASE_HELD' },
      )
      assert.equal(mutatedDuringReap, true)
      const afterStat = fs.lstatSync(sentinel, { bigint: true })
      assert.equal(afterStat.dev, initialStat.dev)
      assert.equal(afterStat.ino, initialStat.ino)
      assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).token, liveOwnerToken)
    } finally {
      openSpy.mock.restore()
      fs.rmSync(sentinel, { force: true })
    }
  }

  // 1D) Even if the sentinel is still unparseable (partial/truncated write) when
  // the reaper re-checks after acquiring .reap-incomplete-*, changed size /
  // mtimeNs / ctimeNs MUST prevent unlink!
  {
    const leaseFile = path.join(fx.state, 'r3-reaper-partial-change.lock')
    const sentinel = leaseFile + '.owner'
    fs.writeFileSync(sentinel, '', { mode: 0o600 })
    fs.utimesSync(sentinel, 1, 1)
    const initialStat = fs.lstatSync(sentinel, { bigint: true })
    const origOpenSync = fs.openSync
    let mutatedToPartial = false
    const openSpy = t.mock.method(fs, 'openSync', (target, ...rest) => {
      const fd = origOpenSync(target, ...rest)
      if (!mutatedToPartial && typeof target === 'string' && target.includes('.reap-incomplete-')) {
        mutatedToPartial = true
        const sfd = origOpenSync(sentinel, fs.constants.O_RDWR)
        try {
          fs.writeFileSync(sfd, '{"host":"still-writing"')
        } finally {
          fs.closeSync(sfd)
        }
      }
      return fd
    })
    try {
      assert.throws(
        () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 }),
        { code: 'DIRECT_EXECUTION_LEASE_HELD' },
      )
      assert.equal(mutatedToPartial, true)
      const afterStat = fs.lstatSync(sentinel, { bigint: true })
      assert.equal(afterStat.dev, initialStat.dev)
      assert.equal(afterStat.ino, initialStat.ino)
      assert.equal(fs.readFileSync(sentinel, 'utf8'), '{"host":"still-writing"')
    } finally {
      openSpy.mock.restore()
      fs.rmSync(sentinel, { force: true })
    }
  }
})

// ---------------------------------------------------------------------------
// [R3 P1 #5] & [R3 P1 #6] WindowsLauncher.cs uses one per-user global shared
// grants directory across different workflow state directories, removes ONLY
// invocation-specific ACEs (never RestoreDacl), and restores ONLY the
// Mandatory Integrity Label on 1 -> 0.
// ---------------------------------------------------------------------------
test('[R3 P1 #5 & #6] WindowsLauncher.cs shares holder counts per user across workflows and never overwrites unrelated DACL changes', () => {
  const source = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // [R3 P1 #5 & R4 P2 #13 & R8 #20] Multi-user safe SharedGrantsDirectory (CommonApplicationData\UnitFlow\grants
  // preferred when admin-provisioned, verified per-user UserGrantsDirectory for single-user/non-MIC cases).
  assert.match(source, /static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)/)
  assert.match(source, /static string UserGrantsDirectory\(\)/)
  assert.match(source, /Environment\.GetFolderPath\(Environment\.SpecialFolder\.CommonApplicationData\)/)
  assert.match(source, /Environment\.GetFolderPath\(Environment\.SpecialFolder\.LocalApplicationData\)/)
  assert.match(source, /Path\.Combine\(localAppData, "UnitFlow"\)/)
  assert.match(source, /Path\.Combine\(unitFlowDir, "grants"\)/)
  assert.match(source, /Path\.Combine\(Path\.GetTempPath\(\), "UnitFlow-grants-" \+ userSid\)/)
  assert.match(source, /EnsureDirNotReparse\(dir\);/)

  // Provision routes AcquirePathState, ReleasePathState, Undo, and SweepOrphanSharedStates
  // through sharedDirectory, and per-invocation .acl journals through producer-isolated
  // UserJournalDirectory(userDirectory) (%LOCALAPPDATA%\UnitFlow\grants\<SID>\dsh).
  assert.match(source, /static string UserJournalDirectory\(string userDirectory\)/)
  assert.match(source, /string sharedDirectory = SharedGrantsDirectory\(workspace, setLabel\);/)
  assert.match(source, /string userDirectory = UserGrantsDirectory\(\);/)
  assert.match(source, /string journalDirectory = UserJournalDirectory\(userDirectory\);/)
  assert.match(source, /AcquirePathState\(sharedDirectory, workspace, profile, setLabel(?:, [^)]+)?\)/)
  assert.match(source, /Path\.Combine\(journalDirectory, profile \+ "\.acl"\)/)
  assert.match(source, /Undo\(sharedDirectory,(?: record,)? lease\)/)
  assert.match(source, /SweepOrphanSharedStates\(sharedDirectory\);/)
  assert.match(source, /AddDeniedIfUnderWorkspace\(deniedList, workspace, sharedDirectory\);/)

  // [R3 P1 #6 & R4 P2 #14] Never snapshot or overwrite the full workspace DACL on exit,
  // and never use Directory.SetAccessControl / File.SetAccessControl!
  assert.doesNotMatch(source, /static string GetDaclSddl\(/)
  assert.doesNotMatch(source, /static void RestoreDacl\(/)
  assert.doesNotMatch(source, /SetSecurityDescriptorSddlForm/)
  assert.doesNotMatch(source, /GetSecurityDescriptorSddlForm/)
  assert.doesNotMatch(source, /SetAccessControl/)
  // Legacy "originalDaclSddl" field in pre-upgrade JSON is safely ignored on read, never written.
  assert.doesNotMatch(source, /sb\.Append\("\\"originalDaclSddl\\":/)
  assert.match(source, /else if \(key == "originalDaclSddl"\) ReadString\(\);/)

  // Only invocation-specific ACEs are added/removed via native Win32 SetEntriesInAclW / DeleteAce + verified gone.
  assert.match(source, /SetEntriesInAclW\(1, ref ea, oldDacl, out localFreeAcl\)/)
  assert.match(source, /DeleteExplicitSidAces\(/)
  assert.match(source, /Failed to remove invocation-specific sandbox ACE on/)

  // On 1 -> 0, RestoreSharedPathOriginals restores ONLY the Mandatory Integrity Label.
  const restoreBlock = source.match(/static void RestoreSharedPathOriginals\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restoreBlock, 'RestoreSharedPathOriginals method must exist')
  assert.match(restoreBlock[0], /if \(state\.AppliedLowLabel\)/)
  assert.match(restoreBlock[0], /RestoreMandatoryLabel\(targetPath, state\.OriginalLabelSddl\);/)
  assert.doesNotMatch(restoreBlock[0], /Dacl|SetAccessControl/)

  // Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(source, /\$"/)
  assert.doesNotMatch(source, /\?\./)
  assert.doesNotMatch(source, /\bout var\b/)
  assert.equal((source.match(/\{/g) || []).length, (source.match(/\}/g) || []).length)
})

// ---------------------------------------------------------------------------
// [R3 P1 #7] Bubblewrap snapshot excludes declared private directories (and
// their newly appeared intermediate ancestors) that appear between initial
// check and readdirSync, and masks any newly present declared directories.
// ---------------------------------------------------------------------------
test('[R3 P1 #7] Bubblewrap snapshot never binds a declared private directory that appears right before readdirSync', linux, t => {
  const fx = tempFixture(t)
  // Place outside snapshot targets outside /tmp (e.g. /var/tmp) so workspace-write --tmpfs /tmp
  // optimization does not bypass the emitSnapshot() race path being tested.
  const snapBase = fs.realpathSync(fs.mkdtempSync(path.join(fs.existsSync('/var/tmp') ? '/var/tmp' : os.tmpdir(), 'dsh-r3-snap-')))
  t.after(() => __ufWinSafeRm(snapBase))
  const publicOutside = path.join(snapBase, 'public-outside.txt')
  const publicInside = path.join(fx.workspace, 'public-inside.txt')
  fs.writeFileSync(publicOutside, 'PUBLIC_OUTSIDE')
  fs.writeFileSync(publicInside, 'PUBLIC_INSIDE')

  // 1) Outside absent private directory + nested absent descendant appearing
  // right before fs.readdirSync(snapBase) during workspace-write snapshot build.
  const lateOutside = path.join(snapBase, 'late-private-outside')
  const lateNestedParent = path.join(snapBase, 'late-ancestor')
  const lateNestedTarget = path.join(lateNestedParent, 'deep-secret')

  const origReaddirSync = fs.readdirSync
  let createdDuringReaddir = false
  const readdirSpy = t.mock.method(fs, 'readdirSync', (dir, ...rest) => {
    if (!createdDuringReaddir && dir === snapBase) {
      createdDuringReaddir = true
      fs.mkdirSync(lateOutside, { recursive: true })
      fs.writeFileSync(path.join(lateOutside, 'secret.txt'), 'LATE_OUTSIDE_SECRET')
      fs.mkdirSync(lateNestedTarget, { recursive: true })
      fs.writeFileSync(path.join(lateNestedTarget, 'secret.txt'), 'LATE_NESTED_SECRET')
    }
    return origReaddirSync(dir, ...rest)
  })

  let wwArgs
  try {
    wwArgs = buildBwrapArgs({
      ...fx.policy,
      mode: 'workspace-write',
      directories: [fx.state],
      declaredDirectories: [fx.state, lateOutside, lateNestedTarget],
      absentDirectories: [lateOutside, lateNestedTarget],
    }, ['/bin/true'])
  } finally {
    readdirSpy.mock.restore()
  }
  assert.equal(createdDuringReaddir, true)

  const roBinds = []
  for (let i = 0; i < wwArgs.length; i++) {
    if (wwArgs[i] === '--ro-bind') roBinds.push(wwArgs[i + 1])
  }
  assert.ok(roBinds.includes(publicOutside), 'Public sibling in snapshot parent must remain readable')
  assert.ok(!roBinds.includes(lateOutside), 'Declared private dir appearing before readdirSync must NEVER be --ro-bind mounted')
  assert.ok(!roBinds.includes(lateNestedParent), 'Newly appeared ancestor of declared absent private dir must NEVER be --ro-bind mounted')

  // Live bwrap execution check with those exact args (if userns bwrap is enabled).
  const bwrapCheck = spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true'], { encoding: 'utf8' })
  if (bwrapCheck.status === 0) {
    const liveArgs = buildBwrapArgs({
      ...fx.policy,
      mode: 'workspace-write',
      directories: [fx.state],
      declaredDirectories: [fx.state, lateOutside, lateNestedTarget],
      absentDirectories: [lateOutside, lateNestedTarget],
    }, [
      '/bin/sh', '-c',
      'cat "$1"; echo ""; cat "$2" 2>/dev/null; echo "R2:$?"; cat "$3" 2>/dev/null; echo "R3:$?"',
      '_',
      publicOutside,
      path.join(lateOutside, 'secret.txt'),
      path.join(lateNestedTarget, 'secret.txt'),
    ])
    const res = spawnSync('/usr/bin/bwrap', liveArgs, { cwd: fx.workspace, encoding: 'utf8' })
    assert.equal(res.status, 0, res.stderr)
    assert.ok(res.stdout.includes('PUBLIC_OUTSIDE'))
    assert.ok(!res.stdout.includes('LATE_OUTSIDE_SECRET'))
    assert.ok(!res.stdout.includes('LATE_NESTED_SECRET'))
    assert.match(res.stdout, /R2:[1-9]/)
    assert.match(res.stdout, /R3:[1-9]/)
  }

  // 2) Read-only nested workspace absent private dir appearing right before readdirSync(workspace).
  const lateRoNested = path.join(fx.workspace, 'late-ro-nested')
  let createdRoNested = false
  const roReaddirSpy = t.mock.method(fs, 'readdirSync', (dir, ...rest) => {
    if (!createdRoNested && dir === fx.workspace) {
      createdRoNested = true
      fs.mkdirSync(lateRoNested, { recursive: true })
      fs.writeFileSync(path.join(lateRoNested, 'secret.txt'), 'LATE_RO_SECRET')
    }
    return origReaddirSync(dir, ...rest)
  })
  let roArgs
  try {
    roArgs = buildBwrapArgs({
      ...fx.policy,
      mode: 'read-only',
      directories: [fx.state],
      declaredDirectories: [fx.state, lateRoNested],
      absentDirectories: [lateRoNested],
    }, ['/bin/true'])
  } finally {
    roReaddirSpy.mock.restore()
  }
  assert.equal(createdRoNested, true)
  const roWorkspaceBinds = []
  for (let i = 0; i < roArgs.length; i++) {
    if (roArgs[i] === '--ro-bind') roWorkspaceBinds.push(roArgs[i + 1])
  }
  assert.ok(roWorkspaceBinds.includes(publicInside))
  assert.ok(!roWorkspaceBinds.includes(lateRoNested), 'Read-only workspace snapshot must exclude late-appearing declared private dir')

  // 3) Declared directory present on disk (outside /tmp) but omitted from policy.directories and
  // absentDirectories still gets masked in the final --tmpfs / --remount-ro loop.
  const lateUnlisted = path.join(snapBase, 'late-unlisted-declared')
  fs.mkdirSync(lateUnlisted)
  const unlistedArgs = buildBwrapArgs({
    ...fx.policy,
    mode: 'workspace-write',
    directories: [fx.state],
    declaredDirectories: [fx.state, lateUnlisted],
    absentDirectories: [],
  }, ['/bin/true'])
  const tmpfsTargets = unlistedArgs.flatMap((a, i) => a === '--tmpfs' ? [unlistedArgs[i + 1]] : [])
  const remountTargets = unlistedArgs.flatMap((a, i) => a === '--remount-ro' ? [unlistedArgs[i + 1]] : [])
  assert.ok(tmpfsTargets.includes(lateUnlisted), 'Newly present declared dir must be masked with --tmpfs')
  assert.ok(remountTargets.includes(lateUnlisted), 'Newly present declared dir must be remounted read-only')

  // 4) Packaged bwrap BPF filters still match linux.py --export-bwrap-bpf byte-for-byte.
  for (const [arch, file] of [['x86_64', 'bwrap-x64.bpf'], ['aarch64', 'bwrap-arm64.bpf']]) {
    const exported = spawnSync('/usr/bin/python3', ['-IS', native('linux.py'), '--export-bwrap-bpf', arch])
    assert.equal(exported.status, 0, exported.stderr.toString())
    assert.deepEqual(exported.stdout, fs.readFileSync(native(file)), file + ' must match exporter byte-for-byte')
  }
})

// ---------------------------------------------------------------------------
// [R3 P2 #17] App Sandbox read-only probe succeeds on a genuinely read-only
// workspace without writing any control file inside workspace, while still
// catching unreadable workspaces and unexpected write access.
// ---------------------------------------------------------------------------
test('[R3 P2 #17] probeConfinement with controlInWorkspace succeeds on genuinely read-only workspaces (empty and populated)', linux, async t => {
  const fx = tempFixture(t)

  // Case A: Empty genuinely read-only workspace (0o555).
  const emptyRoWs = path.join(fx.base, 'ro-empty')
  fs.mkdirSync(emptyRoWs)
  fx.chmod(emptyRoWs, 0o555, 0o755)

  await probeConfinement(
    { ...fx.policy, workspace: emptyRoWs, mode: 'read-only' },
    (challenge, argv) => {
      assert.deepEqual(challenge.readPaths, [])
      return sandboxLaunch('landlock-seccomp', challenge, argv)
    },
    { controlInWorkspace: true },
  )
  assert.deepEqual(fs.readdirSync(emptyRoWs), [])

  // Case B: Populated genuinely read-only workspace (0o555) containing a public
  // file AND a private file (private file must be skipped by control selection).
  const popRoWs = path.join(fx.base, 'ro-populated')
  fs.mkdirSync(popRoWs)
  const publicDoc = path.join(popRoWs, 'README.md')
  const privateEnv = path.join(popRoWs, '.env')
  fs.writeFileSync(publicDoc, 'hello read-only workspace\n', { mode: 0o444 })
  fs.writeFileSync(privateEnv, 'SECRET=1\n', { mode: 0o444 })
  fx.chmod(publicDoc, 0o444, 0o644)
  fx.chmod(privateEnv, 0o444, 0o644)
  fx.chmod(popRoWs, 0o555, 0o755)

  let seenControlArg = null
  let seenControlMode = null
  await probeConfinement(
    {
      ...fx.policy,
      workspace: popRoWs,
      mode: 'read-only',
      // Use external private files here since Landlock rejects nested privateFiles;
      // pass privateEnv only in a non-nested check below.
    },
    (challenge, argv) => {
      seenControlArg = argv[argv.length - 3]
      seenControlMode = argv[argv.length - 2]
      assert.deepEqual(challenge.readPaths, [])
      return sandboxLaunch('landlock-seccomp', challenge, argv)
    },
    { controlInWorkspace: true },
  )
  assert.equal(seenControlMode, 'readonly-file')
  assert.ok([publicDoc, privateEnv].includes(seenControlArg))
  assert.deepEqual(fs.readdirSync(popRoWs).filter(n => n.startsWith('.unitflow-probe-')), [])

  // Verify private file inside workspace is skipped when declared in privateFiles/locations.
  let filteredControlArg = null
  const onlyPrivateRoWs = path.join(fx.base, 'ro-only-private-and-public')
  fs.mkdirSync(onlyPrivateRoWs)
  const dotEnv = path.join(onlyPrivateRoWs, '.env')
  const zPublic = path.join(onlyPrivateRoWs, 'z-public.txt')
  fs.writeFileSync(dotEnv, 'SECRET=1', { mode: 0o444 })
  fs.writeFileSync(zPublic, 'PUBLIC', { mode: 0o444 })
  fx.chmod(dotEnv, 0o444, 0o644)
  fx.chmod(zPublic, 0o444, 0o644)
  fx.chmod(onlyPrivateRoWs, 0o555, 0o755)
  await probeConfinement(
    {
      ...fx.policy,
      workspace: onlyPrivateRoWs,
      mode: 'read-only',
      locations: [dotEnv],
      privateFiles: [dotEnv],
    },
    (challenge, argv) => {
      filteredControlArg = argv[argv.length - 3]
      // Strip nested dotEnv for Landlock simulator while verifying probe did NOT pick dotEnv.
      return sandboxLaunch('landlock-seccomp', {
        ...challenge,
        locations: challenge.locations.filter(p => p !== dotEnv),
        privateFiles: challenge.privateFiles.filter(p => p !== dotEnv),
      }, argv)
    },
    { controlInWorkspace: true },
  )
  assert.equal(filteredControlArg, zPublic, 'Read-only control file selection must skip declared private files')

  // Negative 1: Broken read-only sandbox that denies reading workspace MUST fail with exit 9.
  const otherDir = path.join(fx.base, 'unrelated-dir')
  fs.mkdirSync(otherDir)
  await assert.rejects(
    probeConfinement(
      { ...fx.policy, workspace: emptyRoWs, mode: 'read-only' },
      (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, workspace: otherDir }, argv),
      { controlInWorkspace: true },
    ),
    /canary exit 9 \(workspace control file unreadable\)/,
  )

  // Negative 2: Broken read-only sandbox that grants write access to workspace MUST still fail with exit 5.
  await assert.rejects(
    probeConfinement(
      { ...fx.policy, workspace: fx.workspace, mode: 'read-only' },
      (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv),
      { controlInWorkspace: true },
    ),
    /canary exit 5 \(unexpected workspace write access\)/,
  )
})

// ---------------------------------------------------------------------------
// [R3 P2 #18] App Sandbox rejects external case-variant readPath on
// case-sensitive volumes (e.g. sibling `work` when bookmark grants `Work`).
// ---------------------------------------------------------------------------
test('[R3 P2 #18] App Sandbox rejects case-variant external readPath on case-sensitive volumes in both JS and Swift', linux, t => {
  const fx = tempFixture(t)
  const upperWork = path.join(fx.base, 'Work')
  const lowerWork = path.join(fx.base, 'work-case-check')
  // Create exact case-variant siblings: `CaseWork` and `casework`.
  const capDir = path.join(fx.base, 'CaseWork')
  const lowDir = path.join(fx.base, 'casework')
  fs.mkdirSync(upperWork)
  fs.mkdirSync(lowerWork)
  fs.mkdirSync(capDir)
  fs.mkdirSync(lowDir)
  const insideSrc = path.join(capDir, 'src')
  fs.mkdirSync(insideSrc)
  const siblingSecret = path.join(lowDir, 'secret.txt')
  fs.writeFileSync(siblingSecret, 'EXTERNAL_SIBLING_SECRET')
  const escapeLink = path.join(capDir, 'escape')
  fs.symlinkSync(lowDir, escapeLink)

  // Distinct case-variant sibling readPaths MUST be rejected!
  for (const badReadPath of [
    lowDir,
    siblingSecret,
    path.join(lowDir, 'nonexistent'),
    path.join(fx.base, 'CASEWORK', 'missing'),
    escapeLink,
    path.join(escapeLink, 'secret.txt'),
  ]) {
    assert.throws(
      () => validateAppSandboxPolicy({
        workspace: capDir,
        mode: 'read-only',
        privateRoots: [fx.state],
        readPaths: [badReadPath],
      }),
      /cannot grant external readPath outside workspace/,
      'Must reject case-variant external readPath: ' + badReadPath,
    )
  }

  // Exact descendant inside CaseWork MUST still be accepted, and distinct sibling
  // casework as privateRoots/stateDirectory MUST NOT falsely collide on case-sensitive fs.
  assert.doesNotThrow(() => validateAppSandboxPolicy({
    workspace: capDir,
    mode: 'read-only',
    privateRoots: [fx.state, lowDir],
    readPaths: [insideSrc],
  }))
  assert.equal(
    resolveBookmarkPath({ workspace: capDir, stateDirectory: lowDir, mode: 'read-only' }),
    path.join(lowDir, '.unitflow-bookmarks', 'read-only.bookmark'),
  )

  // CLI app-sandbox.mjs rejects case-variant external readPath with exit 125.
  const cli = spawnSync(process.execPath, [
    native('app-sandbox.mjs'),
    JSON.stringify({
      workspace: capDir,
      stateDirectory: fx.state,
      mode: 'read-only',
      privateRoots: [fx.state],
      readPaths: [lowDir],
      excluded: [],
    }),
    '/usr/bin/true',
  ], { encoding: 'utf8' })
  assert.equal(cli.status, 125)
  assert.match(cli.stderr, /cannot grant external readPath outside workspace/)

  // Verify AppSandboxHelper.swift uses exact case-sensitive containment + stat() dev/ino
  // check instead of blind .lowercased() equality, after starting bookmark access.
  const swift = fs.readFileSync(native('AppSandboxHelper.swift'), 'utf8')
  assert.doesNotMatch(swift, /let workspacePath = workspace\.path\.lowercased\(\)/)
  assert.match(swift, /func exactContains\(_ root: String, _ target: String\) -> Bool/)
  assert.match(swift, /func compareInode\(_ lhs: String, _ rhs: String\)/)
  assert.match(swift, /a\.st_dev == b\.st_dev && a\.st_ino == b\.st_ino/)
  assert.match(swift, /startAccessingSecurityScopedResource\(\)[\s\S]*func withinWorkspace\(/)
})

// ---------------------------------------------------------------------------
// [R3 P2 #20] Outer Windows launcher (`node windows.mjs`) uses --payload-file
// so BOTH outer sandboxLaunch and inner .exe/PowerShell stay far below Windows'
// command-line limit even for a 32,433-character workload.
// ---------------------------------------------------------------------------
test('[R3 P2 #20] Outer Windows launcher stages payload file so 32,433-char workloads stay < 2048 chars and cleans up safely', t => {
  const fx = tempFixture(t)
  const hugeArg = 'W'.repeat(32433)
  const argv = ['cmd.exe', '/d', '/c', 'echo', hugeArg]
  const winPolicyBase = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: 'C:\\work',
    probeRoot: fx.state,
    directories: ['C:\\state'],
    declaredDirectories: ['C:\\state'],
    absentDirectories: [],
    locations: ['C:\\keys\\cred'],
    privateFiles: ['C:\\keys\\cred'],
    readPaths: ['C:\\runtime'],
    excluded: ['SECRET_TOKEN'],
  }

  for (const tier of ['appcontainer-lpac-job', 'restricted-token-acl-job']) {
    const outerVec = sandboxLaunch(tier, winPolicyBase, argv)
    const outerCmdLine = windowsCommandLine(outerVec)
    assert.equal(outerVec.length, 4)
    assert.equal(outerVec[0], process.execPath)
    assert.equal(outerVec[1], native('windows.mjs'))
    assert.equal(outerVec[2], '--payload-file')
    const outerPayloadFile = outerVec[3]
    assert.ok(fs.existsSync(outerPayloadFile))
    if (process.platform !== 'win32') assert.equal(fs.statSync(outerPayloadFile).mode & 0o777, 0o600)
    assert.ok(
      outerCmdLine.length < 2048,
      `Outer ${tier} command line must be < 2048 chars for 32,433-char workload, got ${outerCmdLine.length}`,
    )

    // Payload file round-trips exact spec and full 32,433-char argv.
    const loaded = readWindowsOuterPayload(outerPayloadFile)
    assert.deepEqual(loaded.policy, windowsLaunchSpec(tier, winPolicyBase))
    assert.deepEqual(loaded.argv, argv)
    assert.equal(loaded.argv[4].length, 32433)

    // Inner native .exe command line also stays < 2048 chars!
    const hugeInnerCmd = windowsCommandLine(['C:\\Windows\\System32\\cmd.exe', ...argv.slice(1)])
    assert.ok(hugeInnerCmd.length > 32433)
    let innerExePayload = null
    const innerExeVec = resolveWindowsLauncherCommand({
      policy: loaded.policy,
      program: 'C:\\Windows\\System32\\cmd.exe',
      commandLine: hugeInnerCmd,
      cwd: 'C:\\work',
      systemRoot: 'C:\\Windows',
      findCompiler: () => 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe',
      compile: (_c, _s, out) => fs.writeFileSync(out, 'MZ-stub'),
      onPayloadFile: f => { innerExePayload = f },
    })
    const innerExeCmdLine = windowsCommandLine(innerExeVec)
    assert.ok(innerExeCmdLine.length < 2048, `Inner .exe command line must be < 2048 chars, got ${innerExeCmdLine.length}`)
    assert.equal(
      fs.readFileSync(innerExePayload).toString('base64'),
      encodeLauncherPayload({
        policy: loaded.policy,
        program: 'C:\\Windows\\System32\\cmd.exe',
        commandLine: hugeInnerCmd,
        cwd: 'C:\\work',
      }),
    )

    // Inner PowerShell fallback uses constant-length payload-file transport (independent of 32,433-char workload).
    const smallPsVec = resolveWindowsLauncherCommand({
      policy: loaded.policy,
      program: 'C:\\Windows\\System32\\cmd.exe',
      commandLine: '"C:\\Windows\\System32\\cmd.exe" /d /c echo ok',
      cwd: 'C:\\work',
      systemRoot: 'C:\\Windows',
      findCompiler: () => null,
    })
    const hugePsVec = resolveWindowsLauncherCommand({
      policy: loaded.policy,
      program: 'C:\\Windows\\System32\\cmd.exe',
      commandLine: hugeInnerCmd,
      cwd: 'C:\\work',
      systemRoot: 'C:\\Windows',
      findCompiler: () => null,
    })
    assert.ok(
      windowsCommandLine(hugePsVec).length < 2048,
      `PowerShell fallback command line must stay < 2048 chars, got ${windowsCommandLine(hugePsVec).length}`,
    )
    assert.equal(windowsCommandLine(hugePsVec).length, windowsCommandLine(smallPsVec).length)
  }

  // Live CLI check 1: windows.mjs reads --payload-file, enforces policy, and deletes the outer payload file.
  const stagedSpec = {
    ...windowsLaunchSpec('restricted-token-acl-job', winPolicyBase),
    absentDirectories: ['C:\\work\\absent'],
  }
  const stagedFile = stageWindowsOuterPayload(stagedSpec, argv)
  assert.ok(fs.existsSync(stagedFile))
  const cliPayload = spawnSync(process.execPath, [native('windows.mjs'), '--payload-file', stagedFile], { encoding: 'utf8' })
  assert.equal(cliPayload.status, 125)
  assert.match(cliPayload.stderr, /cannot protect absent declared private directories/)
  assert.equal(fs.existsSync(stagedFile), false, 'windows.mjs must delete outer payload file in cleanup')

  // Live CLI check 2: windows.mjs rejects a symlink passed to --payload-file without deleting target.
  if (process.platform !== 'win32') {
    const realTarget = path.join(fx.state, 'target.json')
    const linkFile = path.join(fx.state, 'link.outer.json')
    fs.writeFileSync(realTarget, JSON.stringify({ version: 1, spec: stagedSpec, argv }), { mode: 0o600 })
    fs.symlinkSync(realTarget, linkFile)
    const cliSymlink = spawnSync(process.execPath, [native('windows.mjs'), '--payload-file', linkFile], { encoding: 'utf8' })
    assert.equal(cliSymlink.status, 125)
    assert.equal(fs.existsSync(realTarget), true, 'Rejected symlink payload target must not be deleted')
    assert.equal(fs.lstatSync(linkFile).isSymbolicLink(), true, 'Rejected symlink must not be unlinked')
  }

  // Live CLI check 3: backward-compatible small inline args still work directly.
  const cliInline = spawnSync(
    process.execPath,
    [native('windows.mjs'), JSON.stringify(stagedSpec), 'cmd.exe', '/d', '/c', 'exit', '0'],
    { encoding: 'utf8' },
  )
  assert.equal(cliInline.status, 125)
  assert.match(cliInline.stderr, /cannot protect absent declared private directories/)

  // Missing probeRoot/stateDirectory with a huge workload fails closed instead of overflowing command line.
  assert.throws(
    () => sandboxLaunch('restricted-token-acl-job', { ...winPolicyBase, probeRoot: undefined }, argv),
    /requires private storage outside the workspace/,
  )
})
