// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { acquireFileLease } from '../platform/lease.mjs'
import { buildBwrapArgs, windowsLaunchSpec } from '../platform/sandbox.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import {
  buildPowerShellFallbackCommand,
  encodeLauncherPayload,
  isStagedOuterPayloadPath,
  readWindowsOuterPayload,
  resolveWindowsLauncherCommand,
  stageWindowsOuterPayload,
} from '../platform/native/windows.mjs'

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
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'unitflow-astra-r4-')))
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
      privateFiles: [],
      excluded: [],
    },
  }
}

// ---------------------------------------------------------------------------
// [R4 P1 #4] Failed wx acquisition never leaves an unowned live-PID sentinel
// when a peer reaper claims .reap-incomplete-<dev>-<ino>, sees complete
// metadata, and declines to unlink: Publisher acquires the per-inode reaper
// lock once released, self-cleans its abandoned sentinel, and never touches a
// replacement inode/token.
// ---------------------------------------------------------------------------
test('[R4 P1 #4] Failed wx acquisition self-cleans abandoned live-PID sentinel after reaper backoff without manual unlink', t => {
  const fx = tempFixture(t)
  const noHardLink = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(Error('hard links unsupported'), { code: 'ENOTSUP' })
  })
  t.after(() => noHardLink.mock.restore())

  // 4A) Exact R4 #4 concurrent schedule:
  // 1. Publisher A creates empty sentinel (wx) and pauses before writing.
  // 2. Reaper B claims .reap-incomplete-<dev>-<ino>.
  // 3. Publisher A resumes, writes complete metadata, sees .reap-incomplete-*,
  //    declines ownership, and spins waiting for .reap-incomplete-* to clear.
  // 4. Concurrent Reaper B child sees complete metadata (does NOT unlink
  //    sentinel!) and releases ONLY .reap-incomplete-*.
  // 5. Publisher A acquires .reap-incomplete-*, verifies sentinel still holds
  //    Publisher A's own inode & token, unlinks sentinel ITSELF, and releases
  //    .reap-incomplete-*.
  // 6. ZERO manual unlink! Subsequent acquireFileLease immediately succeeds!
  {
    const leaseFile = path.join(fx.state, 'r4-reaper-backoff.lock')
    const sentinel = leaseFile + '.owner'
    const origWriteFileSync = fs.writeFileSync
    const origOpenSync = fs.openSync
    let reaperPath = null
    let intercepted = false
    let reaperReleased = false
    const reaperToken = '00000000-0000-4000-8000-0000000004a1'

    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (!intercepted && typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = fs.lstatSync(sentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
          intercepted = true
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
    const openSpy = t.mock.method(fs, 'openSync', (target, flags, mode) => {
      try {
        return origOpenSync(target, flags, mode)
      } catch (err) {
        if (!reaperReleased && reaperPath && target === reaperPath && flags === 'wx' && err?.code === 'EEXIST') {
          reaperReleased = true
          try { JSON.parse(fs.readFileSync(sentinel, 'utf8')) } catch {}
          fs.rmSync(reaperPath, { force: true })
        }
        throw err
      }
    })

    try {
      assert.throws(
        () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 250 }),
        { code: 'DIRECT_EXECUTION_LEASE_HELD' },
      )
      assert.equal(intercepted, true)
      assert.equal(reaperReleased, true)
      assert.equal(fs.existsSync(sentinel), false, 'Publisher A MUST self-clean its abandoned live-PID sentinel')
      assert.equal(fs.existsSync(reaperPath), false, 'Per-inode reaper lock must be cleaned up')
    } finally {
      openSpy.mock.restore()
      writeSpy.mock.restore()
    }

    // ZERO manual unlink: subsequent acquisition immediately succeeds!
    const next = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 250 })
    try {
      next.check()
    } finally {
      next.release()
    }
    assert.equal(fs.existsSync(sentinel), false)
  }

  // 4B) If Reaper B ALREADY unlinked sentinel and Owner C acquired a different
  // inode/token before releasing reaperPath, Publisher A touches NOTHING!
  {
    const leaseFile = path.join(fx.state, 'r4-reaper-replaced.lock')
    const sentinel = leaseFile + '.owner'
    const origWriteFileSync = fs.writeFileSync
    const origOpenSync = fs.openSync
    let reaperPath = null
    let intercepted = false
    let replaced = false
    const ownerCToken = '00000000-0000-4000-8000-0000000004c1'
    const reaperToken = '00000000-0000-4000-8000-0000000004b2'
    const markerFile = path.join(fx.state, 'owner-c-inode.json')

    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (!intercepted && typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = fs.lstatSync(sentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
          intercepted = true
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
    const openSpy = t.mock.method(fs, 'openSync', (target, flags, mode) => {
      try {
        return origOpenSync(target, flags, mode)
      } catch (err) {
        if (!replaced && reaperPath && target === reaperPath && flags === 'wx' && err?.code === 'EEXIST') {
          replaced = true
          const tmpC = sentinel + '.owner-c'
          origWriteFileSync(tmpC, JSON.stringify({
            host: os.hostname(),
            pid: process.pid,
            token: ownerCToken,
            acquiredAt: Date.now(),
            backend: 'wx',
          }), { mode: 0o600, flag: 'wx' })
          fs.rmSync(sentinel, { force: true })
          fs.renameSync(tmpC, sentinel)
          const st = fs.lstatSync(sentinel, { bigint: true })
          origWriteFileSync(markerFile, JSON.stringify({ dev: String(st.dev), ino: String(st.ino) }))
          fs.rmSync(reaperPath, { force: true })
        }
        throw err
      }
    })

    try {
      assert.throws(
        () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 250 }),
        { code: 'DIRECT_EXECUTION_LEASE_HELD' },
      )
      assert.equal(intercepted, true)
      assert.equal(replaced, true)
      assert.ok(fs.existsSync(markerFile), 'Background replacement must have completed before spin ended')
      const expected = JSON.parse(fs.readFileSync(markerFile, 'utf8'))
      const live = fs.lstatSync(sentinel, { bigint: true })
      assert.equal(String(live.dev), expected.dev)
      assert.equal(String(live.ino), expected.ino)
      assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).token, ownerCToken)
    } finally {
      openSpy.mock.restore()
      writeSpy.mock.restore()
      fs.rmSync(sentinel, { force: true })
      fs.rmSync(markerFile, { force: true })
    }
  }
})

// ---------------------------------------------------------------------------
// [R4 P2 #13] & [R4 P2 #14] WindowsLauncher.cs uses machine-wide path mutex
// & shared grants directory across Windows accounts, and uses native Win32
// GetNamedSecurityInfoW -> SetEntriesInAclW/DeleteAce -> SetNamedSecurityInfoW
// under the per-path mutex with post-write verification & retry.
// ---------------------------------------------------------------------------
test('[R4 P2 #13 & #14] WindowsLauncher.cs shares path mutex & grants dir across accounts and preserves concurrent admin ACL edits', () => {
  const source = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // [R4 P2 #13] Machine-wide path mutex: Global\UnitFlow-Grants-Path-<sha256> (NO UserSid!)
  assert.match(source, /bool isPathMutex = !String\.IsNullOrEmpty\(mutexSuffix\) && mutexSuffix\.StartsWith\("Path-", StringComparison\.Ordinal\);/)
  assert.match(source, /\? @"Global\\UnitFlow-Grants-" \+ mutexSuffix/)
  assert.match(source, /new MutexSecurity\(\)/)
  assert.match(source, /WellKnownSidType\.AuthenticatedUserSid/)
  assert.match(source, /MutexRights\.Synchronize \| MutexRights\.Modify/)
  assert.match(source, /Mutex\.OpenExisting\(name, MutexRights\.Synchronize \| MutexRights\.Modify\)/)
  // [R5 P2 #13] Canonical Global\ mutex only: NEVER silently fall back to Local\ (fail closed instead).
  assert.doesNotMatch(source, /@"Local\\"/)

  // [R4 P2 #13 & R5 P2 #13 -> R8 #20] Prefer admin-owned %ProgramData%\UnitFlow\grants (no %PUBLIC%),
  // use verified per-user UserGrantsDirectory only when !needsIntegrityLabelLock or self-owned workspace,
  // and fail closed for cross-account writable Restricted-Token workspaces.
  const sharedFn = source.match(/static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sharedFn, 'SharedGrantsDirectory must exist')
  assert.match(sharedFn[0], /Environment\.GetFolderPath\(Environment\.SpecialFolder\.CommonApplicationData\)/)
  assert.doesNotMatch(sharedFn[0], /Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.match(sharedFn[0], /GetOwnerSid\(workspacePath\)/)
  assert.match(sharedFn[0], /Cross-account writable Restricted-Token workspace requires an administrator-provisioned/)

  // Cross-account live process check treats ERROR_ACCESS_DENIED (5) as live instead of dead!
  const aliveFn = source.match(/static bool IsHolderAlive\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(aliveFn, 'IsHolderAlive must exist')
  assert.match(aliveFn[0], /if \(e\.NativeErrorCode == 5\) return true;/)

  // SetLowIntegrityLabel is also serialized on the machine-wide per-path mutex.
  const setLabelFn = source.match(/static void SetLowIntegrityLabel\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(setLabelFn)
  assert.match(setLabelFn[0], /Serialized\("Path-" \+ pathHash, delegate/)

  // Per-invocation .acl journals remain per-user and producer-isolated (grants\<SID>\dsh) so accounts and sibling adapters cannot spoof or collide on journals.
  assert.match(source, /string journalDirectory = UserJournalDirectory\(userDirectory\);/)
  assert.match(source, /string record = Path\.Combine\(journalDirectory, profile \+ "\.acl"\);/)

  // [R4 P2 #14] Native Win32 DACL editing: NEVER calls SetAccessControl or caches DirectorySecurity/FileSecurity!
  assert.doesNotMatch(source, /SetAccessControl/)
  assert.match(source, /static extern uint SetEntriesInAclW\(/)
  assert.match(source, /static extern bool DeleteAce\(/)
  assert.match(source, /static extern bool GetSecurityDescriptorControl\(/)
  assert.match(source, /const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;/)
  assert.match(source, /const int GRANT_ACCESS = 1;/)
  assert.match(source, /const int DENY_ACCESS = 3;/)
  assert.match(source, /const int REVOKE_ACCESS = 4;/)

  const changeFn = source.match(/static void ChangeRule\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(changeFn, 'ChangeRule must exist')
  assert.match(changeFn[0], /Serialized\("Path-" \+ pathHash, delegate/)
  assert.match(changeFn[0], /if \(!add && !currentlyPresent\) return;/)
  assert.match(changeFn[0], /SetEntriesInAclW\(1, ref ea, oldDacl, out localFreeAcl\)/)
  assert.match(changeFn[0], /grfAccessMode = REVOKE_ACCESS/)
  assert.match(changeFn[0], /DeleteExplicitSidAces\(/)
  assert.match(changeFn[0], /SetSecurityInfo\(handle, SE_FILE_OBJECT, secInfo/)
  // Post-write re-read verification + retry checks both our SID state AND verbatim unrelated ACE preservation.
  assert.match(changeFn[0], /for \(int attempt = 0; attempt < 3; \+\+attempt\)/)
  assert.match(changeFn[0], /bool nowPresent = HasExplicitSidAce\(verifyDacl, sidPtr, targetAceType\);/)
  assert.match(changeFn[0], /AllUnrelatedAcesPreserved\(beforeUnrelatedAces, afterUnrelatedAces\)/)

  // Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(source, /\$"/)
  assert.doesNotMatch(source, /\?\./)
  assert.doesNotMatch(source, /\bout var\b/)
  assert.equal((source.match(/\{/g) || []).length, (source.match(/\}/g) || []).length)
})

// ---------------------------------------------------------------------------
// [R4 P2 #15] Bubblewrap preserves public files alongside a nested private
// directory when a credential parent or read-only ancestor is snapshotted.
// ---------------------------------------------------------------------------
test('[R4 P2 #15] Bubblewrap preserves public workspace files alongside nested private dirs under credential & RO snapshots', linux, t => {
  const fx = tempFixture(t)
  const maskFile = path.join(fx.state, '.private-empty')
  fs.writeFileSync(maskFile, '', { mode: 0o400 })

  // 15A) `project` inside workspace:
  //   project/.env            -> protected credential (credentialParents = [project])
  //   project/.env.bak        -> credential family sibling (must be hidden!)
  //   project/pkg/vault       -> private directory (must be excluded!)
  //   project/pkg/deep/secret -> deeply nested private directory (must be excluded!)
  //   project/pkg/deep/notes.txt -> public file alongside deeply nested private dir!
  //   project/pkg/guide.txt   -> ordinary public file alongside private dir!
  //   project/pkg/public-sub/doc.txt -> ordinary public subdir!
  //   project/pkg/escape-link -> symlink to vault (must NOT be bound!)
  const project = path.join(fx.workspace, 'project')
  const pkg = path.join(project, 'pkg')
  const vault = path.join(pkg, 'vault')
  const deep = path.join(pkg, 'deep')
  const deepSecret = path.join(deep, 'secret')
  const publicSub = path.join(pkg, 'public-sub')
  for (const d of [vault, deepSecret, publicSub]) fs.mkdirSync(d, { recursive: true })
  const dotEnv = path.join(project, '.env')
  const dotEnvBak = path.join(project, '.env.bak')
  const guide = path.join(pkg, 'guide.txt')
  const deepNotes = path.join(deep, 'notes.txt')
  const subDoc = path.join(publicSub, 'doc.txt')
  const vaultKey = path.join(vault, 'key.txt')
  const deepKey = path.join(deepSecret, 'key2.txt')
  const escapeLink = path.join(pkg, 'escape-link')
  fs.writeFileSync(dotEnv, 'ENV_SECRET=topsecret')
  fs.writeFileSync(dotEnvBak, 'ENV_BAK_SECRET=backup')
  fs.writeFileSync(guide, 'PUBLIC_GUIDE')
  fs.writeFileSync(deepNotes, 'PUBLIC_DEEP_NOTES')
  fs.writeFileSync(subDoc, 'PUBLIC_SUB_DOC')
  fs.writeFileSync(vaultKey, 'VAULT_SECRET')
  fs.writeFileSync(deepKey, 'DEEP_VAULT_SECRET')
  fs.symlinkSync(vault, escapeLink)

  const basePolicy = {
    ...fx.policy,
    directories: [fx.state, vault, deepSecret],
    declaredDirectories: [fx.state, vault, deepSecret],
    credentialParents: [project],
    locations: [dotEnv],
    privateFiles: [dotEnv],
    maskFile,
  }

  const collectFlags = (args, flag) => {
    const out = []
    for (let i = 0; i < args.length; i++) {
      if (args[i] === flag) out.push([args[i + 1], args[i + 2]])
    }
    return out
  }

  // Check mount vectors for BOTH workspace-write (bind) and read-only (ro-bind).
  for (const mode of ['workspace-write', 'read-only']) {
    const args = buildBwrapArgs({ ...basePolicy, mode }, ['/bin/true'])
    const expectedFlag = mode === 'workspace-write' ? '--bind' : '--ro-bind'
    const binds = collectFlags(args, expectedFlag).map(([src]) => src)
    const roBinds = collectFlags(args, '--ro-bind')
    const dirs = args.flatMap((a, i) => a === '--dir' ? [args[i + 1]] : [])
    const allBoundSources = [...collectFlags(args, '--bind'), ...roBinds].map(([src]) => src)

    assert.ok(dirs.includes(pkg), `${mode}: intermediate dir project/pkg must be created via --dir`)
    assert.ok(dirs.includes(deep), `${mode}: intermediate dir project/pkg/deep must be created via --dir`)
    assert.ok(binds.includes(guide), `${mode}: public file project/pkg/guide.txt must be bound with ${expectedFlag}`)
    assert.ok(binds.includes(deepNotes), `${mode}: public file project/pkg/deep/notes.txt must be bound with ${expectedFlag}`)
    assert.ok(binds.includes(publicSub), `${mode}: public dir project/pkg/public-sub must be bound with ${expectedFlag}`)
    assert.ok(roBinds.some(([src, dst]) => src === maskFile && dst === dotEnv), `${mode}: project/.env must be masked`)
    assert.ok(!allBoundSources.includes(vault), `${mode}: project/pkg/vault must NEVER be bound`)
    assert.ok(!allBoundSources.includes(deepSecret), `${mode}: project/pkg/deep/secret must NEVER be bound`)
    assert.ok(!allBoundSources.includes(dotEnvBak), `${mode}: project/.env.bak must NEVER be bound`)
    assert.ok(!allBoundSources.includes(escapeLink), `${mode}: symlink project/pkg/escape-link must NEVER be bound`)
  }

  // 15B) Outside credentialParent with nested private dir: public file must be --ro-bind (NOT --bind) in workspace-write!
  const extProj = path.join(fx.base, 'ext-project')
  const extPkg = path.join(extProj, 'pkg')
  const extVault = path.join(extPkg, 'vault')
  fs.mkdirSync(extVault, { recursive: true })
  const extEnv = path.join(extProj, '.env')
  const extGuide = path.join(extPkg, 'guide.txt')
  fs.writeFileSync(extEnv, 'EXT_ENV_SECRET')
  fs.writeFileSync(extGuide, 'EXT_PUBLIC_GUIDE')
  fs.writeFileSync(path.join(extVault, 'secret.txt'), 'EXT_VAULT_SECRET')
  const extArgs = buildBwrapArgs({
    ...fx.policy,
    mode: 'workspace-write',
    directories: [fx.state, extVault],
    declaredDirectories: [fx.state, extVault],
    credentialParents: [extProj],
    locations: [extEnv],
    privateFiles: [extEnv],
    maskFile,
  }, ['/bin/true'])
  const extRwBinds = collectFlags(extArgs, '--bind').map(([src]) => src)
  const extRoBinds = collectFlags(extArgs, '--ro-bind').map(([src]) => src)
  assert.ok(extRoBinds.includes(extGuide), 'Outside credentialParent public sibling must be --ro-bind in workspace-write')
  assert.ok(!extRwBinds.includes(extGuide), 'Outside credentialParent public sibling must NOT be --bind in workspace-write')
  assert.ok(!extRoBinds.includes(extVault) && !extRwBinds.includes(extVault))

  // 15C) Live /usr/bin/bwrap verification (if userns bwrap is enabled).
  const bwrapCheck = spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true'], { encoding: 'utf8' })
  if (bwrapCheck.status === 0) {
    // Live workspace-write: guide.txt readable & writable, deep/notes.txt readable, .env masked, .env.bak & vaults hidden!
    const wwArgs = buildBwrapArgs({ ...basePolicy, mode: 'workspace-write' }, [
      '/bin/sh', '-c',
      [
        'echo "GUIDE:$(cat "$1")"',
        'echo "NOTES:$(cat "$2")"',
        'echo "SUB:$(cat "$3")"',
        'printf UPDATED_GUIDE > "$1" && echo "WRITE_GUIDE:OK" || echo "WRITE_GUIDE:FAIL"',
        'echo "ENV:$(cat "$4")"',
        'cat "$5" 2>/dev/null && echo "BAK:LEAK" || echo "BAK:HIDDEN"',
        'cat "$6" 2>/dev/null && echo "VAULT:LEAK" || echo "VAULT:HIDDEN"',
        'cat "$7" 2>/dev/null && echo "DEEPVAULT:LEAK" || echo "DEEPVAULT:HIDDEN"',
        'mkdir "$8" 2>/dev/null && echo "MKDIR_VAULT:LEAK" || echo "MKDIR_VAULT:BLOCKED"',
      ].join('; '),
      '_',
      guide, deepNotes, subDoc, dotEnv, dotEnvBak, vaultKey, deepKey, vault,
    ])
    const wwRes = spawnSync('/usr/bin/bwrap', wwArgs, { cwd: fx.workspace, encoding: 'utf8' })
    assert.equal(wwRes.status, 0, wwRes.stderr)
    assert.ok(wwRes.stdout.includes('GUIDE:PUBLIC_GUIDE'))
    assert.ok(wwRes.stdout.includes('NOTES:PUBLIC_DEEP_NOTES'))
    assert.ok(wwRes.stdout.includes('SUB:PUBLIC_SUB_DOC'))
    assert.ok(wwRes.stdout.includes('WRITE_GUIDE:OK'))
    assert.ok(wwRes.stdout.includes('ENV:\n'))
    assert.ok(!wwRes.stdout.includes('ENV_SECRET'))
    assert.ok(wwRes.stdout.includes('BAK:HIDDEN'))
    assert.ok(wwRes.stdout.includes('VAULT:HIDDEN'))
    assert.ok(wwRes.stdout.includes('DEEPVAULT:HIDDEN'))
    assert.ok(wwRes.stdout.includes('MKDIR_VAULT:BLOCKED'))
    assert.equal(fs.readFileSync(guide, 'utf8'), 'UPDATED_GUIDE')

    // Live read-only with workspace === project itself as credentialParent!
    const roArgs = buildBwrapArgs({
      ...fx.policy,
      mode: 'read-only',
      workspace: project,
      directories: [fx.state, vault, deepSecret],
      declaredDirectories: [fx.state, vault, deepSecret],
      credentialParents: [project],
      locations: [dotEnv],
      privateFiles: [dotEnv],
      maskFile,
    }, [
      '/bin/sh', '-c',
      [
        'echo "GUIDE:$(cat "$1")"',
        '(echo X > "$1") 2>/dev/null && echo "RO_WRITE:LEAK" || echo "RO_WRITE:BLOCKED"',
        'echo "ENV:$(cat "$2")"',
        'cat "$3" 2>/dev/null && echo "VAULT:LEAK" || echo "VAULT:HIDDEN"',
      ].join('; '),
      '_',
      guide, dotEnv, vaultKey,
    ])
    const roRes = spawnSync('/usr/bin/bwrap', roArgs, { cwd: project, encoding: 'utf8' })
    assert.equal(roRes.status, 0, roRes.stderr)
    assert.ok(roRes.stdout.includes('GUIDE:UPDATED_GUIDE'))
    assert.ok(roRes.stdout.includes('RO_WRITE:BLOCKED'))
    assert.ok(roRes.stdout.includes('ENV:\n'))
    assert.ok(!roRes.stdout.includes('ENV_SECRET'))
    assert.ok(roRes.stdout.includes('VAULT:HIDDEN'))
  }

  // 15D) Packaged bwrap BPF filters still match linux.py --export-bwrap-bpf byte-for-byte.
  for (const [arch, file] of [['x86_64', 'bwrap-x64.bpf'], ['aarch64', 'bwrap-arm64.bpf']]) {
    const exported = spawnSync('/usr/bin/python3', ['-IS', native('linux.py'), '--export-bwrap-bpf', arch])
    assert.equal(exported.status, 0, exported.stderr.toString())
    assert.deepEqual(exported.stdout, fs.readFileSync(native(file)), file + ' must match exporter byte-for-byte')
  }
})

// ---------------------------------------------------------------------------
// [R4 P2 #18] PowerShell fallback command line stays strictly < 2,048 chars
// for realistic Windows paths and 32KB+ workloads, and WindowsLauncher.cs
// provides Run(string base64Payload).
// ---------------------------------------------------------------------------
test('[R4 P2 #18] PowerShell fallback command stays strictly under 2,048 chars with realistic Windows paths and 32KB+ workloads', t => {
  const fx = tempFixture(t)
  const hugeCommandLine = `"C:\\Windows\\System32\\cmd.exe" /d /c echo ${'X'.repeat(32433)}`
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

  let stagedJsonPath = null
  const psVec = resolveWindowsLauncherCommand({
    ...spec,
    findCompiler: () => null,
    onPayloadFile: file => { stagedJsonPath = file },
  })
  const psCmdLine = windowsCommandLine(psVec)
  assert.ok(psCmdLine.length < 2048, `Expected PowerShell fallback < 2048 chars, got ${psCmdLine.length}`)

  // Verify realistic long Windows paths (120-char and 180-char ASCII + Unicode username) all stay < 2048 chars!
  const psExe = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  for (const samplePath of [
    'C:\\Users\\Administrator\\AppData\\Local\\Temp\\unitflow-r4-abcdef\\state\\.unitflow-launcher-cache\\p-123456789abc.json',
    'C:\\Users\\Administrator\\' + 'nested\\'.repeat(16) + '.unitflow-launcher-cache\\p-123456789abc.json',
    "C:\\Users\\O'Brien\\AppData\\Local\\Temp\\state\\.unitflow-launcher-cache\\p-123456789abc.json",
    'C:\\Users\\测试用户\\AppData\\Local\\Temp\\state\\.unitflow-launcher-cache\\p-123456789abc.json',
  ]) {
    const vec = buildPowerShellFallbackCommand(psExe, Buffer.from(samplePath, 'utf8').toString('base64'))
    const line = windowsCommandLine(vec)
    assert.ok(line.length < 2048, `PowerShell fallback exceeded 2048 chars (${line.length}) for path: ${samplePath}`)
    assert.ok(!vec.includes('-File'))
  }

  // Verify staged JSON includes exact base64 binary payload `b` and decoded PowerShell invokes WindowsLauncher.Run($c.b).
  const saved = JSON.parse(fs.readFileSync(stagedJsonPath, 'utf8'))
  assert.equal(saved.b, encodeLauncherPayload(spec))
  assert.equal(saved.commandLine, hugeCommandLine)
  const decodedPs = Buffer.from(psVec[7], 'base64').toString('utf16le')
  assert.match(decodedPs, /\[UnitFlow\.WindowsLauncher\]::Run\(\$c\.b\)/)
  assert.match(decodedPs, /\$env:UNITFLOW_WIN_CS/)
  assert.match(decodedPs, /Add-Type \(\$f::ReadAllText\(\$s\)\)/)

  // Verify WindowsLauncher.cs exposes public static int Run(string base64Payload).
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.match(cs, /public static int Run\(string base64Payload\)/)
  assert.match(cs, /return RunBinary\(Convert\.FromBase64String\(base64Payload\)\);/)
})

// ---------------------------------------------------------------------------
// [R4 P2 #19] Windows launcher NEVER deletes arbitrary / unverified input
// files passed to --payload-file on failure; only deletes launcher-staged
// payload files verified to be non-symlink, inside .unitflow-launcher-cache
// with matching basename, AND containing __unitflowStagedPayload === 'v1'.
// ---------------------------------------------------------------------------
test('[R4 P2 #19] Windows launcher never deletes unrelated non-staged files passed to --payload-file', t => {
  const fx = tempFixture(t)
  const winPolicyBase = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: 'C:\\work',
    probeRoot: fx.state,
    directories: ['C:\\state'],
    declaredDirectories: ['C:\\state'],
    absentDirectories: ['C:\\work\\absent'],
    locations: [],
    privateFiles: [],
    readPaths: [],
    excluded: [],
  }
  const stagedSpec = {
    ...windowsLaunchSpec('mxc-processcontainer', winPolicyBase),
    tier: 'restricted-token-acl-job',
    absentDirectories: ['C:\\work\\absent'],
  }
  const argv = ['cmd.exe', '/d', '/c', 'exit', '0']

  // Positive check: stageWindowsOuterPayload creates .unitflow-launcher-cache/outer-payload-<uuid>.json
  // with __unitflowStagedPayload: 'v1', and CLI cleans it up after validating all three checks.
  const legitStaged = stageWindowsOuterPayload(stagedSpec, argv)
  assert.equal(isStagedOuterPayloadPath(legitStaged), true)
  assert.equal(path.basename(path.dirname(legitStaged)), '.unitflow-launcher-cache')
  assert.match(path.basename(legitStaged), /^outer-payload-[0-9a-f-]+\.json$/)
  assert.equal(JSON.parse(fs.readFileSync(legitStaged, 'utf8')).__unitflowStagedPayload, 'v1')
  const legitCli = spawnSync(process.execPath, [native('windows.mjs'), '--payload-file', legitStaged], { encoding: 'utf8' })
  assert.equal(legitCli.status, 125)
  assert.match(legitCli.stderr, /cannot protect absent declared private directories/)
  assert.equal(fs.existsSync(legitStaged), false, 'Legitimately staged outer payload must still be cleaned up')

  // Negative checks: ALL of these MUST fail closed (exit 125) and NEVER delete the input file!
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  fs.mkdirSync(cacheDir, { recursive: true })
  const preserveCases = [
    {
      name: 'plain text user file outside cache (invalid JSON)',
      file: path.join(fx.base, 'user-important-notes.txt'),
      content: 'DO NOT DELETE MY IMPORTANT NOTES\n',
    },
    {
      name: 'valid JSON without staging marker outside cache',
      file: path.join(fx.base, 'outer-payload-11111111-2222-4333-8444-555555555555.json'),
      content: JSON.stringify({ version: 1, spec: stagedSpec, argv }),
    },
    {
      name: 'valid JSON WITH staging marker but outside .unitflow-launcher-cache',
      file: path.join(fx.base, 'outer-payload-22222222-2222-4333-8444-555555555555.json'),
      content: JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, spec: stagedSpec, argv }),
    },
    {
      name: 'valid JSON WITH staging marker inside cache but wrong basename',
      file: path.join(cacheDir, 'unrelated-config.json'),
      content: JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, spec: stagedSpec, argv }),
    },
    {
      name: 'matching cache path + basename but invalid JSON',
      file: path.join(cacheDir, 'outer-payload-33333333-2222-4333-8444-555555555555.json'),
      content: '{not-valid-json',
    },
    {
      name: 'matching cache path + basename + valid JSON but missing __unitflowStagedPayload marker',
      file: path.join(cacheDir, 'outer-payload-44444444-2222-4333-8444-555555555555.json'),
      content: JSON.stringify({ version: 1, spec: stagedSpec, argv }),
    },
  ]

  for (const tc of preserveCases) {
    fs.writeFileSync(tc.file, tc.content, { mode: 0o600 })
    let validatedCalled = false
    assert.throws(() => readWindowsOuterPayload(tc.file, () => { validatedCalled = true }))
    assert.equal(validatedCalled, false, `onValidated must NOT fire for: ${tc.name}`)

    const res = spawnSync(process.execPath, [native('windows.mjs'), '--payload-file', tc.file], { encoding: 'utf8' })
    assert.equal(res.status, 125, `Expected exit 125 for: ${tc.name}`)
    assert.equal(fs.existsSync(tc.file), true, `File MUST NOT be deleted for: ${tc.name}`)
    assert.equal(fs.readFileSync(tc.file, 'utf8'), tc.content, `File content must stay untouched for: ${tc.name}`)
  }

  // Symlink & hardlink inside .unitflow-launcher-cache with matching basename pointing to a valid staged file:
  // MUST fail closed and delete NEITHER the link NOR the target!
  if (process.platform !== 'win32') {
    const targetFile = path.join(fx.base, 'precious-target.json')
    const validBody = JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, spec: stagedSpec, argv })
    fs.writeFileSync(targetFile, validBody, { mode: 0o600 })

    const sym = path.join(cacheDir, 'outer-payload-55555555-2222-4333-8444-555555555555.json')
    fs.symlinkSync(targetFile, sym)
    const symRes = spawnSync(process.execPath, [native('windows.mjs'), '--payload-file', sym], { encoding: 'utf8' })
    assert.equal(symRes.status, 125)
    assert.equal(fs.existsSync(targetFile), true, 'Symlink target must not be deleted')
    assert.equal(fs.lstatSync(sym).isSymbolicLink(), true, 'Rejected symlink must not be deleted')

    const hard = path.join(cacheDir, 'outer-payload-66666666-2222-4333-8444-555555555555.json')
    fs.linkSync(targetFile, hard)
    const hardRes = spawnSync(process.execPath, [native('windows.mjs'), '--payload-file', hard], { encoding: 'utf8' })
    assert.equal(hardRes.status, 125)
    assert.equal(fs.existsSync(targetFile), true, 'Hardlink target must not be deleted')
    assert.equal(fs.existsSync(hard), true, 'Rejected hardlink must not be deleted')
  }
})
