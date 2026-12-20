// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { windowsLaunchSpec } from '../platform/sandbox.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import {
  LAUNCHER_PAYLOAD_MAGIC,
  buildPowerShellFallbackCommand,
  buildPowerShellFallbackLaunch,
  encodeLauncherPayload,
  encodeLauncherPayloadBuffer,
  isStagedInnerPayloadPath,
  isStagedOuterPayloadPath,
  readWindowsOuterPayload,
  resolveWindowsLauncherCommand,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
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


const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))

function tempFixture(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'unitflow-astra-r5-')))
  t.after(() => __ufWinSafeRm(base))
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace)
  fs.mkdirSync(state)
  return { base, workspace, state }
}

// ---------------------------------------------------------------------------
// [R5 P1 #5 & P2 #14] WindowsLauncher.cs verifies verbatim preservation of
// unrelated ACEs, skips workspace DACL mutation when existing DACL already
// grants restricted access, and preserves original NULL DACLs on 1 -> 0
// cleanup only when no unrelated ACEs exist.
// ---------------------------------------------------------------------------
test('[R5 P1 #5 & P2 #14] WindowsLauncher.cs snapshots unrelated ACEs, skips redundant workspace DACL writes, and preserves NULL DACL', () => {
  const source = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // [R5 P1 #5] Snapshot unrelated ACEs before writing and verify ALL remain verbatim after write.
  assert.match(source, /static List<byte\[\]> SnapshotUnrelatedAces\(IntPtr acl, IntPtr targetSid, byte targetAceType\)/)
  assert.match(source, /static bool AllUnrelatedAcesPreserved\(List<byte\[\]> beforeAces, List<byte\[\]> afterAces\)/)
  assert.match(source, /beforeUnrelatedAces = SnapshotUnrelatedAces\(oldDacl, sidPtr, targetAceType\);/)
  assert.match(source, /List<byte\[\]> afterUnrelatedAces = SnapshotUnrelatedAces\(verifyDacl, sidPtr, targetAceType\);/)
  assert.match(source, /if \(\(add \? nowPresent : !nowPresent\) && AllUnrelatedAcesPreserved\(beforeUnrelatedAces, afterUnrelatedAces\)\) return;/)

  // [R5 P1 #5] Explicitly documents that NTFS / Win32 has no atomic single-ACE CAS syscall.
  assert.match(source, /no atomic single-ACE compare-and-swap DACL syscall/)

  // [R5 P1 #5] Skips workspace DACL mutation on restricted-token-acl-job when existing DACL already grants access.
  assert.match(source, /static bool DaclAlreadyGrantsRestrictedAccess\(string path, FileSystemRights requiredRights, SecurityIdentifier invocationSid\)/)
  assert.match(source, /(?:bool )?skipWorkspaceAcl = !app && DaclAlreadyGrantsRestrictedAccess\(workspace, workspaceRights, principal\);/)
  assert.match(source, /if \(!skipWorkspaceAcl\)\s*\{?\s*(?:string wsFid =[^;]+;\s*)?ChangeRule\(workspace, principal, workspaceRights, AccessControlType\.Allow, true/)
  assert.match(source, /if \(!skipWorkspaceAcl\) \{[\s\S]*ChangeRule\(workspace, sid,[\s\S]*workspaceWasNullDacl\);/)

  // [R5 P2 #14] NULL DACL detection (oldDacl == IntPtr.Zero), persistence in SharedPathState + journal,
  // and true NULL DACL restore (pDacl = IntPtr.Zero) ONLY when no unrelated ACEs exist.
  assert.match(source, /static bool IsNullDacl\(string path\)/)
  assert.match(source, /return dacl == IntPtr\.Zero;/)
  assert.match(source, /public bool WasNullDacl;/)
  assert.match(source, /"\\"wasNullDacl\\":/)
  assert.match(source, /else if \(key == "wasNullDacl"\) state\.WasNullDacl = ReadBool\(\);/)
  assert.match(source, /state\.WasNullDacl = IsNullDacl\(workspace\);/)
  assert.match(source, /if \(!add && oldDacl == IntPtr\.Zero\) return;/)
  assert.match(source, /if \(!add && restoreNullDaclIfEmpty && beforeUnrelatedAces\.Count == 0 && GetAclAceCount\(writeAcl\) == 0\)/)
  assert.match(source, /wroteNullDacl = true;[\s\S]*SetSecurityInfo\(handle, SE_FILE_OBJECT, secInfo,\s*IntPtr\.Zero, IntPtr\.Zero, IntPtr\.Zero, IntPtr\.Zero\)/)

  // Never calls Directory/File.SetAccessControl and keeps strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(source, /SetAccessControl/)
  assert.doesNotMatch(source, /\$"/)
  assert.doesNotMatch(source, /\?\./)
  assert.doesNotMatch(source, /\bout var\b/)
  assert.equal((source.match(/\{/g) || []).length, (source.match(/\}/g) || []).length)
})

// ---------------------------------------------------------------------------
// [R5 P1 #6 & P2 #13] Shared grants directory uses sticky-dir ACL (zero
// Authenticated Users: Modify), per-workspace state files use workspace-owner
// protected DACLs + pre-trust owner/ACL verification, and BOTH directory and
// Global\ mutex fail closed with ZERO silent %PUBLIC% / per-user / Local\ split.
// ---------------------------------------------------------------------------
test('[R5 P1 #6 & P2 #13] WindowsLauncher.cs enforces sticky shared dir, workspace-owner state ACLs, and canonical fail-closed Global mutex/dir', () => {
  const source = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // [R5 P1 #6] ZERO Authenticated Users: Modify on shared grants directory!
  const stickyFn = source.match(/static DirectorySecurity BuildStickySharedGrantsDirSecurity\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(stickyFn, 'BuildStickySharedGrantsDirSecurity must exist')
  assert.match(stickyFn[0], /ds\.SetAccessRuleProtection\(true, false\);/)
  assert.match(stickyFn[0], /WellKnownSidType\.LocalSystemSid[\s\S]*FileSystemRights\.FullControl/)
  assert.match(stickyFn[0], /WellKnownSidType\.BuiltinAdministratorsSid[\s\S]*FileSystemRights\.FullControl/)
  assert.match(stickyFn[0], /WellKnownSidType\.CreatorOwnerSid[\s\S]*FileSystemRights\.FullControl[\s\S]*PropagationFlags\.InheritOnly/)
  assert.match(stickyFn[0], /WellKnownSidType\.AuthenticatedUserSid, null\),\s*FileSystemRights\.ListDirectory \| FileSystemRights\.CreateFiles \| FileSystemRights\.AppendData \|\s*FileSystemRights\.Traverse \| FileSystemRights\.ReadPermissions \| FileSystemRights\.ReadAttributes \|\s*FileSystemRights\.Synchronize,\s*InheritanceFlags\.None,\s*PropagationFlags\.None/)
  assert.doesNotMatch(stickyFn[0], /FileSystemRights\.Modify/)

  // [R5 P1 #6] Per-workspace state-<hash>.json protected DACL grants ONLY SYSTEM, Administrators, and workspaceOwnerSid!
  const fileSecFn = source.match(/static FileSecurity BuildWorkspaceBoundStateFileSecurity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fileSecFn, 'BuildWorkspaceBoundStateFileSecurity must exist')
  assert.match(fileSecFn[0], /fs\.SetAccessRuleProtection\(true, false\);/)
  assert.match(fileSecFn[0], /WellKnownSidType\.LocalSystemSid/)
  assert.match(fileSecFn[0], /WellKnownSidType\.BuiltinAdministratorsSid/)
  assert.match(fileSecFn[0], /new FileSystemAccessRule\(workspaceOwnerSid, FileSystemRights\.FullControl, AccessControlType\.Allow\)/)
  assert.doesNotMatch(fileSecFn[0], /AuthenticatedUserSid|WorldSid|BuiltinUsersSid/)

  // [R5 P1 #6 / R8 #20] Existing shared grants dir and state-<hash>.json are verified BEFORE trusting!
  assert.match(source, /static void VerifySharedGrantsDirectorySecurity\(string grantsDir\)/)
  assert.match(source, /static void VerifyTrustedSharedStateFile\(string file, SecurityIdentifier workspaceOwnerSid\)/)
  assert.match(source, /if \(!IsTrustedOwnerOrWriterSid\(fileOwner, currentUserSid, workspaceOwnerSid\)\)[\s\S]*throw new IOException\("Untrusted shared sandbox state file owner:/)
  assert.match(source, /if \(daclPtr == IntPtr\.Zero\)[\s\S]*throw new IOException\("Shared sandbox state file has untrusted NULL DACL"\)/)
  assert.match(source, /if \(IsBroadUntrustedPrincipal\(acePrincipal\) \|\|[\s\S]*!IsTrustedOwnerOrWriterSid\(acePrincipal, currentUserSid, workspaceOwnerSid\)\)/)
  assert.match(source, /VerifyTrustedSharedStateFile\(file, workspaceOwnerSid\);/)
  assert.match(source, /VerifySharedGrantsDirectorySecurity\(grantsDir\);/)

  // [R5 P2 #13 / R8 #20] Prefer admin-owned %ProgramData%\UnitFlow\grants (NO %PUBLIC% fallback);
  // only allow verified per-user fallback when !needsIntegrityLabelLock or workspace is self-owned,
  // and fail closed for cross-account writable Restricted-Token workspaces.
  const sharedFn = source.match(/static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sharedFn, 'SharedGrantsDirectory must exist')
  assert.match(sharedFn[0], /Environment\.GetFolderPath\(Environment\.SpecialFolder\.CommonApplicationData\)/)
  assert.match(sharedFn[0], /EnsureSharedGrantsDir\(programData\)/)
  assert.doesNotMatch(source, /Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.match(sharedFn[0], /Cross-account writable Restricted-Token workspace requires an administrator-provisioned/)

  // [R5 P2 #13] ONE canonical Global\ mutex ONLY — ZERO silent Local\ fallback!
  const mutexFn = source.match(/static Mutex OpenOrCreateMutex\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(mutexFn, 'OpenOrCreateMutex must exist')
  assert.doesNotMatch(source, /@"Local\\"/)
  assert.match(mutexFn[0], /refusing to split synchronization across namespaces/)

  // Per-invocation .acl journals stay in producer-isolated per-user UserJournalDirectory(userDirectory).
  assert.match(source, /string journalDirectory = UserJournalDirectory\(userDirectory\);/)
  assert.match(source, /string record = Path\.Combine\(journalDirectory, profile \+ "\.acl"\);/)
})

// ---------------------------------------------------------------------------
// [R5 P2 #17] PowerShell fallback command stays constant-length (< 1,500 chars)
// even with 350-char + 17-apostrophe and 500-char + 50-apostrophe paths, passing
// paths via UNITFLOW_WIN_PAYLOAD / UNITFLOW_WIN_CS and scrubbing them in child.
// ---------------------------------------------------------------------------
test('[R5 P2 #17] PowerShell fallback keeps constant length < 1,500 chars for 350+ char quoted paths via env vars', t => {
  const fx = tempFixture(t)
  const psExe = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'

  const pathsToTest = [
    'C:\\s\\.unitflow-launcher-cache\\payload-11111111-2222-4333-8444-555555555555.json',
    'C:\\Users\\Administrator\\' + 'deep\\'.repeat(40) + '.unitflow-launcher-cache\\payload-11111111-2222-4333-8444-555555555555.json',
    // 350+ chars with 17 apostrophes!
    'C:\\Users\\' + "O'Brien's\\".repeat(17) + 'x'.repeat(140) + '\\.unitflow-launcher-cache\\payload-11111111-2222-4333-8444-555555555555.json',
    // 500+ chars with 50 apostrophes!
    'C:\\Users\\' + "a'b\\".repeat(50) + 'z'.repeat(240) + '\\.unitflow-launcher-cache\\payload-11111111-2222-4333-8444-555555555555.json',
    // Long Unicode path with apostrophes!
    'C:\\Users\\' + "测试'路径\\".repeat(30) + '.unitflow-launcher-cache\\payload-11111111-2222-4333-8444-555555555555.json',
  ]
  assert.ok(pathsToTest[2].length >= 350, '350-char fixture must be >= 350 chars')
  assert.ok((pathsToTest[2].match(/'/g) || []).length >= 17, 'fixture must contain >= 17 apostrophes')
  assert.ok(pathsToTest[3].length >= 500, '500-char fixture must be >= 500 chars')

  const longSourcePath = 'C:\\Program Files\\' + "O'Reilly's\\".repeat(25) + 'WindowsLauncher.cs'
  let constantLength = null
  for (const samplePath of pathsToTest) {
    const launch = buildPowerShellFallbackLaunch(psExe, samplePath, longSourcePath)
    const cmdLine = windowsCommandLine(launch.argv)
    assert.ok(cmdLine.length < 1500, `Expected PowerShell command < 1500 chars, got ${cmdLine.length} for ${samplePath.length}-char path`)
    assert.ok(cmdLine.length < 1600)
    assert.equal(launch.env.UNITFLOW_WIN_PAYLOAD, samplePath)
    assert.equal(launch.env.UNITFLOW_WIN_CS, longSourcePath)
    if (constantLength === null) constantLength = cmdLine.length
    else assert.equal(cmdLine.length, constantLength, 'PowerShell fallback command length must be strictly constant regardless of path length/quotes')

    // Backward-compatible buildPowerShellFallbackCommand produces identical argv and attaches non-enumerable .env.
    const compatArgv = buildPowerShellFallbackCommand(psExe, Buffer.from(samplePath, 'utf8').toString('base64'), longSourcePath)
    assert.deepEqual(compatArgv, launch.argv)
    assert.deepEqual(compatArgv.env, launch.env)
    assert.equal(windowsCommandLine(compatArgv).length, constantLength)

    // Decoded PowerShell reads env vars directly and contains ZERO path literals.
    const decoded = Buffer.from(compatArgv[7], 'base64').toString('utf16le')
    assert.match(decoded, /\$p=\$env:UNITFLOW_WIN_PAYLOAD;/)
    assert.match(decoded, /\$s=\$env:UNITFLOW_WIN_CS;/)
    assert.ok(!decoded.includes(samplePath), 'Payload path must NOT be embedded in -EncodedCommand')
    assert.ok(!decoded.includes(longSourcePath), 'WindowsLauncher.cs path must NOT be embedded in -EncodedCommand')
  }

  // resolveWindowsLauncherCommand delivers env via onEnv and .env on returned vector.
  let stagedFile = null
  let deliveredEnv = null
  const psVec = resolveWindowsLauncherCommand({
    policy: {
      tier: 'restricted-token-acl-job',
      workspace: 'C:\\work',
      readOnly: false,
      privateRoots: ['C:\\state'],
      stateDirectory: fx.state,
      readPaths: [],
    },
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: '"C:\\Windows\\System32\\cmd.exe" /d /c echo ' + 'Q'.repeat(32000),
    cwd: 'C:\\work',
    systemRoot: 'C:\\Windows',
    sourcePath: longSourcePath,
    findCompiler: () => null,
    onPayloadFile: f => { stagedFile = f },
    onEnv: e => { deliveredEnv = e },
  })
  assert.equal(windowsCommandLine(psVec).length, constantLength)
  assert.equal(deliveredEnv.UNITFLOW_WIN_PAYLOAD, stagedFile)
  assert.equal(deliveredEnv.UNITFLOW_WIN_CS, longSourcePath)
  assert.deepEqual(psVec.env, deliveredEnv)

  // Both windows.mjs and WindowsLauncher.cs scrub UNITFLOW_WIN_PAYLOAD & UNITFLOW_WIN_CS before workload spawn.
  const winMjs = fs.readFileSync(native('windows.mjs'), 'utf8')
  assert.match(winMjs, /delete childEnv\.UNITFLOW_WIN_PAYLOAD/)
  assert.match(winMjs, /delete childEnv\.UNITFLOW_WIN_CS/)
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.match(cs, /Environment\.SetEnvironmentVariable\("UNITFLOW_WIN_PAYLOAD", null\);/)
  assert.match(cs, /Environment\.SetEnvironmentVariable\("UNITFLOW_WIN_CS", null\);/)
})

// ---------------------------------------------------------------------------
// [R5 P2 #18] Outer & inner payload basename regexes require exact lowercase
// RFC 4122 UUID format (rejecting `outer-payload-a.json`, `payload-a.bin`, etc.)
// and never delete rejected files.
// ---------------------------------------------------------------------------
test('[R5 P2 #18] Payload basename regexes enforce exact lowercase RFC 4122 UUIDs and never delete outer-payload-a.json', t => {
  const fx = tempFixture(t)
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  fs.mkdirSync(cacheDir, { recursive: true })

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

  // Valid staged outer & inner paths match exact RFC 4122 lowercase UUID regex.
  const legitOuter = stageWindowsOuterPayload(stagedSpec, argv)
  assert.equal(isStagedOuterPayloadPath(legitOuter), true)
  assert.match(path.basename(legitOuter), /^outer-payload-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json$/)

  const legitInnerBin = writeLauncherPayloadFile({ stateDirectory: fx.state, content: Buffer.from('test'), extension: 'bin' })
  const legitInnerJson = writeLauncherPayloadFile({ stateDirectory: fx.state, content: '{}', extension: 'json' })
  assert.equal(isStagedInnerPayloadPath(legitInnerBin), true)
  assert.equal(isStagedInnerPayloadPath(legitInnerJson), true)
  assert.match(path.basename(legitInnerBin), /^payload-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.bin$/)
  assert.match(path.basename(legitInnerJson), /^payload-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json$/)

  // Malformed outer payload basenames (single hex char, hyphens only, wrong lengths, uppercase, non-hex) MUST be rejected & NEVER deleted!
  const invalidOuterNames = [
    'outer-payload-a.json',
    'outer-payload-0.json',
    'outer-payload----.json',
    'outer-payload-11111111-2222-4333-8444-55555555555.json',
    'outer-payload-11111111-2222-4333-8444-5555555555555.json',
    'outer-payload-11111111-2222-4333-8444-55555555555A.json',
    'outer-payload-11111111-2222-4333-8444-55555555555g.json',
    'outer-payload-11111111222243338444555555555555.json',
  ]
  const validOuterContent = JSON.stringify({
    __unitflowStagedPayload: 'v1',
    version: 1,
    spec: stagedSpec,
    argv,
  })
  for (const badName of invalidOuterNames) {
    const file = path.join(cacheDir, badName)
    fs.writeFileSync(file, validOuterContent, { mode: 0o600 })
    assert.equal(isStagedOuterPayloadPath(file), false, `Must reject invalid outer name: ${badName}`)
    let validated = false
    assert.throws(() => readWindowsOuterPayload(file, () => { validated = true }), /not in launcher cache/)
    assert.equal(validated, false)

    const res = spawnSync(process.execPath, [native('windows.mjs'), '--payload-file', file], { encoding: 'utf8' })
    assert.equal(res.status, 125, `CLI must reject ${badName} with exit 125`)
    assert.equal(fs.existsSync(file), true, `CLI MUST NOT delete rejected file ${badName}`)
    assert.equal(fs.readFileSync(file, 'utf8'), validOuterContent)
  }

  // Malformed inner payload basenames MUST also be rejected.
  for (const badInner of [
    'payload-a.bin',
    'payload-a.json',
    'p-123456789abc.bin',
    'p-123456789abc.json',
    'payload-11111111-2222-4333-8444-55555555555A.bin',
    'payload-11111111-2222-4333-8444-555555555555.txt',
  ]) {
    assert.equal(isStagedInnerPayloadPath(path.join(cacheDir, badInner)), false, `Must reject invalid inner name: ${badInner}`)
  }

  // WindowsLauncher.cs uses the exact same lowercase RFC 4122 UUID regex for binary payloads (anchored strictly with \A...\z).
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.match(cs, /\\Apayload-\[0-9a-f\]\{8\}-\[0-9a-f\]\{4\}-\[0-9a-f\]\{4\}-\[0-9a-f\]\{4\}-\[0-9a-f\]\{12\}\\\.bin\\z/)
})

// ---------------------------------------------------------------------------
// [R5 P2 #19] Binary launcher payload starts with 8-byte "UFWL1BIN" magic and
// WindowsLauncher.cs Main validates path + UUID + magic + framing BEFORE
// setting ownedPayloadFile = true and deleting the input file.
// ---------------------------------------------------------------------------
test('[R5 P2 #19] Binary payload uses UFWL1BIN magic header and WindowsLauncher.cs validates all checks before deleting', t => {
  const fx = tempFixture(t)
  const spec = {
    policy: {
      tier: 'restricted-token-acl-job',
      workspace: 'C:\\work',
      readOnly: true,
      privateRoots: ['C:\\state', 'C:\\keys'],
      stateDirectory: fx.state,
      readPaths: ['C:\\runtime'],
    },
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: '"C:\\Windows\\System32\\cmd.exe" /d /c echo ok',
    cwd: 'C:\\work',
    systemRoot: 'C:\\Windows',
  }

  // 1) encodeLauncherPayloadBuffer prefixes exact 8-byte ASCII magic "UFWL1BIN" before version=1 and framed fields.
  assert.deepEqual(LAUNCHER_PAYLOAD_MAGIC, Buffer.from('UFWL1BIN', 'ascii'))
  assert.equal(LAUNCHER_PAYLOAD_MAGIC.length, 8)
  const buf = encodeLauncherPayloadBuffer(spec)
  assert.equal(buf.subarray(0, 8).toString('ascii'), 'UFWL1BIN')
  assert.equal(buf.readInt32LE(8), 1)
  assert.equal(encodeLauncherPayload(spec), buf.toString('base64'))

  // Full binary round-trip verification after the 8-byte magic header.
  let offset = 8
  const readInt = () => { const v = buf.readInt32LE(offset); offset += 4; return v }
  const readUtf8 = () => { const n = readInt(); const s = buf.subarray(offset, offset + n).toString('utf8'); offset += n; return s }
  const readArray = () => Array.from({ length: readInt() }, () => readUtf8())
  assert.equal(readInt(), 1)
  assert.equal(readUtf8(), spec.policy.tier)
  assert.equal(readUtf8(), spec.policy.workspace)
  assert.equal(buf[offset++], 1)
  assert.deepEqual(readArray(), spec.policy.privateRoots)
  assert.equal(readUtf8(), spec.program)
  assert.equal(readUtf8(), spec.commandLine)
  assert.equal(readUtf8(), spec.cwd)
  assert.equal(readUtf8(), spec.policy.stateDirectory)
  assert.deepEqual(readArray(), spec.policy.readPaths)
  assert.equal(offset, buf.length)

  // 2) Compiled .exe resolution stages payload-<uuid>.bin inside .unitflow-launcher-cache starting with "UFWL1BIN".
  let binFile = null
  const vec = resolveWindowsLauncherCommand({
    ...spec,
    findCompiler: () => 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe',
    compile: (_c, _s, out) => fs.writeFileSync(out, 'MZ-stub'),
    onPayloadFile: f => { binFile = f },
  })
  assert.equal(vec[1], '--payload-file')
  assert.equal(vec[2], binFile)
  assert.equal(isStagedInnerPayloadPath(binFile), true)
  assert.equal(fs.readFileSync(binFile).subarray(0, 8).toString('ascii'), 'UFWL1BIN')

  // 3) WindowsLauncher.cs validates (a) non-reparse regular single-link file in .unitflow-launcher-cache,
  // (b) exact lowercase UUID basename, AND (c) exact "UFWL1BIN" magic + full framed payload
  // BEFORE setting ownedPayloadFile = true and ONLY deletes inside `if (ownedPayloadFile)`!
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.match(cs, /static readonly byte\[\] BinaryPayloadMagic = Encoding\.ASCII\.GetBytes\("UFWL1BIN"\);/)
  assert.match(cs, /static ParsedLauncherPayload ParseBinaryPayload\(byte\[\] raw\)/)
  assert.match(cs, /if \(raw\[i\] != BinaryPayloadMagic\[i\]\)[\s\S]*throw new IOException\("Invalid launcher payload magic header"\);/)
  assert.match(cs, /if \(ms\.Position != ms\.Length\) throw new IOException\("Trailing bytes in launcher payload"\);/)

  const mainFn = cs.match(/public static int Main\(string\[\] args\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(mainFn, 'Main method must exist')
  const body = mainFn[0]
  assert.match(body, /if \(!IsStagedBinaryPayloadPath\(payloadFile\)\)/)
  assert.match(body, /CreateFileW\([\s\S]*GENERIC_READ \| DELETE_ACCESS,[\s\S]*FILE_SHARE_READ \| FILE_SHARE_DELETE,[\s\S]*OPEN_EXISTING,[\s\S]*FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(body, /fileInfo\.NumberOfLinks != 1/)
  assert.match(body, /byte\[\] raw = ReadAllBytesFromHandle\(handle\);/)
  assert.match(body, /parsed = ParseBinaryPayload\(raw\);/)
  assert.match(body, /DeleteValidatedHandle\(handle\);/)

  // Verify exact order in Main: path/UUID check -> CreateFileW -> GetFileInformationByHandle -> ReadAllBytesFromHandle -> ParseBinaryPayload -> DeleteValidatedHandle!
  const idxPath = body.indexOf('IsStagedBinaryPayloadPath(payloadFile)')
  const idxOpen = body.indexOf('CreateFileW(')
  const idxRead = body.indexOf('ReadAllBytesFromHandle(handle)')
  const idxParse = body.indexOf('ParseBinaryPayload(raw)')
  const idxDelete = body.indexOf('DeleteValidatedHandle(handle)')
  assert.ok(idxPath > 0 && idxOpen > idxPath && idxRead > idxOpen && idxParse > idxRead && idxDelete > idxParse,
    'Main MUST validate path, UUID, handle identity, magic, and framing strictly BEFORE identity-bound DeleteValidatedHandle')

  // Strict C# 5.0 syntax & balanced braces check.
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})
