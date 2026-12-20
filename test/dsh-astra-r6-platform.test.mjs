// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import test from 'node:test'
import {
  MXC_MAX_COMMAND_LINE as SANDBOX_MXC_MAX,
  cleanupStagedOuterPayload,
  resolveSandbox,
  sandboxLaunch,
  windowsLaunchSpec,
} from '../platform/sandbox.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import { MXC_MAX_COMMAND_LINE, assertMxcCommandLine } from '../platform/native/mxc.mjs'
import {
  MXC_MAX_COMMAND_LINE as WINDOWS_MXC_MAX,
  WINDOWS_MAX_COMMAND_LINE,
  buildPowerShellFallbackLaunch,
  encodeLauncherPayload,
  encodeLauncherPayloadBuffer,
  isStagedOuterPayloadPath,
  resolveWindowsLauncherCommand,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'
import { buildCompatibilityManifest, loadLines, publishPackArtifacts, recoverPackPublication } from '../scripts/pack-line.mjs'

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
const defaultLinesBySlot = new Map(loadLines().map(line => [line.slot, line]))

function buildTarEntry(name, contentBuf) {
  const header = Buffer.alloc(512, 0)
  header.write(name, 0, 100, 'utf8')
  header.write('0000644\0', 100, 8, 'ascii')
  header.write('0000000\0', 108, 8, 'ascii')
  header.write('0000000\0', 116, 8, 'ascii')
  header.write(contentBuf.length.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
  header.write('00000000000\0', 136, 12, 'ascii')
  header.fill(0x20, 148, 156)
  header[156] = 0x30
  header.write('ustar\0', 257, 6, 'ascii')
  header.write('00', 263, 2, 'ascii')
  let sum = 0
  for (let i = 0; i < 512; i++) sum += header[i]
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  const padLen = (512 - (contentBuf.length % 512)) % 512
  return padLen ? Buffer.concat([header, contentBuf, Buffer.alloc(padLen, 0)]) : Buffer.concat([header, contentBuf])
}

function buildMinimalTgz(files) {
  const chunks = []
  for (const [name, content] of Object.entries(files)) {
    chunks.push(buildTarEntry(name, Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8')))
  }
  chunks.push(Buffer.alloc(1024, 0))
  return gzipSync(Buffer.concat(chunks))
}

function tempFixture(t, prefix = 'dsh-astra-r6-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => __ufWinSafeRm(base))
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace, { mode: 0o755 })
  fs.mkdirSync(state, { mode: 0o700 })
  return { base, workspace, state }
}

function makeStagedPackItem(dir, { slot, version, payload }) {
  const line = defaultLinesBySlot.get(slot)
  const rcMatch = /-rc\.(\d+)$/.exec(version)
  const updateRound = rcMatch ? Math.floor(Number.parseInt(rcMatch[1], 10) / 10) : 0
  const tarball = `dsh-unitflow-${version}.tgz`
  const stagedTarballPath = path.join(dir, `staged-${slot}-${version}-${Math.random().toString(16).slice(2)}.tgz`)
  const pkgJson = {
    name: 'dsh-unitflow',
    version,
    os: ['linux', 'win32', 'darwin'],
    engines: { node: line.nodeRange, dsh: line.dshRange },
  }
  const compatibility = {
    ...buildCompatibilityManifest(pkgJson, line, { updateRound }),
    tarball,
  }
  const tarEntries = {
    'package/package.json': JSON.stringify(pkgJson, null, 2) + '\n',
    'package/DSH-COMPATIBILITY.json': JSON.stringify(compatibility, null, 2) + '\n',
    'package/payload.txt': Buffer.from(payload, 'utf8'),
  }
  if (line.hostPreparation?.script) {
    tarEntries[`package/${line.hostPreparation.script.replace(/^\.\//, '')}`] = '// stub\n'
  }
  const bytesBuf = buildMinimalTgz(tarEntries)
  fs.writeFileSync(stagedTarballPath, bytesBuf)
  const sha256 = createHash('sha256').update(bytesBuf).digest('hex')
  const sha512 = createHash('sha512').update(bytesBuf).digest('hex')
  return {
    slot,
    branch: line.branch,
    host: line.host,
    hosts: [...line.hosts],
    tag: line.tag,
    version,
    dshRange: line.dshRange,
    tarball,
    stagedTarballPath,
    bytes: bytesBuf.length,
    sha256,
    sha512,
    compatibility,
  }
}

// ---------------------------------------------------------------------------
// 1. [DSH R6 #8] Windows sticky grants-directory ACL includes ReadPermissions,
//    ReadAttributes, and Synchronize for Authenticated Users (non-inheriting)
//    so a second standard account can run GetNamedSecurityInfoW(OWNER | DACL).
// ---------------------------------------------------------------------------
test('[DSH R6 #8] BuildStickySharedGrantsDirSecurity grants non-inheriting ReadPermissions + ReadAttributes + Synchronize to Authenticated Users', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const stickyFn = cs.match(/static DirectorySecurity BuildStickySharedGrantsDirSecurity\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(stickyFn, 'BuildStickySharedGrantsDirSecurity must exist')

  assert.match(stickyFn[0], /ds\.SetAccessRuleProtection\(true, false\);/)
  assert.match(
    stickyFn[0],
    /WellKnownSidType\.AuthenticatedUserSid, null\),\s*FileSystemRights\.ListDirectory \| FileSystemRights\.CreateFiles \| FileSystemRights\.AppendData \|\s*FileSystemRights\.Traverse \| FileSystemRights\.ReadPermissions \| FileSystemRights\.ReadAttributes \|\s*FileSystemRights\.Synchronize,\s*InheritanceFlags\.None,\s*PropagationFlags\.None,\s*AccessControlType\.Allow/,
  )
  assert.doesNotMatch(stickyFn[0], /FileSystemRights\.(?:Modify|Write|Delete|ChangePermissions|TakeOwnership|DeleteSubdirectoriesAndFiles)/)

  // Verify exact Win32 bitmask alignment between BuildStickySharedGrantsDirSecurity and AUTH_USERS_STICKY_ALLOWED_MASK:
  // ListDirectory (0x1) | CreateFiles (0x2) | AppendData (0x4) | Traverse (0x20) | ReadAttributes (0x80) | ReadPermissions (0x20000) | Synchronize (0x100000) = 0x001200A7.
  const expectedMask = (0x1 | 0x2 | 0x4 | 0x20 | 0x80 | 0x20000 | 0x100000) >>> 0
  assert.equal(expectedMask, 0x001200A7)
  assert.match(cs, /const uint AUTH_USERS_STICKY_ALLOWED_MASK = 0x001200A7u;/)
})

// ---------------------------------------------------------------------------
// 2. [DSH R6 #20 / R8 #20] VerifySharedGrantsDirectorySecurity validates
//    strict admin/SYSTEM owner and inspects EVERY ACCESS_ALLOWED_ACE_TYPE,
//    rejecting named standard accounts with Modify/Write/Delete/ChangePermissions.
// ---------------------------------------------------------------------------
test('[DSH R6 #20] VerifySharedGrantsDirectorySecurity validates strict admin/SYSTEM owner and rejects arbitrary named non-admin writers', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const verifyFn = cs.match(/static void VerifySharedGrantsDirectorySecurity\(string grantsDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFn, 'VerifySharedGrantsDirectorySecurity must exist')
  const body = verifyFn[0]

  // Must validate ownerPtr is non-null, valid, and strictly in { LocalSystemSid, BuiltinAdministratorsSid } (R8 #20)!
  assert.match(body, /if \(ownerPtr == IntPtr\.Zero \|\| !IsValidSid\(ownerPtr\)\)[\s\S]*throw new IOException\("Shared sandbox grants directory has invalid owner SID"\);/)
  assert.match(body, /var dirOwner = new SecurityIdentifier\(ownerPtr\);/)
  assert.match(
    body,
    /bool trustedDirOwner =\s*dirOwner\.IsWellKnown\(WellKnownSidType\.LocalSystemSid\) \|\|\s*dirOwner\.IsWellKnown\(WellKnownSidType\.BuiltinAdministratorsSid\);\s*if \(!trustedDirOwner\)[\s\S]*throw new IOException\("Shared sandbox grants directory has untrusted non-admin owner:/,
  )

  // Must NOT skip trustees outside IsBroadUntrustedPrincipal!
  assert.doesNotMatch(body, /if \(!IsBroadUntrustedPrincipal\(acePrincipal\)\) continue;/)

  // Must fail closed on GetAce error, unsupported ACE type, or invalid ACE SID.
  assert.match(body, /if \(!GetAce\(daclPtr, i, out acePtr\)\)[\s\S]*throw new IOException/)
  assert.match(body, /if \(header\.AceType != ACCESS_ALLOWED_ACE_TYPE \|\| header\.AceSize < 16\)[\s\S]*throw new IOException/)
  assert.match(body, /if \(!IsValidSid\(aceSid\)\)[\s\S]*throw new IOException/)

  // Allow FullControl ONLY for LocalSystemSid, BuiltinAdministratorsSid, and inherit-only CreatorOwnerSid.
  assert.match(body, /acePrincipal\.IsWellKnown\(WellKnownSidType\.LocalSystemSid\) \|\|\s*acePrincipal\.IsWellKnown\(WellKnownSidType\.BuiltinAdministratorsSid\)/)
  assert.match(body, /if \(acePrincipal\.IsWellKnown\(WellKnownSidType\.CreatorOwnerSid\)\)[\s\S]*if \(\(header\.AceFlags & INHERIT_ONLY_ACE\) == 0\)[\s\S]*throw new IOException/)

  // AuthenticatedUserSid: strictly non-inheriting & masked to AUTH_USERS_STICKY_ALLOWED_MASK only.
  assert.match(
    body,
    /if \(acePrincipal\.IsWellKnown\(WellKnownSidType\.AuthenticatedUserSid\)\)[\s\S]*if \(inheritedByChildren \|\| \(header\.AceFlags & INHERIT_ONLY_ACE\) != 0\)[\s\S]*throw new IOException[\s\S]*if \(\(expandedMask & ~AUTH_USERS_STICKY_ALLOWED_MASK\) != 0 \|\| \(rawMask & 0x50000000u\) != 0\)[\s\S]*throw new IOException/,
  )

  // EVERY other SID (including any named standard account): reject ANY mutating right!
  assert.match(body, /if \(\(expandedMask & SHARED_DIR_NON_ADMIN_MUTATE_MASK\) != 0 \|\| \(rawMask & 0x50000000u\) != 0\)[\s\S]*throw new IOException\("Shared sandbox grants directory grants mutating access to non-admin principal:/)

  // Verify bitmask semantics for SHARED_DIR_NON_ADMIN_MUTATE_MASK (0x030D0156u):
  assert.match(cs, /const uint SHARED_DIR_NON_ADMIN_MUTATE_MASK = 0x030D0156u;/)
  const mutateMask = 0x030D0156
  const FILE_READ_AND_EXECUTE = 0x001200A9 // ReadData|ReadEA|Traverse|ReadAttributes|ReadPermissions|Synchronize
  const FILE_MODIFY = 0x001301BF
  const FILE_WRITE_DATA = 0x00000002
  const FILE_APPEND_DATA = 0x00000004
  const FILE_WRITE_EA = 0x00000010
  const FILE_DELETE_CHILD = 0x00000040
  const FILE_WRITE_ATTRIBUTES = 0x00000100
  const DELETE = 0x00010000
  const WRITE_DAC = 0x00040000
  const WRITE_OWNER = 0x00080000
  assert.equal(FILE_READ_AND_EXECUTE & mutateMask, 0, 'Pure read-only inspection ACE must be harmlessly allowed')
  for (const dangerous of [FILE_MODIFY, FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER]) {
    assert.notEqual(dangerous & mutateMask, 0, `Mutating right 0x${dangerous.toString(16)} MUST be rejected for named non-admin account`)
  }
})

// ---------------------------------------------------------------------------
// 3. [DSH R6 #7] Handle-pinned OCC DACL mutation & eliminating unnecessary
//    workspace / external-privateRoots DACL writes in WindowsLauncher.cs.
// ---------------------------------------------------------------------------
test('[DSH R6 #7] ChangeRule uses pinned CreateFileW handle + ChangeTime/GetSecurityInfo OCC + SetSecurityInfo and AppContainer skips external privateRoots Deny', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const changeFn = cs.match(/static void ChangeRule\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(changeFn, 'ChangeRule must exist')
  const body = changeFn[0]

  // Must open a single pinned handle with READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES and FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
  assert.match(
    body,
    /CreateFileW\(\s*path,\s*READ_CONTROL \| WRITE_DAC \| FILE_READ_ATTRIBUTES,\s*FILE_SHARE_READ \| FILE_SHARE_WRITE \| FILE_SHARE_DELETE,\s*IntPtr\.Zero,\s*OPEN_EXISTING,\s*FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT,\s*IntPtr\.Zero\)/,
  )
  // Must verify handle is NOT a reparse point via GetFileInformationByHandle.
  assert.match(body, /GetFileInformationByHandle\(handle, out handleInfo\)/)
  assert.match(body, /\(handleInfo\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0[\s\S]*Reparse point in sandbox grant/)

  // Must NEVER use path-based GetNamedSecurityInfoW / SetNamedSecurityInfoW inside ChangeRule!
  assert.doesNotMatch(body, /GetNamedSecurityInfoW/)
  assert.doesNotMatch(body, /SetNamedSecurityInfoW/)

  // Must snapshot ChangeTime + GetSecurityInfo(handle), build writeAcl, re-verify ChangeTime & exact unrelated ACEs right before SetSecurityInfo(handle), and post-verify!
  assert.match(body, /GetFileInformationByHandleEx\(handle, FileBasicInfo, out beforeBasic, basicInfoSize\)/)
  assert.match(body, /GetSecurityInfo\(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,\s*out owner, out group, out oldDacl, out sacl, out sd\)/)
  assert.match(body, /GetFileInformationByHandleEx\(handle, FileBasicInfo, out preWriteBasic, basicInfoSize\)/)
  assert.match(body, /if \(preWriteBasic\.ChangeTime != beforeBasic\.ChangeTime\)/)
  assert.match(body, /DaclAcesExactMatch\(beforeUnrelatedAces, SnapshotUnrelatedAces\(preWriteDacl, sidPtr, targetAceType\)\)/)
  assert.match(body, /if \(occConflict\) continue;/)
  assert.match(body, /SetSecurityInfo\(handle, SE_FILE_OBJECT, secInfo,[\s\S]*writeAcl/)
  assert.match(body, /GetSecurityInfo\(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,\s*out vOwner, out vGroup, out verifyDacl, out vSacl, out verifySd\)/)

  // Verify exact OCC ordering: beforeBasic -> SetEntriesInAclW -> preWriteBasic -> occConflict retry -> SetSecurityInfo -> post-write verify!
  const idxBefore = body.indexOf('GetFileInformationByHandleEx(handle, FileBasicInfo, out beforeBasic')
  const idxBuild = body.indexOf('SetEntriesInAclW(1, ref ea, oldDacl, out localFreeAcl)')
  const idxPreWrite = body.indexOf('GetFileInformationByHandleEx(handle, FileBasicInfo, out preWriteBasic')
  const idxConflict = body.indexOf('if (occConflict) continue;')
  const idxSet = body.indexOf('SetSecurityInfo(handle, SE_FILE_OBJECT, secInfo,')
  const idxVerify = body.indexOf('out verifyDacl, out vSacl, out verifySd')
  assert.ok(
    idxBefore > 0 && idxBuild > idxBefore && idxPreWrite > idxBuild && idxConflict > idxPreWrite && idxSet > idxConflict && idxVerify > idxSet,
    'ChangeRule MUST execute handle-pinned OCC re-verification strictly after building writeAcl and before SetSecurityInfo',
  )

  // Must skip Allow mutation when existing DACL is NULL or already grants the required rights to sid!
  assert.match(body, /if \(add && type == AccessControlType\.Allow && oldDacl == IntPtr\.Zero\) return;/)
  assert.match(body, /if \(DaclGrantsSidSet\(oldDacl, dir, ExpandGenericFileRights\(unchecked\(\(uint\)rights\)\), sidOnly, sidOnly\)\)/)

  // Shared EffectiveDeniedRoots (used by both PreflightDeniedPaths and Provision) skips external privateRoots ONLY when proven LPAC-inaccessible (R7 #22 & Pi R4 #9).
  const effFn = cs.match(/static string\[\] EffectiveDeniedRoots\([\s\S]*?\n    \}/)
  assert.ok(effFn, 'EffectiveDeniedRoots must exist')
  assert.match(effFn[0], /if \(app && !insideGranted && IsExternalTreeProvenInaccessibleToLpac\(deniedRoot, principal\)\)/)
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn, 'Provision must exist')
  assert.match(cs, /string\[\] effectiveDenied = EffectiveDeniedRoots\(app, workspace, readPaths, denied, principal\);\s*PreflightDeniedPaths\(effectiveDenied\);\s*Provision\([\s\S]*effectiveDenied, readPaths\);/)

  // Honest documentation of Win32 kernel limitation vs Tier 1 mxc-processcontainer.
  assert.match(cs, /no atomic single-ACE compare-and-swap DACL syscall/)
  assert.match(cs, /Tier 1 \(mxc-processcontainer\) performs ZERO workspace DACL mutations/)
})

// ---------------------------------------------------------------------------
// 4. [Pi R3 #19] Validate FULL staged binary/JSON payload BEFORE identity-bound
//    handle deletion via SetFileInformationByHandle(FileDispositionInfo).
// ---------------------------------------------------------------------------
test('[Pi R3 #19] WindowsLauncher.cs & PowerShell fallback fully validate staged payloads before identity-bound SetFileInformationByHandle deletion', t => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 4A) P/Invoke declarations for FileDispositionInfo (1-byte UnmanagedType.U1) + SetFileInformationByHandle + ReadFile.
  assert.match(cs, /const int FileDispositionInfo = 4;/)
  assert.match(cs, /struct FileDispositionInfoData\s*\{\s*\[MarshalAs\(UnmanagedType\.U1\)\]\s*public bool DeleteFile;\s*\}/)
  assert.match(cs, /static extern bool SetFileInformationByHandle\(SafeFileHandle hFile, int fileInformationClass,\s*ref FileDispositionInfoData fileInformation, uint bufferSize\);/)
  assert.match(cs, /static void DeleteValidatedHandle\(SafeFileHandle handle\)[\s\S]*new FileDispositionInfoData \{ DeleteFile = true \}[\s\S]*SetFileInformationByHandle\(handle, FileDispositionInfo, ref disp/)

  // 4B) Main("--payload-file", path): opens handle with GENERIC_READ | DELETE_ACCESS, ZERO FILE_SHARE_WRITE,
  //     FILE_FLAG_OPEN_REPARSE_POINT -> verifies regular non-reparse single-link on THAT handle -> reads from THAT handle ->
  //     runs FULL ParseBinaryPayload(raw) -> deletes THAT handle via DeleteValidatedHandle(handle) WHILE STILL OPEN!
  const mainFn = cs.match(/public static int Main\(string\[\] args\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(mainFn, 'Main must exist')
  const mainBody = mainFn[0]
  assert.doesNotMatch(mainBody, /File\.ReadAllBytes/)
  assert.doesNotMatch(mainBody, /File\.Delete/)
  assert.doesNotMatch(mainBody, /FILE_SHARE_WRITE/)
  assert.match(
    mainBody,
    /CreateFileW\(\s*payloadFile,\s*GENERIC_READ \| DELETE_ACCESS,\s*FILE_SHARE_READ \| FILE_SHARE_DELETE,\s*IntPtr\.Zero,\s*OPEN_EXISTING,\s*FILE_FLAG_OPEN_REPARSE_POINT,\s*IntPtr\.Zero\)/,
  )
  assert.match(mainBody, /GetFileInformationByHandle\(handle, out fileInfo\)/)
  assert.match(mainBody, /fileInfo\.NumberOfLinks != 1/)
  assert.match(mainBody, /byte\[\] raw = ReadAllBytesFromHandle\(handle\);/)
  assert.match(mainBody, /parsed = ParseBinaryPayload\(raw\);/)
  assert.match(mainBody, /DeleteValidatedHandle\(handle\);/)

  // 4C) ConsumeJson(string payloadFile) for PowerShell fallback: opens handle with GENERIC_READ | DELETE_ACCESS,
  //     ZERO FILE_SHARE_WRITE -> verifies payload-<uuid>.json in .unitflow-launcher-cache + regular single-link non-reparse ->
  //     parses complete JSON structure + full ParseBinaryPayload on base64 "b" -> ONLY THEN deletes THAT handle!
  const consumeFn = cs.match(/public static string ConsumeJson\(string payloadFile\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(consumeFn, 'ConsumeJson must exist')
  const consumeBody = consumeFn[0]
  assert.doesNotMatch(consumeBody, /FILE_SHARE_WRITE/)
  assert.doesNotMatch(consumeBody, /File\.Delete/)
  assert.match(consumeBody, /IsStagedJsonPayloadPath\(payloadFile\)/)
  assert.match(consumeBody, /ReadAllBytesFromHandle\(handle\)/)
  assert.match(consumeBody, /ReadStagedJsonPayloadBase64\(\)/)
  assert.match(consumeBody, /ParseBinaryPayload\(Convert\.FromBase64String\(b64\)\);/)
  assert.match(consumeBody, /DeleteValidatedHandle\(handle\);/)
  const idxJsonParse = consumeBody.indexOf('ReadStagedJsonPayloadBase64()')
  const idxBinParse = consumeBody.indexOf('ParseBinaryPayload(Convert.FromBase64String(b64))')
  const idxJsonDelete = consumeBody.indexOf('DeleteValidatedHandle(handle)')
  assert.ok(idxJsonParse > 0 && idxBinParse > idxJsonParse && idxJsonDelete > idxBinParse,
    'ConsumeJson MUST run complete JSON + full binary ParseBinaryPayload validation strictly BEFORE DeleteValidatedHandle')

  // 4D) PowerShell fallback command in windows.mjs: NEVER unconditionally deletes in finally, stays < 1,500 chars,
  //     and routes deletion through [UnitFlow.WindowsLauncher]::ConsumeJson($p) after full validation!
  const psExe = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  const { argv } = buildPowerShellFallbackLaunch(
    psExe,
    'C:\\state\\.unitflow-launcher-cache\\payload-11111111-2222-4333-8444-555555555555.json',
    'C:\\app\\WindowsLauncher.cs',
  )
  const cmdLine = windowsCommandLine(argv)
  assert.ok(cmdLine.length < 1500, `Expected PowerShell command < 1500 chars, got ${cmdLine.length}`)
  const decodedPs = Buffer.from(argv[7], 'base64').toString('utf16le')
  assert.doesNotMatch(decodedPs, /finally\s*\{[\s\S]*Delete/, 'PowerShell fallback MUST NOT unconditionally delete payload in finally')
  assert.doesNotMatch(decodedPs, /\$f::Delete/)
  assert.match(decodedPs, /\$c=@\{b=\[UnitFlow\.WindowsLauncher\]::ConsumeJson\(\$p\)\};/)
  assert.match(decodedPs, /exit \[UnitFlow\.WindowsLauncher\]::Run\(\$c\.b\)/)

  // Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})

// ---------------------------------------------------------------------------
// 5. [DSH R6 #21] MXC & Windows command-line guard enforces 32,766 UTF-16 max
//    (CreateProcessW 32,767 limit INCLUDES the terminating NUL '\0').
// ---------------------------------------------------------------------------
test('[DSH R6 #21] MXC and Windows command-line guard accepts 32,766 UTF-16 code units and rejects 32,767 with MXC_COMMAND_TOO_LONG', t => {
  const fx = tempFixture(t, 'dsh-r6-mxc-limit-')
  assert.equal(MXC_MAX_COMMAND_LINE, 32766)
  assert.equal(SANDBOX_MXC_MAX, 32766)
  assert.equal(WINDOWS_MXC_MAX, 32766)
  assert.equal(WINDOWS_MAX_COMMAND_LINE, 32766)

  const mxcPolicy = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: fx.workspace,
    probeRoot: fx.state,
    directories: [fx.state],
    declaredDirectories: [fx.state],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
    readPaths: [],
    excluded: [],
  }
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  const listCache = () => fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir) : []

  const baseLen = windowsCommandLine(['cmd.exe', '/c', '']).length
  const arg32766 = 'A'.repeat(32766 - baseLen)
  const argv32766 = ['cmd.exe', '/c', arg32766]
  const argv32767 = ['cmd.exe', '/c', arg32766 + 'B']

  assert.equal(windowsCommandLine(argv32766).length, 32766)
  assert.equal(windowsCommandLine(argv32767).length, 32767)

  // 32,766 passes assertMxcCommandLine and sandboxLaunch.
  assert.equal(assertMxcCommandLine(argv32766).length, 32766)
  const okVec = sandboxLaunch('mxc-processcontainer', mxcPolicy, argv32766)
  assert.equal(cleanupStagedOuterPayload(okVec), true)
  assert.deepEqual(listCache(), [])

  // 32,767 (32,768 with terminating NUL) REJECTS with MXC_COMMAND_TOO_LONG and stages ZERO files!
  assert.throws(
    () => assertMxcCommandLine(argv32767),
    err => err?.code === 'MXC_COMMAND_TOO_LONG' && err.length === 32767 && err.limit === 32766,
  )
  assert.throws(
    () => sandboxLaunch('mxc-processcontainer', mxcPolicy, argv32767),
    err => err?.code === 'MXC_COMMAND_TOO_LONG' && err.length === 32767 && err.limit === 32766,
  )
  assert.deepEqual(listCache(), [])

  // Direct mxc.mjs --payload-file also rejects 32,767 without invoking SDK and cleans up staged file.
  const spec = windowsLaunchSpec('mxc-processcontainer', mxcPolicy)
  const staged32767 = stageWindowsOuterPayload(spec, argv32767)
  const sdk = `export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
    export const run = async () => { throw new Error('SDK must never run for 32767-unit command') }`
  const sdkUrl = 'data:text/javascript,' + encodeURIComponent(sdk)
  const hook = "import {registerHooks} from 'node:module'; registerHooks({resolve(s,c,next){return s==='@microsoft/mxc-sdk/v1'?{url:" +
    JSON.stringify(sdkUrl) + ",shortCircuit:true}:next(s,c)}})"
  const res = spawnSync(
    process.execPath,
    ['--import', 'data:text/javascript,' + encodeURIComponent(hook), native('mxc.mjs'), '--payload-file', staged32767],
    { encoding: 'utf8' },
  )
  assert.equal(res.status, 125)
  assert.match(res.stderr, /MXC_COMMAND_TOO_LONG/)
  assert.doesNotMatch(res.stderr, /SDK must never run/)
  assert.equal(fs.existsSync(staged32767), false)

  // resolveWindowsLauncherCommand also enforces 32,766 max command line and stages ZERO files on 32,767.
  const winSpec = {
    policy: {
      tier: 'restricted-token-acl-job',
      workspace: 'C:\\work',
      readOnly: false,
      privateRoots: ['C:\\state'],
      stateDirectory: fx.state,
      readPaths: [],
    },
    program: 'C:\\Windows\\System32\\cmd.exe',
    cwd: 'C:\\work',
    systemRoot: 'C:\\Windows',
    findCompiler: () => null,
  }
  assert.throws(
    () => resolveWindowsLauncherCommand({ ...winSpec, commandLine: 'X'.repeat(32767) }),
    err => err?.code === 'WINDOWS_COMMAND_TOO_LONG' && err.length === 32767 && err.limit === 32766,
  )
  assert.deepEqual(listCache(), [])
})

// ---------------------------------------------------------------------------
// 6. [DSH R6 #22] Failed pack rolls back tarballs & manifests atomically before
//    releasing the pack lock, and partial merges re-verify on-disk SHA-256.
// ---------------------------------------------------------------------------
test('[DSH R6 #22] publishPackArtifacts rolls back tarball & manifests atomically on ENOSPC/EIO during SHA256SUMS.json rename and re-verifies existing archives on partial merges', t => {
  const fx = tempFixture(t, 'dsh-r6-pack-rollback-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // 6A) Publish slot 0 (v1), then publish slot 0 (v2) with ENOSPC injected on SHA256SUMS.json rename!
  const itemV1 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'TARBALL_V1_BYTES_ORIGINAL' })
  const first = publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [itemV1],
  })
  const tgzPath = path.join(outDir, itemV1.tarball)
  const compatPath = first.compatibilityPath
  const sumsPath = first.manifestPath
  const v1TarballBytes = fs.readFileSync(tgzPath)
  const v1CompatBytes = fs.readFileSync(compatPath)
  const v1SumsBytes = fs.readFileSync(sumsPath)

  const itemV2 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'TARBALL_V2_BYTES_NEW_PAYLOAD_LONGER' })
  const origRename = fs.renameSync
  let injected = false
  const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
    if (!injected && path.basename(String(to)) === 'SHA256SUMS.json') {
      injected = true
      throw Object.assign(new Error('ENOSPC: no space left on device, rename'), { code: 'ENOSPC' })
    }
    return origRename(from, to)
  })
  try {
    assert.throws(
      () => publishPackArtifacts(outDir, {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [itemV2],
      }),
      { code: 'ENOSPC' },
    )
  } finally {
    renameSpy.mock.restore()
  }
  assert.equal(injected, true)
  // Tarball, DSH-COMPATIBILITY.json, and SHA256SUMS.json MUST ALL be rolled back byte-for-byte to v1!
  assert.deepEqual(fs.readFileSync(tgzPath), v1TarballBytes, 'Tarball must roll back to exact v1 bytes')
  assert.deepEqual(fs.readFileSync(compatPath), v1CompatBytes, 'DSH-COMPATIBILITY.json must roll back to exact v1 bytes')
  assert.deepEqual(fs.readFileSync(sumsPath), v1SumsBytes, 'SHA256SUMS.json must remain exact v1 bytes')
  const sumsAfterRollback = JSON.parse(fs.readFileSync(sumsPath, 'utf8'))
  assert.equal(
    createHash('sha256').update(fs.readFileSync(tgzPath)).digest('hex'),
    sumsAfterRollback.packages[0].sha256,
    'Archive and SHA256SUMS.json must remain 100% consistent after failed publish',
  )
  assert.deepEqual(fs.readdirSync(outDir).filter(n => n.endsWith('.tmp') || n.endsWith('.owner')), [])

  // 6B) Persistent ENOSPC on ALL subsequent renameSync calls (even during rollback) -> NEVER truncates archive, retains durable WAL, and recoverPackPublication restores exact v1 bytes!
  {
    const itemV3 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'TARBALL_V3_PERSISTENT_ENOSPC' })
    let hitSums = false
    const persistentSpy = t.mock.method(fs, 'renameSync', (from, to) => {
      if (hitSums || path.basename(String(to)) === 'SHA256SUMS.json') {
        hitSums = true
        throw Object.assign(new Error('ENOSPC: persistent no space left on device'), { code: 'ENOSPC' })
      }
      return origRename(from, to)
    })
    try {
      assert.throws(
        () => publishPackArtifacts(outDir, {
          packageName: 'dsh-unitflow',
          updateRound: 0,
          stagedItems: [itemV3],
        }),
        { code: 'ENOSPC' },
      )
    } finally {
      persistentSpy.mock.restore()
    }
    assert.ok(fs.readFileSync(tgzPath).length > 0, 'Tarball must NEVER be truncated to 0 bytes under persistent ENOSPC')
    assert.equal(fs.existsSync(path.join(outDir, '.pack-tx.json')), true, 'Durable WAL journal must remain intact when rollback renameSync fails')
    const rec = recoverPackPublication(outDir)
    assert.equal(rec.recovered, true)
    assert.equal(rec.action, 'rolled-back')
    assert.deepEqual(fs.readFileSync(tgzPath), v1TarballBytes, 'WAL recovery must restore exact v1 tarball after persistent ENOSPC clears')
    assert.deepEqual(fs.readFileSync(compatPath), v1CompatBytes)
    assert.deepEqual(fs.readFileSync(sumsPath), v1SumsBytes)
  }

  // 6C) Brand-new slot publish failing on SHA256SUMS.json rename -> newly created tarball is unlinked (zero orphan tarballs)!
  {
    const itemSlot1 = makeStagedPackItem(stageDir, { slot: 1, version: '0.1.0-rc.1', payload: 'TARBALL_SLOT1_BRAND_NEW' })
    const slot1Path = path.join(outDir, itemSlot1.tarball)
    let hit = false
    const eioSpy = t.mock.method(fs, 'renameSync', (from, to) => {
      if (!hit && path.basename(String(to)) === 'SHA256SUMS.json') {
        hit = true
        throw Object.assign(new Error('EIO: input/output error'), { code: 'EIO' })
      }
      return origRename(from, to)
    })
    try {
      assert.throws(
        () => publishPackArtifacts(outDir, {
          packageName: 'dsh-unitflow',
          updateRound: 0,
          stagedItems: [itemSlot1],
        }),
        { code: 'EIO' },
      )
    } finally {
      eioSpy.mock.restore()
    }
    assert.equal(fs.existsSync(slot1Path), false, 'Newly created slot 1 tarball must be unlinked on rollback')
    assert.deepEqual(fs.readFileSync(compatPath), v1CompatBytes)
    assert.deepEqual(fs.readFileSync(sumsPath), v1SumsBytes)
  }

  // 6D) Partial merge of slot 2 MUST re-verify on-disk SHA-256 of existing slot 0 and fail closed if slot 0 archive disagrees with SHA256SUMS.json!
  {
    const itemSlot2 = makeStagedPackItem(stageDir, { slot: 2, version: '0.1.0-rc.2', payload: 'TARBALL_SLOT2_CLEAN' })
    const slot2Path = path.join(outDir, itemSlot2.tarball)
    // Corrupt/desynchronize existing slot 0 archive on disk while SHA256SUMS.json still holds v1 digest.
    fs.writeFileSync(tgzPath, 'CORRUPTED_OR_STALE_SLOT0_BYTES')
    assert.throws(
      () => publishPackArtifacts(outDir, {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [itemSlot2],
      }),
      { code: 'PACK_EXISTING_ARCHIVE_DIGEST_MISMATCH' },
    )
    assert.equal(fs.existsSync(slot2Path), false, 'Slot 2 tarball must NOT be written when existing slot 0 fails digest verification')
    assert.deepEqual(fs.readFileSync(sumsPath), v1SumsBytes)

    // Restore valid slot 0 archive -> partial merge of slot 2 now succeeds cleanly!
    fs.writeFileSync(tgzPath, v1TarballBytes)
    const merged = publishPackArtifacts(outDir, {
      packageName: 'dsh-unitflow',
      updateRound: 0,
      stagedItems: [itemSlot2],
    })
    assert.deepEqual(merged.manifest.packages.map(p => p.slot), [0, 2])
    assert.equal(merged.manifest.packages[0].sha256, itemV1.sha256)
    assert.equal(merged.manifest.packages[1].sha256, itemSlot2.sha256)
  }
})

// ---------------------------------------------------------------------------
// 7. [OpenCode R4 #17] Failed Windows payload write (ENOSPC mid-write) NEVER
//    leaves a partial outer-payload-*.json or payload-*.bin file behind!
// ---------------------------------------------------------------------------
test('[OpenCode R4 #17] stageWindowsOuterPayload and writeLauncherPayloadFile clean up partial files on mid-write ENOSPC without deleting EEXIST targets', t => {
  const fx = tempFixture(t, 'dsh-r6-partial-payload-')
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  const listCache = () => fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir) : []
  const spec = {
    version: 1,
    tier: 'mxc-processcontainer',
    mode: 'workspace-write',
    workspace: fx.workspace,
    readOnly: false,
    privateRoots: [fx.state],
    stateDirectory: fx.state,
  }

  // 7A) Simulate ENOSPC mid-write (partial file already created on disk before writeFileSync throws) in stageWindowsOuterPayload.
  {
    const origWrite = fs.writeFileSync
    const spy = t.mock.method(fs, 'writeFileSync', (file, _data, opts) => {
      origWrite(file, '{"__unitflowStagedPayload":"v1",', opts) // leave partial bytes on disk
      throw Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })
    })
    try {
      assert.throws(
        () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'hi']),
        { code: 'ENOSPC' },
      )
    } finally {
      spy.mock.restore()
    }
    assert.deepEqual(listCache(), [], 'stageWindowsOuterPayload MUST delete partial outer-payload-*.json on ENOSPC')
  }

  // 7B) Simulate ENOSPC mid-write in writeLauncherPayloadFile (.bin and .json).
  for (const extension of ['bin', 'json']) {
    const origWrite = fs.writeFileSync
    const spy = t.mock.method(fs, 'writeFileSync', (file, _data, opts) => {
      origWrite(file, Buffer.from('UFWL1BIN'), opts) // partial header-only bytes on disk
      throw Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })
    })
    try {
      assert.throws(
        () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: Buffer.from('UFWL1BIN...'), extension }),
        { code: 'ENOSPC' },
      )
    } finally {
      spy.mock.restore()
    }
    assert.deepEqual(listCache(), [], `writeLauncherPayloadFile(.${extension}) MUST delete partial payload file on ENOSPC`)
  }

  // 7C) EEXIST collision must NEVER delete an existing file.
  {
    fs.mkdirSync(cacheDir, { recursive: true })
    const preExisting = path.join(cacheDir, 'payload-existing-keep.bin')
    fs.writeFileSync(preExisting, 'KEEP_EXISTING', { mode: 0o600 })
    const spy = t.mock.method(fs, 'writeFileSync', () => {
      throw Object.assign(new Error('EEXIST: file already exists'), { code: 'EEXIST' })
    })
    try {
      assert.throws(
        () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: Buffer.from('x'), extension: 'bin' }),
        { code: 'EEXIST' },
      )
    } finally {
      spy.mock.restore()
    }
    assert.equal(fs.readFileSync(preExisting, 'utf8'), 'KEEP_EXISTING')
  }
})

// ---------------------------------------------------------------------------
// 8. [OpenCode R4 #18] resolveSandbox backend tracks staged outer-payload-*.json
//    created by backend.wrap() so backend.close() removes unconsumed payloads
//    if spawn fails (e.g. ENOENT), while refusing to follow/delete symlinks.
// ---------------------------------------------------------------------------
test('[OpenCode R4 #18] resolveSandbox backend.close() cleans up unconsumed staged outer-payload-*.json from backend.wrap() and guards against symlinks', async t => {
  const fx = tempFixture(t, 'dsh-r6-backend-close-')
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  const listOuter = () => fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir).filter(n => n.startsWith('outer-payload-')) : []
  const winPolicy = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: fx.workspace,
    probeRoot: fx.state,
    directories: [fx.state],
    declaredDirectories: [fx.state],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
    readPaths: [],
    excluded: [],
  }

  // 8A) Mock probe success for mxc-processcontainer -> backend.wrap() stages outer-payload-*.json ->
  //     simulate spawn ENOENT (payload never consumed by mxc.mjs) -> backend.close() cleans it up!
  const backend = await resolveSandbox(winPolicy, {
    probe: async tier => {
      if (tier === 'mxc-processcontainer') return { ok: true }
      throw Error('skip')
    },
  })
  assert.equal(backend.tier, 'mxc-processcontainer')
  assert.equal(typeof backend.close, 'function')

  const wrapped1 = backend.wrap(['cmd.exe', '/c', 'echo', 'one'], winPolicy)
  const wrapped2 = backend.wrap(['cmd.exe', '/c', 'echo', 'two'], winPolicy)
  const staged1 = wrapped1[3]
  const staged2 = wrapped2[3]
  assert.equal(isStagedOuterPayloadPath(staged1), true)
  assert.equal(isStagedOuterPayloadPath(staged2), true)
  assert.equal(fs.existsSync(staged1), true)
  assert.equal(fs.existsSync(staged2), true)

  // Suppose wrapped1 succeeded and consumed its payload, while wrapped2 failed spawn with ENOENT (still on disk).
  fs.rmSync(staged1, { force: true })
  assert.equal(fs.existsSync(staged1), false)
  assert.equal(fs.existsSync(staged2), true)

  // Calling backend.close() removes the leaked unconsumed staged2 and is idempotent!
  backend.close()
  assert.equal(fs.existsSync(staged2), false, 'backend.close() must unlink unconsumed staged outer-payload-*.json')
  assert.deepEqual(listOuter(), [])
  backend.close() // idempotent second close

  // 8B) Symlink guard: if a tracked staged path is replaced by a symlink to a precious file before backend.close(),
  //     backend.close() MUST NOT delete the symlink or the precious target!
  if (process.platform !== 'win32') {
    const backend2 = await resolveSandbox(winPolicy, {
      probe: async tier => {
        if (tier === 'mxc-processcontainer') return { ok: true }
        throw Error('skip')
      },
    })
    const wrapped = backend2.wrap(['cmd.exe', '/c', 'echo', 'sym'], winPolicy)
    const stagedPath = wrapped[3]
    const precious = path.join(fx.base, 'precious.txt')
    fs.writeFileSync(precious, 'DO_NOT_DELETE', { mode: 0o600 })
    fs.unlinkSync(stagedPath)
    fs.symlinkSync(precious, stagedPath)

    backend2.close()
    assert.equal(fs.existsSync(precious), true, 'Precious symlink target must NEVER be deleted')
    assert.equal(fs.readFileSync(precious, 'utf8'), 'DO_NOT_DELETE')
    assert.equal(fs.lstatSync(stagedPath).isSymbolicLink(), true, 'Symlink must NOT be deleted by backend.close()')
    fs.unlinkSync(stagedPath)
  }
})
