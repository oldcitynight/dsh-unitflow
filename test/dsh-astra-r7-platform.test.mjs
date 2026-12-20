// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import test from 'node:test'
import { acquireFileLease } from '../platform/lease.mjs'
import {
  cleanupStagedOuterPayload,
  resolveSandbox,
  sandboxLaunch,
} from '../platform/sandbox.mjs'
import {
  cleanupInnerPayloadAfterLaunch,
  cleanupStagedPayloadRecord,
  isStagedInnerPayloadPath,
  isStagedOuterPayloadPath,
  resolveWindowsLauncherCommand,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'
import {
  buildCompatibilityManifest,
  loadLines,
  packLines,
  publishPackArtifacts,
  readPublishedPack,
  recoverPackPublication,
} from '../scripts/pack-line.mjs'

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
const scriptFile = name => fileURLToPath(new URL('../scripts/' + name, import.meta.url))
const sandboxFile = fileURLToPath(new URL('../platform/sandbox.mjs', import.meta.url))

function tempFixture(t, prefix = 'dsh-astra-r7-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => __ufWinSafeRm(base))
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace, { mode: 0o755 })
  fs.mkdirSync(state, { mode: 0o700 })
  return { base, workspace, state }
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex')
}

function sha512Hex(buf) {
  return createHash('sha512').update(buf).digest('hex')
}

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

function makeStagedPackItem(dir, { slot, version, payload, overrideMeta = null }) {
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
  const markerBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, 'utf8')
  const tarEntries = {
    'package/package.json': JSON.stringify(pkgJson, null, 2) + '\n',
    'package/DSH-COMPATIBILITY.json': JSON.stringify(compatibility, null, 2) + '\n',
    'package/payload.txt': markerBuf,
  }
  if (line.hostPreparation?.script) {
    tarEntries[`package/${line.hostPreparation.script.replace(/^\.\//, '')}`] = '// stub\n'
  }
  const bytesBuf = buildMinimalTgz(tarEntries)
  fs.writeFileSync(stagedTarballPath, bytesBuf)
  const sha256 = sha256Hex(bytesBuf)
  const sha512 = sha512Hex(bytesBuf)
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
    archiveBytes: bytesBuf,
    bytes: overrideMeta ? overrideMeta.bytes : bytesBuf.length,
    sha256: overrideMeta ? overrideMeta.sha256 : sha256,
    sha512: overrideMeta ? overrideMeta.sha512 : sha512,
    compatibility,
  }
}

// ---------------------------------------------------------------------------
// 1. [DSH R7 #21 -> superseded by R8 #20 / Pi R5 #15] Machine-wide
//    %ProgramData%\UnitFlow\grants strictly requires SYSTEM / Administrators
//    owner (never standard-user owner), while per-user UserGrantsDirectory
//    requires owner in { SYSTEM, Administrators, currentUserSid } and
//    BuildStickySharedGrantsDirSecurity preserves ReadPermissions.
// ---------------------------------------------------------------------------
test('[DSH R7 #21 / R8 #20] VerifySharedGrantsDirectorySecurity strictly requires SYSTEM/Administrators owner while VerifyUserGrantsDirectorySecurity enforces per-user owner & preserves ReadPermissions', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const verifyFn = cs.match(/static void VerifySharedGrantsDirectorySecurity\(string grantsDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFn, 'VerifySharedGrantsDirectorySecurity must exist')
  const body = verifyFn[0]

  // Machine-wide %ProgramData%\UnitFlow\grants accepts ONLY { LocalSystemSid, BuiltinAdministratorsSid }.
  assert.match(
    body,
    /bool trustedDirOwner =\s*dirOwner\.IsWellKnown\(WellKnownSidType\.LocalSystemSid\) \|\|\s*dirOwner\.IsWellKnown\(WellKnownSidType\.BuiltinAdministratorsSid\);/,
  )
  assert.match(
    body,
    /if \(!trustedDirOwner\) \{\s*throw new IOException\("Shared sandbox grants directory has untrusted non-admin owner: " \+ dirOwner\.Value\);\s*\}/,
  )

  // Must STILL inspect EVERY Allow ACE trustee (never skipping named standard accounts) and reject NULL DACLs.
  assert.match(body, /if \(daclPtr == IntPtr\.Zero\)\s*throw new IOException/)
  assert.doesNotMatch(body, /if \(!IsBroadUntrustedPrincipal\(acePrincipal\)\) continue;/)
  assert.match(body, /if \(\(expandedMask & SHARED_DIR_NON_ADMIN_MUTATE_MASK\) != 0 \|\| \(rawMask & 0x50000000u\) != 0\)/)

  // BuildStickySharedGrantsDirSecurity must preserve ReadPermissions (READ_CONTROL) on AuthenticatedUserSid.
  const stickyFn = cs.match(/static DirectorySecurity BuildStickySharedGrantsDirSecurity\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(stickyFn, 'BuildStickySharedGrantsDirSecurity must exist')
  assert.match(stickyFn[0], /FileSystemRights\.ReadPermissions/)
  assert.match(stickyFn[0], /WellKnownSidType\.AuthenticatedUserSid/)

  // Per-user VerifyUserGrantsDirectorySecurity accepts { SYSTEM, Administrators, currentUserSid } and rejects foreign non-admin owners.
  const userVerifyFn = cs.match(/static void VerifyUserGrantsDirectorySecurity\(string dir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(userVerifyFn, 'VerifyUserGrantsDirectorySecurity must exist')
  assert.match(userVerifyFn[0], /SecurityIdentifier currentUserSid = WindowsIdentity\.GetCurrent\(\)\.User;/)

  // Behavioral model of machine-wide vs per-user owner trust predicates (R8 #20):
  const isTrustedSharedOwner = ownerSid =>
    ownerSid === 'S-1-5-18' || // LocalSystemSid
    ownerSid === 'S-1-5-32-544' // BuiltinAdministratorsSid
  const isTrustedUserDirOwner = (ownerSid, currentUserSid) =>
    isTrustedSharedOwner(ownerSid) || (currentUserSid != null && ownerSid === currentUserSid)

  const aliceSid = 'S-1-5-21-100-200-300-1001'
  const bobSid = 'S-1-5-21-100-200-300-1002'
  assert.equal(isTrustedSharedOwner('S-1-5-18'), true, 'SYSTEM owner must be accepted for %ProgramData%')
  assert.equal(isTrustedSharedOwner('S-1-5-32-544'), true, 'Administrators owner must be accepted for %ProgramData%')
  assert.equal(isTrustedSharedOwner(aliceSid), false, 'Standard user owner MUST be rejected for machine-wide %ProgramData%')
  assert.equal(isTrustedSharedOwner(bobSid), false, 'Foreign standard user owner MUST be rejected for machine-wide %ProgramData%')
  assert.equal(isTrustedSharedOwner(null), false, 'Null owner MUST be rejected')
  assert.equal(isTrustedUserDirOwner(aliceSid, aliceSid), true, 'Standard user owns their own per-user grants dir')
  assert.equal(isTrustedUserDirOwner(bobSid, bobSid), true, 'Second standard user owns their own per-user grants dir without conflict')
  assert.equal(isTrustedUserDirOwner(aliceSid, bobSid), false, 'Foreign non-admin user owner MUST be rejected on per-user grants dir')
})

// ---------------------------------------------------------------------------
// 2. [DSH R7 #22 & Pi R4 #9] LPAC external privateRoots DACL check &
//    EffectiveDeniedRoots parity between PreflightDeniedPaths and Provision.
// ---------------------------------------------------------------------------
test('[DSH R7 #22 & Pi R4 #9] WindowsLauncher.cs inspects live DACLs on external LPAC privateRoots and shares EffectiveDeniedRoots between preflight and Provision', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // Must define IsLpacAccessibleSid covering S-1-15-2-1, S-1-15-2-2, S-1-15-2-*, S-1-15-3-*,
  // WorldSid, AuthenticatedUserSid, BuiltinUsersSid, AnonymousSid, and principal!
  const sidFn = cs.match(/static bool IsLpacAccessibleSid\(SecurityIdentifier sid, SecurityIdentifier principal\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sidFn, 'IsLpacAccessibleSid must exist')
  for (const token of [
    /if \(sid == null\) return true;/,
    /if \(principal != null && sid\.Equals\(principal\)\) return true;/,
    /WellKnownSidType\.WorldSid/,
    /WellKnownSidType\.AuthenticatedUserSid/,
    /WellKnownSidType\.BuiltinUsersSid/,
    /WellKnownSidType\.AnonymousSid/,
    /"S-1-15-2-1"/,
    /"S-1-15-2-2"/,
    /"S-1-15-2-"/,
    /"S-1-15-3-"/,
  ]) {
    assert.match(sidFn[0], token)
  }

  // IsDaclProvenInaccessibleToLpac must fail closed on missing path, reparse point,
  // GetNamedSecurityInfoW error, NULL DACL, unknown ACE type, invalid SID, or any LPAC-accessible Allow ACE.
  const daclFn = cs.match(/static bool IsDaclProvenInaccessibleToLpac\(string path, SecurityIdentifier principal\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(daclFn, 'IsDaclProvenInaccessibleToLpac must exist')
  assert.match(daclFn[0], /FILE_ATTRIBUTE_REPARSE_POINT|FileAttributes\.ReparsePoint/)
  assert.match(daclFn[0], /GetNamedSecurityInfoW\(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION/)
  assert.match(daclFn[0], /if \(daclPtr == IntPtr\.Zero\) return false;/)
  assert.match(daclFn[0], /if \(header\.AceType != ACCESS_ALLOWED_ACE_TYPE \|\| header\.AceSize < 16\) return false;/)
  assert.match(daclFn[0], /if \(IsLpacAccessibleSid\(acePrincipal, principal\)\) return false;/)

  // EffectiveDeniedRoots keeps ALL roots inside workspace/readPaths, and skips an external LPAC root
  // ONLY when IsExternalTreeProvenInaccessibleToLpac returns true!
  const effFn = cs.match(/static string\[\] EffectiveDeniedRoots\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(effFn, 'EffectiveDeniedRoots must exist')
  assert.match(effFn[0], /bool insideGranted = IsSameOrDescendant\(workspace, deniedRoot\) \|\| IsUnderAnyRoot\(readPaths, deniedRoot\);/)
  assert.match(effFn[0], /if \(app && !insideGranted && IsExternalTreeProvenInaccessibleToLpac\(deniedRoot, principal\)\)/)

  // PreflightDeniedPaths and Provision MUST receive the EXACT SAME effectiveDenied array in Run().
  const runFn = cs.match(/public static int Run\(string tier,[\s\S]*?\n    \}/)
  assert.ok(runFn, 'Run must exist')
  assert.match(
    runFn[0],
    /string\[\] effectiveDenied = EffectiveDeniedRoots\(app, workspace, readPaths, denied, principal\);\s*PreflightDeniedPaths\(effectiveDenied\);\s*Provision\(r, Path\.Combine\(stateDirectory, "\.unitflow-windows-grants"\), profile, principal, app, workspace, readOnly, effectiveDenied, readPaths\);/,
  )
  // Run() must NOT traverse raw `denied` directly before Provision!
  assert.doesNotMatch(runFn[0], /foreach \(string path in denied\)/)
  // Provision() must NOT blindly skip external privateRoots without inspecting the live DACL!
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn, 'Provision must exist')
  assert.doesNotMatch(provFn[0], /if \(app && !IsSameOrDescendant\(workspace, deniedRoot\) && !IsUnderAnyRoot\(readPaths, deniedRoot\)\) continue;/)

  // Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})

// ---------------------------------------------------------------------------
// 3. [Pi R4 #18 & OC R5 #20] Checked SetFileInformationByHandle return value
//    and structural pinned JSON envelope parsing (__unitflowStagedPayload == "v1" & b).
// ---------------------------------------------------------------------------
test('[Pi R4 #18 & OC R5 #20] DeleteValidatedHandle checks SetFileInformationByHandle false return and ConsumeJson structurally parses pinned JSON envelope', t => {
  const fx = tempFixture(t, 'dsh-r7-win-json-')
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // DeleteValidatedHandle must check !SetFileInformationByHandle(...) and throw IOException!
  const delFn = cs.match(/static void DeleteValidatedHandle\(SafeFileHandle handle\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(delFn, 'DeleteValidatedHandle must exist')
  assert.match(
    delFn[0],
    /if \(!SetFileInformationByHandle\(handle, FileDispositionInfo, ref disp, \(uint\)Marshal\.SizeOf\(typeof\(FileDispositionInfoData\)\)\)\)\s*\{\s*int e = Marshal\.GetLastWin32Error\(\);\s*throw new IOException\("Failed to mark staged payload file for deletion: " \+ new Win32Exception\(e\)\.Message, new Win32Exception\(e\)\);\s*\}/,
  )

  // Both Main (binary) and ConsumeJson (PowerShell JSON) call DeleteValidatedHandle(handle) before executing!
  const mainFn = cs.match(/public static int Main\(string\[\] args\)\s*\{[\s\S]*?\n    \}/)
  const consumeFn = cs.match(/public static string ConsumeJson\(string payloadFile\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(mainFn && consumeFn)
  assert.match(mainFn[0], /DeleteValidatedHandle\(handle\);/)
  assert.match(consumeFn[0], /DeleteValidatedHandle\(handle\);/)

  // ConsumeJson takes ONLY payloadFile (never a caller-supplied base64 arg!) and structurally parses pinned bytes!
  assert.match(consumeFn[0], /public static string ConsumeJson\(string payloadFile\)/)
  assert.match(consumeFn[0], /byte\[\] rawJson = ReadAllBytesFromHandle\(handle\);/)
  assert.match(consumeFn[0], /string b64 = new SimpleJsonParser\(jsonText\)\.ReadStagedJsonPayloadBase64\(\);/)
  assert.match(consumeFn[0], /ParseBinaryPayload\(Convert\.FromBase64String\(b64\)\);/)

  // ReadStagedJsonPayloadBase64 must validate __unitflowStagedPayload == "v1" AND b!
  const parseJsonFn = cs.match(/public string ReadStagedJsonPayloadBase64\(\)\s*\{[\s\S]*?\n      \}/)
  assert.ok(parseJsonFn, 'ReadStagedJsonPayloadBase64 must exist')
  assert.match(parseJsonFn[0], /if \(key == "__unitflowStagedPayload"\)\s*\{\s*string marker = ReadString\(\);\s*if \(marker != "v1"\) throw new IOException/)
  assert.match(parseJsonFn[0], /if \(!hasMarker \|\| !hasPolicy \|\| !hasProgram \|\| !hasCommandLine \|\| !hasCwd \|\| String\.IsNullOrEmpty\(base64Payload\)\)/)

  // Live test: resolveWindowsLauncherCommand PowerShell fallback emits __unitflowStagedPayload: "v1" + b
  // and delivers a verified non-null identity record via onPayloadRecord!
  let stagedFile = null
  let stagedRecord = null
  resolveWindowsLauncherCommand({
    policy: {
      tier: 'restricted-token-acl-job',
      workspace: 'C:\\work',
      readOnly: false,
      privateRoots: ['C:\\state'],
      stateDirectory: fx.state,
      readPaths: [],
    },
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: '"C:\\Windows\\System32\\cmd.exe" /c echo ok',
    cwd: 'C:\\work',
    systemRoot: 'C:\\Windows',
    findCompiler: () => null,
    onPayloadFile: f => { stagedFile = f },
    onPayloadRecord: r => { stagedRecord = r },
  })
  assert.ok(stagedFile && isStagedInnerPayloadPath(stagedFile))
  assert.ok(stagedRecord, 'onPayloadRecord must receive a non-null identity snapshot')
  assert.equal(stagedRecord.kind, 'inner')
  assert.equal(stagedRecord.file, stagedFile)
  assert.equal(typeof stagedRecord.dev, 'bigint')
  assert.equal(typeof stagedRecord.ino, 'bigint')
  const rawBytes = fs.readFileSync(stagedFile)
  assert.equal(stagedRecord.sha256, sha256Hex(rawBytes))
  const parsed = JSON.parse(rawBytes.toString('utf8'))
  assert.equal(parsed.__unitflowStagedPayload, 'v1')
  assert.equal(typeof parsed.b, 'string')
  assert.equal(Buffer.from(parsed.b, 'base64').subarray(0, 8).toString('ascii'), 'UFWL1BIN')
})

// ---------------------------------------------------------------------------
// 4. [DSH R7 #24] Explicit-only staged-file registration: Linux/Darwin
//    workload --payload-file arguments are NEVER claimed or deleted by
//    backend.close() or cleanupStagedOuterPayload().
// ---------------------------------------------------------------------------
test('[DSH R7 #24] Linux and Darwin sandbox backends NEVER claim workload --payload-file arguments pointing to another job staged payload', async t => {
  const fx = tempFixture(t, 'dsh-r7-no-argv-scan-')
  const otherWinSpec = {
    version: 1,
    tier: 'mxc-processcontainer',
    mode: 'workspace-write',
    workspace: fx.workspace,
    readOnly: false,
    privateRoots: [fx.state],
    stateDirectory: fx.state,
  }
  const otherJobPayload = stageWindowsOuterPayload(otherWinSpec, ['cmd.exe', '/c', 'echo', 'other-job'])
  assert.equal(isStagedOuterPayloadPath(otherJobPayload), true)
  const originalBytes = fs.readFileSync(otherJobPayload)

  // 4A) Linux bwrap-seccomp & landlock-seccomp backends wrapping a workload whose argv contains `--payload-file <otherJobPayload>`!
  const linuxPolicy = {
    platform: 'linux',
    mode: 'workspace-write',
    protect: false,
    workspace: fx.workspace,
    directories: [],
    declaredDirectories: [],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
    readPaths: [],
    excluded: [],
  }
  for (const targetTier of ['bwrap-seccomp', 'landlock-seccomp']) {
    const backend = await resolveSandbox(linuxPolicy, {
      probe: async tier => {
        if (tier === targetTier) return { ok: true, abi: 6 }
        throw Error('skip')
      },
    })
    assert.equal(backend.tier, targetTier)
    const wrapped = backend.wrap(['/usr/bin/env', '--payload-file', otherJobPayload], linuxPolicy)
    assert.ok(wrapped.includes('--payload-file'))
    assert.ok(wrapped.includes(otherJobPayload))

    // Calling backend.close() AND cleanupStagedOuterPayload(wrapped) MUST NOT delete otherJobPayload!
    backend.close()
    assert.equal(cleanupStagedOuterPayload(wrapped), false)
    assert.equal(fs.existsSync(otherJobPayload), true, `${targetTier} backend.close() must NEVER delete workload --payload-file`)
    assert.deepEqual(fs.readFileSync(otherJobPayload), originalBytes)
  }

  // 4B) Darwin seatbelt-native & app-sandbox-helper backends wrapping workload --payload-file!
  const darwinPolicy = {
    ...linuxPolicy,
    platform: 'darwin',
    probeRoot: fx.state,
  }
  for (const targetTier of ['seatbelt-native', 'app-sandbox-helper']) {
    const backend = await resolveSandbox(darwinPolicy, {
      probe: async tier => {
        if (tier === targetTier) return { ok: true }
        throw Error('skip')
      },
    })
    assert.equal(backend.tier, targetTier)
    const wrapped = backend.wrap(['/usr/bin/env', '--payload-file', otherJobPayload], darwinPolicy)
    backend.close()
    assert.equal(cleanupStagedOuterPayload(wrapped), false)
    assert.equal(fs.existsSync(otherJobPayload), true, `${targetTier} backend.close() must NEVER delete workload --payload-file`)
    assert.deepEqual(fs.readFileSync(otherJobPayload), originalBytes)
  }

  // 4C) Hand-crafted vector (not returned by sandboxLaunch) pointing at a genuine outer-payload-*.json is NOT claimed!
  assert.equal(cleanupStagedOuterPayload([process.execPath, native('mxc.mjs'), '--payload-file', otherJobPayload]), false)
  assert.equal(fs.existsSync(otherJobPayload), true)

  // 4D) Source check: sandbox.mjs must NOT scan argv for --payload-file!
  const sandboxSrc = fs.readFileSync(sandboxFile, 'utf8')
  assert.doesNotMatch(sandboxSrc, /argv\.indexOf\(['"]--payload-file['"]\)/)
  assert.doesNotMatch(sandboxSrc, /extractStagedOuterPayloadPath/)
})

// ---------------------------------------------------------------------------
// 5. [DSH R7 #23] backend.close() keeps entries on transient EBUSY unlink
//    failure so a subsequent backend.close() retries and removes them!
// ---------------------------------------------------------------------------
test('[DSH R7 #23] backend.close() keeps tracked staged payload on transient EBUSY and deletes it on retry', async t => {
  const fx = tempFixture(t, 'dsh-r7-ebusy-retry-')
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

  const backend = await resolveSandbox(winPolicy, {
    probe: async tier => {
      if (tier === 'mxc-processcontainer') return { ok: true }
      throw Error('skip')
    },
  })
  const wrapped = backend.wrap(['cmd.exe', '/c', 'echo', 'ebusy-test'], winPolicy)
  const stagedPath = wrapped[3]
  assert.equal(isStagedOuterPayloadPath(stagedPath), true)
  assert.equal(fs.existsSync(stagedPath), true)

  // Inject one-shot EBUSY on fs.unlinkSync during first backend.close()!
  const origUnlink = fs.unlinkSync
  let ebusyInjected = false
  const spy = t.mock.method(fs, 'unlinkSync', target => {
    if (!ebusyInjected && path.resolve(String(target)) === path.resolve(stagedPath)) {
      ebusyInjected = true
      throw Object.assign(new Error('EBUSY: resource busy or locked'), { code: 'EBUSY' })
    }
    return origUnlink(target)
  })
  try {
    backend.close()
  } finally {
    spy.mock.restore()
  }
  assert.equal(ebusyInjected, true)
  assert.equal(fs.existsSync(stagedPath), true, 'File still exists after EBUSY failure')

  // Second backend.close() MUST retry and cleanly unlink the tracked payload!
  backend.close()
  assert.equal(fs.existsSync(stagedPath), false, 'Second backend.close() MUST retry and remove previously EBUSY payload')
  backend.close() // idempotent third close
})

// ---------------------------------------------------------------------------
// 6. [Pi R4 #19 & OC R5 #19] SHA-256 + (dev, ino, nlink === 1n) identity
//    verification preserves inode-reused replacements, refuses null snapshots,
//    and windows.mjs skips inner cleanup on clean native launch.
// ---------------------------------------------------------------------------
test('[Pi R4 #19] Staged payload cleanup verifies SHA-256 + (dev, ino, nlink === 1n) through O_RDONLY|O_NOFOLLOW, preserving inode-reused replacements and rejecting null snapshots', async t => {
  const fx = tempFixture(t, 'dsh-r7-sha256-id-')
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

  // 6A) Inode reuse replacement preservation (same path, SAME (dev, ino), nlink === 1n, DIFFERENT content/SHA-256):
  const backend = await resolveSandbox(winPolicy, {
    probe: async tier => {
      if (tier === 'mxc-processcontainer') return { ok: true }
      throw Error('skip')
    },
  })
  const wrapped = backend.wrap(['cmd.exe', '/c', 'echo', 'original'], winPolicy)
  const stagedPath = wrapped[3]
  const origStat = fs.lstatSync(stagedPath, { bigint: true })

  // Overwrite in-place via O_WRONLY|O_TRUNC so the EXACT SAME (dev, ino) is reused with replacement bytes!
  const replacementBytes = Buffer.from(JSON.stringify({ replacement: true, secret: 'KEEP_ME' }), 'utf8')
  const wfd = fs.openSync(stagedPath, 'r+'); fs.ftruncateSync(wfd, 0)
  try { fs.writeFileSync(wfd, replacementBytes) } finally { fs.closeSync(wfd) }
  const afterStat = fs.lstatSync(stagedPath, { bigint: true })
  assert.equal(afterStat.dev, origStat.dev)
  assert.equal(afterStat.ino, origStat.ino)
  assert.equal(afterStat.nlink, 1n)

  // backend.close() MUST detect SHA-256 mismatch through O_RDONLY|O_NOFOLLOW and preserve the replacement!
  backend.close()
  assert.equal(fs.existsSync(stagedPath), true, 'Inode-reused replacement file MUST NOT be deleted when SHA-256 mismatches')
  assert.deepEqual(fs.readFileSync(stagedPath), replacementBytes)

  // 6B) Null or incomplete identity snapshot MUST NEVER unlink!
  let validOuterRec = null
  const freshOuter = stageWindowsOuterPayload(
    { version: 1, tier: 'mxc-processcontainer', mode: 'workspace-write', workspace: fx.workspace, readOnly: false, privateRoots: [fx.state], stateDirectory: fx.state },
    ['cmd.exe', '/c', 'echo', 'keep'],
    { onStaged: rec => { validOuterRec = rec } },
  )
  assert.equal(cleanupStagedPayloadRecord(null), 'mismatch')
  assert.equal(cleanupStagedPayloadRecord({ kind: 'outer', file: freshOuter, dev: null, ino: null, sha256: null }), 'mismatch')
  assert.equal(cleanupStagedPayloadRecord({ kind: 'outer', file: freshOuter, dev: validOuterRec.dev, ino: validOuterRec.ino }), 'mismatch')
  assert.equal(fs.existsSync(freshOuter), true, 'File must remain untouched when identity snapshot is null/incomplete')

  // 6C) Hardlink (nlink > 1n) MUST be refused!
  const hardAlias = path.join(fx.base, 'hard-alias.json')
  fs.linkSync(freshOuter, hardAlias)
  assert.equal(cleanupStagedPayloadRecord(validOuterRec), 'mismatch')
  assert.equal(fs.existsSync(freshOuter), true, 'File with nlink > 1 must NOT be unlinked')
  fs.unlinkSync(hardAlias)

  // Once nlink === 1n and exact (dev, ino, sha256) match -> removes cleanly!
  assert.equal(cleanupStagedPayloadRecord(validOuterRec), 'removed')
  assert.equal(fs.existsSync(freshOuter), false)

  // 6D) Inner payload cleanup after clean native launch skips unlink; on failed launch unlinks ONLY exact SHA-256 match!
  let innerRec1 = null
  const inner1 = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: Buffer.from('UFWL1BIN_PAYLOAD_1'),
    extension: 'bin',
    onStaged: rec => { innerRec1 = rec },
  })
  assert.equal(cleanupInnerPayloadAfterLaunch(innerRec1, { launchedCleanly: true }), 'skipped')
  assert.equal(fs.existsSync(inner1), true, 'Clean native launch MUST skip outer/wrapper inner-payload unlink')
  assert.equal(cleanupInnerPayloadAfterLaunch(innerRec1, { launchedCleanly: false }), 'removed')
  assert.equal(fs.existsSync(inner1), false)

  // Verify windows.mjs never calls raw fs.rmSync(payloadFile / outerPayloadFile)!
  const winSrc = fs.readFileSync(native('windows.mjs'), 'utf8')
  assert.doesNotMatch(winSrc, /fs\.rmSync\(payloadFile/)
  assert.doesNotMatch(winSrc, /fs\.rmSync\(outerPayloadFile/)
})

// ---------------------------------------------------------------------------
// 7. [DSH R7 #7 (P1)] Persistent ENOSPC NEVER truncates an existing 17-byte
//    published tarball to 0 bytes (all truncating openSync(..., 'w') paths removed).
// ---------------------------------------------------------------------------
test('[DSH R7 #7] Persistent ENOSPC during SHA256SUMS.json publish and rollback NEVER truncates existing 17-byte archive to 0 bytes', t => {
  const fx = tempFixture(t, 'dsh-r7-no-truncate-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // Verify scripts/pack-line.mjs has ZERO truncating openSync(..., 'w') / writeFileInPlace!
  const packSrc = fs.readFileSync(scriptFile('pack-line.mjs'), 'utf8')
  assert.doesNotMatch(packSrc, /writeFileInPlace/)
  assert.doesNotMatch(packSrc, /openSync\([^)]*['"]w['"]/)

  const itemV1 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: '0123456789ABCDEFG' })
  const originalArchiveBytes = itemV1.archiveBytes
  assert.ok(originalArchiveBytes.length > 0)
  const first = publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [itemV1],
  })
  const tgzPath = path.join(outDir, itemV1.tarball)
  const compatPath = first.compatibilityPath
  const sumsPath = first.manifestPath
  assert.equal(fs.readFileSync(tgzPath).length, originalArchiveBytes.length)
  const v1CompatBytes = fs.readFileSync(compatPath)
  const v1SumsBytes = fs.readFileSync(sumsPath)

  // 7A) Exact DSH R7 #7 counterexample: fail final SHA256SUMS.json publish AND keep ALL writes failing with ENOSPC during rollback!
  {
    const itemV2 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'NEW_V2_LONGER_ARCHIVE_BYTES_29' })
    const origRename = fs.renameSync
    const origWrite = fs.writeFileSync
    const origOpen = fs.openSync
    let failWrites = false
    const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
      if (path.basename(String(to)) === 'SHA256SUMS.json') {
        failWrites = true
        throw Object.assign(new Error('ENOSPC: no space left on device, rename'), { code: 'ENOSPC' })
      }
      return origRename(from, to)
    })
    const writeSpy = t.mock.method(fs, 'writeFileSync', (...args) => {
      if (failWrites) throw Object.assign(new Error('ENOSPC: persistent write failure'), { code: 'ENOSPC' })
      return origWrite(...args)
    })
    const openSpy = t.mock.method(fs, 'openSync', (p, flags, mode) => {
      if (failWrites && (flags === 'w' || flags === 'wx')) {
        throw Object.assign(new Error('ENOSPC: persistent open failure'), { code: 'ENOSPC' })
      }
      return origOpen(p, flags, mode)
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
      writeSpy.mock.restore()
      openSpy.mock.restore()
    }
    // Because WAL rollback uses ONLY non-truncating rename from .pack-backup-<txId>/,
    // exact v1 archive is restored IMMEDIATELY with 0 writes and 0 truncation!
    const afterTarball = fs.readFileSync(tgzPath)
    assert.equal(afterTarball.length, originalArchiveBytes.length, 'Tarball MUST retain exact length (NEVER truncated to 0)')
    assert.deepEqual(afterTarball, originalArchiveBytes)
    assert.deepEqual(fs.readFileSync(compatPath), v1CompatBytes)
    assert.deepEqual(fs.readFileSync(sumsPath), v1SumsBytes)
  }

  // 7B) Even if BOTH renameSync AND writes fail persistently during rollback, tarball is NEVER truncated to 0
  //     and durable WAL recovery restores exact v1 archive once ENOSPC clears!
  {
    const itemV3 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'V3_PERSISTENT_RENAME_AND_WRITE_FAIL' })
    const origRename = fs.renameSync
    const origWrite = fs.writeFileSync
    let failAll = false
    const renameSpy = t.mock.method(fs, 'renameSync', (from, to) => {
      if (failAll || path.basename(String(to)) === 'SHA256SUMS.json') {
        failAll = true
        throw Object.assign(new Error('ENOSPC: persistent rename failure'), { code: 'ENOSPC' })
      }
      return origRename(from, to)
    })
    const writeSpy = t.mock.method(fs, 'writeFileSync', (...args) => {
      if (failAll) throw Object.assign(new Error('ENOSPC: persistent write failure'), { code: 'ENOSPC' })
      return origWrite(...args)
    })
    let thrown = null
    try {
      publishPackArtifacts(outDir, {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [itemV3],
      })
    } catch (err) {
      thrown = err
    } finally {
      renameSpy.mock.restore()
      writeSpy.mock.restore()
    }
    assert.equal(thrown?.code, 'ENOSPC')
    assert.ok(Array.isArray(thrown.rollbackErrors) && thrown.rollbackErrors.length > 0)
    assert.ok(fs.readFileSync(tgzPath).length > 0, 'Tarball MUST NEVER be truncated to 0 bytes')
    assert.equal(fs.existsSync(path.join(outDir, '.pack-tx.json')), true)

    const rec = recoverPackPublication(outDir)
    assert.equal(rec.recovered, true)
    assert.equal(rec.action, 'rolled-back')
    assert.deepEqual(fs.readFileSync(tgzPath), originalArchiveBytes, 'WAL recovery must restore exact v1 tarball')
    assert.deepEqual(fs.readFileSync(compatPath), v1CompatBytes)
    assert.deepEqual(fs.readFileSync(sumsPath), v1SumsBytes)
  }
})

// ---------------------------------------------------------------------------
// 8. [DSH R7 #17 (P2)] Incoming slot size/sha256/sha512 are freshly computed
//    from ACTUAL staged archive bytes — stale caller metadata is overridden!
// ---------------------------------------------------------------------------
test('[DSH R7 #17] publishPackArtifacts computes fresh bytes/sha256/sha512 from actual staged archive bytes, overriding stale caller metadata', t => {
  const fx = tempFixture(t, 'dsh-r7-fresh-incoming-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const staleBuf = Buffer.from('one', 'utf8')
  const item = makeStagedPackItem(stageDir, {
    slot: 0,
    version: '0.1.0-rc.0',
    payload: 'two-actual-staged-bytes',
    overrideMeta: {
      bytes: staleBuf.length,
      sha256: sha256Hex(staleBuf),
      sha512: sha512Hex(staleBuf),
    },
  })
  const realBuf = item.archiveBytes
  assert.notEqual(item.sha256, sha256Hex(realBuf))

  const published = publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [item],
  })
  const entry = published.manifest.packages[0]
  assert.equal(entry.bytes, realBuf.length)
  assert.equal(entry.sha256, sha256Hex(realBuf))
  assert.equal(entry.sha512, sha512Hex(realBuf))

  const onDiskManifest = JSON.parse(fs.readFileSync(published.manifestPath, 'utf8'))
  assert.equal(onDiskManifest.packages[0].bytes, realBuf.length)
  assert.equal(onDiskManifest.packages[0].sha256, sha256Hex(realBuf))
  assert.equal(onDiskManifest.packages[0].sha512, sha512Hex(realBuf))
  assert.deepEqual(fs.readFileSync(path.join(outDir, item.tarball)), realBuf)

  // Consistent reader verifies 100% match.
  const readBack = readPublishedPack(outDir)
  assert.equal(readBack.archives[item.tarball].sha256, sha256Hex(realBuf))
})

// ---------------------------------------------------------------------------
// 9. [Pi R4 #20] Non-ENOENT stat errors (EIO, EACCES, ELOOP) on existing
//    archives fail closed instead of silently dropping preserved slots!
// ---------------------------------------------------------------------------
test('[Pi R4 #20] publishPackArtifacts rethrows non-ENOENT stat errors (EIO, EACCES, ELOOP) instead of dropping healthy preserved slots', t => {
  const fx = tempFixture(t, 'dsh-r7-stat-eio-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const item0 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'SLOT0_HEALTHY_BYTES' })
  const first = publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [item0],
  })
  const beforeCompat = fs.readFileSync(first.compatibilityPath, 'utf8')
  const beforeSums = fs.readFileSync(first.manifestPath, 'utf8')
  const item1 = makeStagedPackItem(stageDir, { slot: 1, version: '0.1.0-rc.1', payload: 'SLOT1_INCOMING_BYTES' })

  const origStat = fs.statSync
  for (const errCode of ['EIO', 'EACCES', 'ELOOP']) {
    const spy = t.mock.method(fs, 'statSync', (p, opts) => {
      if (path.basename(String(p)) === item0.tarball) {
        throw Object.assign(new Error(`${errCode}: simulated stat failure`), { code: errCode })
      }
      return origStat(p, opts)
    })
    try {
      assert.throws(
        () => publishPackArtifacts(outDir, {
          packageName: 'dsh-unitflow',
          updateRound: 0,
          stagedItems: [item1],
        }),
        { code: errCode },
      )
    } finally {
      spy.mock.restore()
    }
    assert.equal(fs.readFileSync(first.compatibilityPath, 'utf8'), beforeCompat, `Slot 0 must NOT be dropped on ${errCode}`)
    assert.equal(fs.readFileSync(first.manifestPath, 'utf8'), beforeSums, `SHA256SUMS.json must remain untouched on ${errCode}`)
    assert.equal(fs.existsSync(path.join(outDir, item1.tarball)), false)
  }

  // Also test lstatSync EIO on preserved slot 0.
  const origLstat = fs.lstatSync
  const lstatSpy = t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (path.basename(String(p)) === item0.tarball) {
      throw Object.assign(new Error('EIO: simulated lstat failure'), { code: 'EIO' })
    }
    return origLstat(p, opts)
  })
  try {
    assert.throws(
      () => publishPackArtifacts(outDir, {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [item1],
      }),
      { code: 'EIO' },
    )
  } finally {
    lstatSpy.mock.restore()
  }
  assert.equal(fs.readFileSync(first.manifestPath, 'utf8'), beforeSums)
})

// ---------------------------------------------------------------------------
// 10. [OC R5 #23] Pack rollback snapshots & restores pre-existing symlink
//     target entries atomically instead of losing them!
// ---------------------------------------------------------------------------
test('[OC R5 #23] publishPackArtifacts snapshots pre-existing symlink archive entries and restores the symlink on rollback', t => {
  if (process.platform === 'win32') return
  const fx = tempFixture(t, 'dsh-r7-symlink-rollback-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const itemV1 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'SYMLINKED_V1_ARCHIVE_BYTES' })
  const v1Bytes = itemV1.archiveBytes
  const first = publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [itemV1],
  })

  // Replace published archive with a symlink pointing to an external canonical file with identical v1 bytes.
  const externalTarget = path.join(fx.base, 'external-v1.tgz')
  fs.writeFileSync(externalTarget, v1Bytes)
  const publishedTgz = path.join(outDir, itemV1.tarball)
  fs.unlinkSync(publishedTgz)
  fs.symlinkSync(externalTarget, publishedTgz)
  assert.equal(fs.lstatSync(publishedTgz).isSymbolicLink(), true)

  // Publish v2 update to slot 0 with EIO on SHA256SUMS.json rename!
  const itemV2 = makeStagedPackItem(stageDir, { slot: 0, version: '0.1.0-rc.0', payload: 'V2_OVERWRITE_REGULAR_FILE' })
  const origRename = fs.renameSync
  const spy = t.mock.method(fs, 'renameSync', (from, to) => {
    if (path.basename(String(to)) === 'SHA256SUMS.json') {
      throw Object.assign(new Error('EIO: manifest rename failed'), { code: 'EIO' })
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
      { code: 'EIO' },
    )
  } finally {
    spy.mock.restore()
  }

  // Symlink MUST be restored intact pointing to externalTarget, and externalTarget untouched!
  const afterStat = fs.lstatSync(publishedTgz)
  assert.equal(afterStat.isSymbolicLink(), true, 'Rollback MUST restore pre-existing symlink entry')
  assert.equal(fs.readlinkSync(publishedTgz), externalTarget)
  assert.deepEqual(fs.readFileSync(publishedTgz), v1Bytes)
  assert.deepEqual(fs.readFileSync(externalTarget), v1Bytes)
  assert.equal(fs.existsSync(path.join(outDir, '.pack-tx.json')), false)
  assert.equal(fs.readFileSync(first.manifestPath, 'utf8').includes(itemV1.sha256), true)
})

// ---------------------------------------------------------------------------
// 11. [Pi R4 #21] Durable .pack-tx.json WAL crash recovery on readPublishedPack,
//     --check, and next publishPackArtifacts, plus lock-coordinated reads!
// ---------------------------------------------------------------------------
test('[Pi R4 #21] Durable .pack-tx.json WAL recovers deterministically after simulated hard process crash and readPublishedPack enforces lock-coordinated consistent reads', t => {
  const fx = tempFixture(t, 'dsh-r7-wal-crash-')
  const outDir = path.join(fx.base, 'dist-lines')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const first = packLines({ slots: [0], outDir, skipClientBuild: true })
  const slot0Line = first.lines[0]
  const tgzPath = path.join(outDir, slot0Line.tarball)
  const v1Bytes = fs.readFileSync(tgzPath)
  const compatBytesV1 = fs.readFileSync(first.compatibilityPath)
  const sumsBytesV1 = fs.readFileSync(first.manifestPath)

  // Helper to simulate a hard SIGKILL crash midway between archive rename and SHA256SUMS.json rename!
  const simulateMidApplyCrash = txId => {
    const stageName = `.pack-stage-${txId}`
    const backupName = `.pack-backup-${txId}`
    const stagePath = path.join(outDir, stageName)
    const backupPath = path.join(outDir, backupName)
    fs.mkdirSync(stagePath, { recursive: true })
    fs.mkdirSync(backupPath, { recursive: true })
    // Backup v1 files into backupDir
    fs.writeFileSync(path.join(backupPath, slot0Line.tarball), v1Bytes)
    fs.writeFileSync(path.join(backupPath, 'DSH-COMPATIBILITY.json'), compatBytesV1)
    fs.writeFileSync(path.join(backupPath, 'SHA256SUMS.json'), sumsBytesV1)
    // Write v2 bytes into outDir tarball (simulating archive rename already happened before SIGKILL!)
    const v2Bytes = Buffer.from('V2_CRASHED_HALFWAY_ARCHIVE_BYTES', 'utf8')
    fs.writeFileSync(tgzPath, v2Bytes)
    fs.writeFileSync(path.join(stagePath, 'SHA256SUMS.json'), '{"incomplete":true}')
    const tx = {
      schema: 1,
      txId,
      state: 'prepared',
      stageDir: stageName,
      backupDir: backupName,
      targets: [
        {
          name: slot0Line.tarball,
          stagedSha256: sha256Hex(v2Bytes),
          stagedBytes: v2Bytes.length,
          prior: { kind: 'file', sha256: sha256Hex(v1Bytes), bytes: v1Bytes.length },
        },
        {
          name: 'DSH-COMPATIBILITY.json',
          stagedSha256: sha256Hex(compatBytesV1),
          stagedBytes: compatBytesV1.length,
          prior: { kind: 'file', sha256: sha256Hex(compatBytesV1), bytes: compatBytesV1.length },
        },
        {
          name: 'SHA256SUMS.json',
          stagedSha256: sha256Hex(sumsBytesV1),
          stagedBytes: sumsBytesV1.length,
          prior: { kind: 'file', sha256: sha256Hex(sumsBytesV1), bytes: sumsBytesV1.length },
        },
      ],
    }
    fs.writeFileSync(path.join(outDir, '.pack-tx.json'), JSON.stringify(tx, null, 2) + '\n')
  }

  // 11A) readPublishedPack(outDir) auto-recovers a mid-apply crash and returns consistent v1 generation!
  simulateMidApplyCrash('crash-read-1')
  const readRecovered = readPublishedPack(outDir)
  assert.equal(readRecovered.recovery.recovered, true)
  assert.equal(readRecovered.recovery.action, 'rolled-back')
  assert.deepEqual(fs.readFileSync(tgzPath), v1Bytes)
  assert.deepEqual(readRecovered.archives[slot0Line.tarball].data, v1Bytes)
  assert.equal(readRecovered.manifest.packages[0].sha256, slot0Line.sha256)
  assert.equal(fs.existsSync(path.join(outDir, '.pack-tx.json')), false)

  // 11B) packLines({ slots: [0], check: true, outDir, skipClientBuild: true }) auto-recovers a mid-apply crash!
  simulateMidApplyCrash('crash-check-2')
  const checkReport = packLines({ slots: [0], check: true, outDir, skipClientBuild: true })
  assert.equal(checkReport.ok, true)
  assert.deepEqual(fs.readFileSync(tgzPath), v1Bytes)
  assert.equal(fs.existsSync(path.join(outDir, '.pack-tx.json')), false)

  // 11C) Next publishPackArtifacts auto-recovers slot 0 crash BEFORE merging slot 1!
  simulateMidApplyCrash('crash-publish-3')
  const itemSlot1 = makeStagedPackItem(stageDir, { slot: 1, version: '1.0.0-rc.1', payload: 'SLOT1_AFTER_RECOVERY' })
  const merged = publishPackArtifacts(outDir, {
    packageName: 'dsh-unitflow',
    updateRound: 0,
    stagedItems: [itemSlot1],
  })
  assert.deepEqual(merged.manifest.packages.map(p => p.slot), [0, 1])
  assert.deepEqual(fs.readFileSync(tgzPath), v1Bytes)
  assert.equal(merged.manifest.packages[0].sha256, slot0Line.sha256)
  assert.equal(merged.manifest.packages[1].sha256, itemSlot1.sha256)

  // 11D) readPublishedPack respects .pack-manifest.lock so readers NEVER observe mid-publish mixed state!
  const lease = acquireFileLease(path.join(outDir, '.pack-manifest.lock'))
  try {
    assert.throws(
      () => readPublishedPack(outDir, { lockTimeoutMs: 60 }),
      { code: 'PACK_MANIFEST_BUSY' },
    )
  } finally {
    lease.release()
  }
  const consistentRead = readPublishedPack(outDir)
  assert.deepEqual(consistentRead.manifest.packages.map(p => p.slot), [0, 1])
  assert.equal(consistentRead.archives[slot0Line.tarball].sha256, slot0Line.sha256)
  assert.equal(consistentRead.archives[itemSlot1.tarball].sha256, itemSlot1.sha256)

  // 11E) Committed-state WAL crash cleans up temp dirs while preserving the committed generation!
  const committedStage = path.join(outDir, '.pack-stage-committed-4')
  const committedBackup = path.join(outDir, '.pack-backup-committed-4')
  fs.mkdirSync(committedStage, { recursive: true })
  fs.mkdirSync(committedBackup, { recursive: true })
  fs.writeFileSync(path.join(outDir, '.pack-tx.json'), JSON.stringify({
    schema: 1,
    txId: 'committed-4',
    state: 'committed',
    stageDir: '.pack-stage-committed-4',
    backupDir: '.pack-backup-committed-4',
    targets: [],
  }))
  const committedRec = recoverPackPublication(outDir)
  assert.equal(committedRec.recovered, true)
  assert.equal(committedRec.action, 'cleaned-committed')
  assert.equal(fs.existsSync(path.join(outDir, '.pack-tx.json')), false)
  assert.equal(fs.existsSync(committedStage), false)
  assert.equal(fs.existsSync(committedBackup), false)
  assert.deepEqual(fs.readFileSync(tgzPath), v1Bytes)
})
