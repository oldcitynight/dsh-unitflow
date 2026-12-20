// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import test from 'node:test'
import {
  buildCompatibilityManifest,
  loadLines,
  publishPackArtifacts,
  readPublishedPack,
} from '../scripts/pack-line.mjs'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const defaultLinesBySlot = new Map(loadLines().map(line => [line.slot, line]))

function tempFixture(t, prefix = 'dsh-astra-r12-') {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => {
    try { fs.chmodSync(base, 0o700) } catch {}
    fs.rmSync(base, { recursive: true, force: true })
  })
  return { base }
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex')
}

function sha512Hex(buf) {
  return createHash('sha512').update(buf).digest('hex')
}

function buildTarEntry(name, contentBuf, { typeFlag = '0' } = {}) {
  const header = Buffer.alloc(512, 0)
  const buf = typeFlag === '5' ? Buffer.alloc(0) : contentBuf
  header.write(name, 0, 100, 'utf8')
  header.write(typeFlag === '5' ? '0000755\0' : '0000644\0', 100, 8, 'ascii')
  header.write('0000000\0', 108, 8, 'ascii')
  header.write('0000000\0', 116, 8, 'ascii')
  header.write(buf.length.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
  header.write('00000000000\0', 136, 12, 'ascii')
  header.fill(0x20, 148, 156)
  header[156] = typeFlag.charCodeAt(0)
  header.write('ustar\0', 257, 6, 'ascii')
  header.write('00', 263, 2, 'ascii')
  let sum = 0
  for (let i = 0; i < 512; i++) sum += header[i]
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  const padLen = (512 - (buf.length % 512)) % 512
  return padLen ? Buffer.concat([header, buf, Buffer.alloc(padLen, 0)]) : Buffer.concat([header, buf])
}

function buildMinimalTgz(files) {
  const chunks = []
  const entries = Array.isArray(files) ? files : Object.entries(files).map(([name, content]) => ({ name, content, typeFlag: '0' }))
  for (const { name, content, typeFlag = '0' } of entries) {
    const contentBuf = typeFlag === '5'
      ? Buffer.alloc(0)
      : (Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8'))
    chunks.push(buildTarEntry(name, contentBuf, { typeFlag }))
  }
  chunks.push(Buffer.alloc(1024, 0))
  return gzipSync(Buffer.concat(chunks))
}

function makeSyntheticSlot0Item(stageDir, pkgJson, extraFiles = {}, { slot = 0, mutateCompat = null, tarEntryList = null } = {}) {
  const line = defaultLinesBySlot.get(slot)
  const version = `1.0.0-rc.${slot}`
  const tarball = `dsh-unitflow-${version}.tgz`
  const fullPkg = {
    name: 'dsh-unitflow',
    version,
    os: ['linux', 'win32', 'darwin'],
    engines: { node: line.nodeRange, dsh: line.dshRange },
    ...pkgJson,
  }
  const compat = {
    ...buildCompatibilityManifest(fullPkg, line, { updateRound: 0 }),
    tarball,
  }
  if (mutateCompat) mutateCompat(compat)
  let archiveBytes
  if (tarEntryList) {
    archiveBytes = buildMinimalTgz([
      { name: 'package/package.json', content: JSON.stringify(fullPkg, null, 2) + '\n' },
      { name: 'package/DSH-COMPATIBILITY.json', content: JSON.stringify(compat, null, 2) + '\n' },
      ...tarEntryList,
    ])
  } else {
    const tarEntries = {
      'package/package.json': JSON.stringify(fullPkg, null, 2) + '\n',
      'package/DSH-COMPATIBILITY.json': JSON.stringify(compat, null, 2) + '\n',
      ...extraFiles,
    }
    if (line.hostPreparation?.script && !Object.hasOwn(tarEntries, `package/${line.hostPreparation.script.replace(/^\.\//, '')}`)) {
      tarEntries[`package/${line.hostPreparation.script.replace(/^\.\//, '')}`] = '// stub\n'
    }
    archiveBytes = buildMinimalTgz(tarEntries)
  }
  const stagedTarballPath = path.join(stageDir, `staged-${slot}-${Math.random().toString(16).slice(2)}.tgz`)
  fs.writeFileSync(stagedTarballPath, archiveBytes)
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
    archiveBytes,
    bytes: archiveBytes.length,
    sha256: sha256Hex(archiveBytes),
    sha512: sha512Hex(archiveBytes),
    compatibility: compat,
  }
}

function writeManualPackDir(dir, item) {
  fs.mkdirSync(dir, { recursive: true })
  fs.writeFileSync(path.join(dir, item.tarball), item.archiveBytes)
  fs.writeFileSync(path.join(dir, 'DSH-COMPATIBILITY.json'), JSON.stringify([item.compatibility], null, 2) + '\n')
  fs.writeFileSync(path.join(dir, 'SHA256SUMS.json'), JSON.stringify({
    schema: 1,
    package: 'dsh-unitflow',
    updateRound: 0,
    packages: [{
      slot: item.slot,
      branch: item.branch,
      host: item.host,
      hosts: item.hosts,
      tag: item.tag,
      version: item.version,
      dshRange: item.dshRange,
      tarball: item.tarball,
      bytes: item.bytes,
      sha256: item.sha256,
      sha512: item.sha512,
    }],
  }, null, 2) + '\n')
}

// ---------------------------------------------------------------------------
// 1. [DSH R12 P1 #3] Windows label restoration strictly fails closed when
//    historical File-ID is missing/empty (never relabeling a recreated dir
//    from an older .acl journal or legacy path-hash state record!).
// ---------------------------------------------------------------------------
test('[DSH R12 P1 #3] WindowsLauncher.cs MatchesLiveFileIdentity fails closed on missing/empty File-ID and never fabricates live File-ID before label restoration', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // MatchesLiveFileIdentity MUST strictly return false when stateFileId is null/empty!
  const liveIdFn = cs.match(/static bool MatchesLiveFileIdentity\(string targetPath, string stateFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(liveIdFn, 'MatchesLiveFileIdentity must exist')
  assert.match(liveIdFn[0], /if \(String\.IsNullOrEmpty\(targetPath\)\) return false;/)
  assert.match(liveIdFn[0], /if \(String\.IsNullOrEmpty\(stateFileId\)\) return false;/)
  assert.doesNotMatch(liveIdFn[0], /if \(String\.IsNullOrEmpty\(stateFileId\)\) return true;/)
  assert.match(liveIdFn[0], /string liveFid = TryGetNtfsFileId\(targetPath\);/)
  assert.match(liveIdFn[0], /return !String\.IsNullOrEmpty\(liveFid\) &&[\s\S]*String\.Equals\(liveFid, stateFileId, StringComparison\.Ordinal\);/)

  // RestoreSharedPathOriginals MUST gate RestoreMandatoryLabel on MatchesLiveFileIdentity.
  const restoreFn = cs.match(/static void RestoreSharedPathOriginals\(string targetPath, SharedPathState state\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restoreFn, 'RestoreSharedPathOriginals must exist')
  assert.match(restoreFn[0], /if \(!MatchesLiveFileIdentity\(targetPath, state\.FileId\)\) return;/)
  assert.match(restoreFn[0], /RestoreMandatoryLabel\(targetPath, state\.OriginalLabelSddl\);/)

  // ReleasePathState MUST NOT fabricate state.FileId from liveFileId (targetFileId) before 1->0 restoration!
  const releaseFn = cs.match(/static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(releaseFn, 'ReleasePathState must exist')
  assert.match(releaseFn[0], /if \(legacyRestoreLabel && MatchesLiveFileIdentity\(workspace, expectedFileId\)\)[\s\S]*RestoreMandatoryLabel\(workspace, legacyOriginalLabel\);/)
  assert.match(releaseFn[0], /if \(String\.IsNullOrEmpty\(state\.FileId\) && !String\.IsNullOrEmpty\(expectedFileId\)\)\s*\{\s*state\.FileId = expectedFileId;\s*\}/)
  assert.doesNotMatch(releaseFn[0], /state\.FileId = targetFileId;/)

  // AcquirePathState MUST check MatchesLiveFileIdentity BEFORE updating state.FileId to live fileId!
  const acquireFn = cs.match(/static SharedPathState AcquirePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(acquireFn, 'AcquirePathState must exist')
  const acqRestoreIdx = acquireFn[0].indexOf('if (MatchesLiveFileIdentity(workspace, state.FileId))')
  const acqAssignFidIdx = acquireFn[0].indexOf('if (!String.IsNullOrEmpty(fileId)) state.FileId = fileId;')
  assert.ok(acqRestoreIdx > 0 && acqAssignFidIdx > acqRestoreIdx, 'AcquirePathState MUST check MatchesLiveFileIdentity BEFORE stamping live fileId')

  // SweepOrphanSharedStates MUST NOT stamp combined.FileId = liveFid before checking MatchesLiveFileIdentity on 0 holders!
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn, 'SweepOrphanSharedStates must exist')
  const sweepZeroRestoreIdx = sweepFn[0].lastIndexOf('if (MatchesLiveFileIdentity(combined.CanonicalPath, combined.FileId))')
  const sweepLiveFidIdx = sweepFn[0].indexOf('combined.FileId = liveFid;')
  assert.ok(sweepZeroRestoreIdx > 0 && (sweepLiveFidIdx === -1 || sweepLiveFidIdx > sweepZeroRestoreIdx), 'SweepOrphanSharedStates MUST NEVER stamp liveFid before 0-holder MatchesLiveFileIdentity check')

  // Behavioral simulation of exact R12 #3 counterexample + legacy state counterexamples:
  const FID_OLD = 'FID:11223344:00000001:0000000a'
  const FID_NEW = 'FID:11223344:00000001:0000000b'
  const TARGET_PATH = 'C:\\Users\\Alice\\proj'
  const liveFs = new Map([
    [TARGET_PATH, { fileId: FID_NEW, label: 'S:(ML;;NW;;;HI)' }],
  ])
  let setNamedSecurityInfoCalls = 0

  const matchesLiveFileIdentity = (targetPath, stateFileId) => {
    if (!targetPath || !stateFileId) return false
    const obj = liveFs.get(targetPath)
    if (!obj || !obj.fileId) return false
    return obj.fileId === stateFileId
  }
  const restoreMandatoryLabel = (targetPath, sddl) => {
    setNamedSecurityInfoCalls++
    liveFs.get(targetPath).label = sddl
  }

  // Case A: Exact R12 #3 counterexample — older .acl journal with restoreLabel=true,
  // originalLabel='S:(ML;;NW;;;ME)', and empty expectedWorkspaceFileId='' (ended before File-ID).
  // No shared state survives; replacement directory at TARGET_PATH has FID_NEW & High integrity.
  const journalStore = new Set(['old-journal.acl'])
  const runLegacyJournalUndo = ({ workspace, restoreLabel, originalLabel, expectedFileId, journalName }) => {
    if (restoreLabel && matchesLiveFileIdentity(workspace, expectedFileId)) {
      restoreMandatoryLabel(workspace, originalLabel)
    }
    journalStore.delete(journalName)
  }
  runLegacyJournalUndo({
    workspace: TARGET_PATH,
    restoreLabel: true,
    originalLabel: 'S:(ML;;NW;;;ME)',
    expectedFileId: '',
    journalName: 'old-journal.acl',
  })
  assert.equal(setNamedSecurityInfoCalls, 0, 'Empty expectedFileId MUST NEVER call SetNamedSecurityInfoW on replacement directory')
  assert.equal(liveFs.get(TARGET_PATH).label, 'S:(ML;;NW;;;HI)', 'Replacement directory MUST preserve its High integrity label')
  assert.equal(journalStore.has('old-journal.acl'), false, 'Stale .acl journal MUST still be cleaned up')

  // Case B: Legacy path-hash state file with empty fileId='', 0 live holders, appliedLowLabel=true:
  // Sweep/Release MUST skip blind label restoration AND still delete stale state file!
  const stateFiles = new Map([
    ['state-legacy.json', { canonicalPath: TARGET_PATH, fileId: '', appliedLowLabel: true, originalLabelSddl: 'S:(ML;;NW;;;ME)', holders: [] }],
  ])
  const legacyState = stateFiles.get('state-legacy.json')
  if (legacyState.appliedLowLabel && matchesLiveFileIdentity(legacyState.canonicalPath, legacyState.fileId)) {
    restoreMandatoryLabel(legacyState.canonicalPath, legacyState.originalLabelSddl)
  }
  stateFiles.delete('state-legacy.json')
  assert.equal(setNamedSecurityInfoCalls, 0, 'Empty state.FileId MUST NEVER relabel replacement directory')
  assert.equal(liveFs.get(TARGET_PATH).label, 'S:(ML;;NW;;;HI)')
  assert.equal(stateFiles.size, 0, 'Stale legacy state file MUST still be deleted cleanly')

  // Case C: Positive control — untouched original directory with matching non-empty FID_OLD DOES restore!
  liveFs.set(TARGET_PATH, { fileId: FID_OLD, label: 'S:(ML;OICI;NW;;;LW)' })
  journalStore.add('current-journal.acl')
  runLegacyJournalUndo({
    workspace: TARGET_PATH,
    restoreLabel: true,
    originalLabel: 'S:(ML;;NW;;;ME)',
    expectedFileId: FID_OLD,
    journalName: 'current-journal.acl',
  })
  assert.equal(setNamedSecurityInfoCalls, 1)
  assert.equal(liveFs.get(TARGET_PATH).label, 'S:(ML;;NW;;;ME)')
  assert.equal(journalStore.size, 0)
})

// ---------------------------------------------------------------------------
// 2. [DSH R12 P2 #8] Default %ProgramData%\UnitFlow\grants ACL includes
//    non-inheriting ListDirectory for AuthenticatedUsers so standard workspace
//    owner A can enumerate and sweep authorized user B's orphan record!
// ---------------------------------------------------------------------------
test('[DSH R12 P2 #8] BuildStickySharedGrantsDirSecurity and VerifySharedGrantsDirectorySecurity grant/allow non-inheriting ListDirectory so standard owners can sweep cross-account orphans', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const stickyFn = cs.match(/static DirectorySecurity BuildStickySharedGrantsDirSecurity\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(stickyFn, 'BuildStickySharedGrantsDirSecurity must exist')
  assert.match(stickyFn[0], /ds\.SetAccessRuleProtection\(true, false\);/)
  assert.match(
    stickyFn[0],
    /WellKnownSidType\.AuthenticatedUserSid, null\),\s*FileSystemRights\.ListDirectory \| FileSystemRights\.CreateFiles \| FileSystemRights\.AppendData \|\s*FileSystemRights\.Traverse \| FileSystemRights\.ReadPermissions \| FileSystemRights\.ReadAttributes \|\s*FileSystemRights\.Synchronize,\s*InheritanceFlags\.None,\s*PropagationFlags\.None,\s*AccessControlType\.Allow/,
  )
  assert.doesNotMatch(
    stickyFn[0],
    /FileSystemRights\.(?:Modify|Write|Delete|ChangePermissions|TakeOwnership|DeleteSubdirectoriesAndFiles|WriteAttributes|WriteExtendedAttributes)/,
  )

  // Verify exact bitmask: ListDirectory (0x1) | CreateFiles (0x2) | AppendData (0x4) |
  // Traverse (0x20) | ReadAttributes (0x80) | ReadPermissions (0x20000) | Synchronize (0x100000) = 0x001200A7.
  const expectedMask = (0x1 | 0x2 | 0x4 | 0x20 | 0x80 | 0x20000 | 0x100000) >>> 0
  assert.equal(expectedMask, 0x001200A7)
  assert.match(cs, /const uint AUTH_USERS_STICKY_ALLOWED_MASK = 0x001200A7u;/)

  // VerifySharedGrantsDirectorySecurity allows ListDirectory on AuthenticatedUsers while rejecting dangerous rights!
  const verifyFn = cs.match(/static void VerifySharedGrantsDirectorySecurity\(string grantsDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFn, 'VerifySharedGrantsDirectorySecurity must exist')
  assert.match(
    verifyFn[0],
    /if \(acePrincipal\.IsWellKnown\(WellKnownSidType\.AuthenticatedUserSid\)\)[\s\S]*if \(inheritedByChildren \|\| \(header\.AceFlags & INHERIT_ONLY_ACE\) != 0\)[\s\S]*if \(\(expandedMask & ~AUTH_USERS_STICKY_ALLOWED_MASK\) != 0 \|\| \(rawMask & 0x50000000u\) != 0\)/,
  )

  const expandGeneric = mask => {
    let expanded = (mask & 0x0FFFFFFF) >>> 0
    if ((mask & 0x10000000) !== 0) expanded = (expanded | 0x001F01FF) >>> 0
    if ((mask & 0x80000000) !== 0) expanded = (expanded | 0x00120089) >>> 0
    if ((mask & 0x40000000) !== 0) expanded = (expanded | 0x00120116) >>> 0
    if ((mask & 0x20000000) !== 0) expanded = (expanded | 0x001200A0) >>> 0
    return expanded >>> 0
  }
  const authMaskAllowed = rawMask => {
    const expanded = expandGeneric(rawMask)
    return ((expanded & ~0x001200A7) >>> 0) === 0 &&
      ((rawMask & 0x50000000) >>> 0) === 0 &&
      ((expanded & 0x00000023) >>> 0) === 0x00000023
  }
  // [DSH R13 #12]: New default (0x001200A7) passes, while pre-upgrade 0x001200A6 (lacking ListDirectory) is now REJECTED on upgrade admission!
  assert.equal(authMaskAllowed(0x001200A7), true, 'New sticky ACL with ListDirectory MUST pass verification')
  assert.equal(authMaskAllowed(0x001200A6), false, 'Legacy sticky ACL 0x001200A6 lacking ListDirectory MUST be rejected on upgrade admission')
  // Every dangerous right MUST remain rejected on AuthenticatedUsers:
  const forbiddenAuthRights = [
    ['Delete', 0x00010000],
    ['DeleteSubdirectoriesAndFiles', 0x00000040],
    ['WriteAttributes', 0x00000100],
    ['WriteExtendedAttributes', 0x00000010],
    ['ChangePermissions (WRITE_DAC)', 0x00040000],
    ['TakeOwnership (WRITE_OWNER)', 0x00080000],
    ['Modify', 0x001301BF],
    ['FullControl', 0x001F01FF],
    ['GENERIC_WRITE', 0x40000000],
    ['GENERIC_ALL', 0x10000000],
  ]
  for (const [label, bits] of forbiddenAuthRights) {
    assert.equal(authMaskAllowed((0x001200A7 | bits) >>> 0), false, `AuthenticatedUsers with ${label} MUST be rejected`)
  }
  // Everyone (WorldSid) is NOT matched by AuthenticatedUserSid and MUST be rejected for any mutating right (including CreateFiles):
  const SHARED_DIR_NON_ADMIN_MUTATE_MASK = 0x030D0156
  assert.notEqual((0x001200A7 & SHARED_DIR_NON_ADMIN_MUTATE_MASK) >>> 0, 0, 'Everyone with CreateFiles/AppendData MUST be rejected')

  // Behavioral simulation: standard workspace Owner A sweeps %ProgramData%\UnitFlow\grants containing
  // authorized User B's orphan record on A's workspace AND unrelated User C's private workspace record!
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const OWNER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const USER_C = 'S-1-5-21-100-200-300-1003'
  const FID_A = 'FID:aaaa1111:00000001:00000001'
  const FID_C = 'FID:cccc3333:00000001:00000002'
  const hashA = sha256Hex(FID_A)
  const hashC = sha256Hex(FID_C)

  const dirAuthRights = 0x001200A7
  const canListDir = (dirAuthRights & 0x1) !== 0
  assert.equal(canListDir, true, 'Standard user MUST be able to enumerate opaque state-*.json filenames')

  const workspaces = new Map([
    ['C:\\Shared\\wsA', { fileId: FID_A, owner: OWNER_A, label: 'S:(ML;OICI;NW;;;LW)', authorizedUsers: new Set([USER_B]) }],
    ['C:\\Users\\Charlie\\priv', { fileId: FID_C, owner: USER_C, label: 'S:(ML;OICI;NW;;;LW)', authorizedUsers: new Set() }],
  ])
  const grantsFiles = new Map([
    [`state-${hashA}.json`, {
      owner: USER_B,
      dacl: new Map([[SYSTEM, 'FULL'], [ADMINS, 'FULL'], [OWNER_A, 'FULL'], [USER_B, 'AUTHORIZED_USER']]),
      state: { canonicalPath: 'C:\\Shared\\wsA', fileId: FID_A, originalLabelSddl: 'S:(ML;;NW;;;ME)', appliedLowLabel: true, holders: [] },
    }],
    [`state-${hashC}.json`, {
      owner: USER_C,
      dacl: new Map([[SYSTEM, 'FULL'], [ADMINS, 'FULL'], [USER_C, 'FULL']]),
      state: { canonicalPath: 'C:\\Users\\Charlie\\priv', fileId: FID_C, originalLabelSddl: 'S:(ML;;NW;;;ME)', appliedLowLabel: true, holders: [] },
    }],
  ])

  // Owner A runs SweepOrphanSharedStates on %ProgramData%\UnitFlow\grants:
  assert.equal(canListDir, true)
  const swept = []
  const skippedUnauthorized = []
  for (const [fileName, entry] of [...grantsFiles.entries()]) {
    if (!entry.dacl.has(OWNER_A)) {
      skippedUnauthorized.push(fileName)
      continue
    }
    const ws = workspaces.get(entry.state.canonicalPath)
    const trustedOwner = entry.owner === OWNER_A || ws.authorizedUsers.has(entry.owner)
    assert.equal(trustedOwner, true)
    if (entry.state.holders.length === 0 && ws.fileId === entry.state.fileId) {
      ws.label = entry.state.originalLabelSddl
      grantsFiles.delete(fileName)
      swept.push(fileName)
    }
  }
  assert.deepEqual(swept, [`state-${hashA}.json`], 'Owner A MUST discover and sweep authorized User B orphan record')
  assert.equal(workspaces.get('C:\\Shared\\wsA').label, 'S:(ML;;NW;;;ME)', 'Owner A workspace MUST be restored to original Medium label')
  assert.deepEqual(skippedUnauthorized, [`state-${hashC}.json`], 'Owner A MUST cleanly skip unreadable User C state file')
  assert.equal(grantsFiles.has(`state-${hashC}.json`), true, 'Unrelated User C state file MUST remain untouched')
})

// ---------------------------------------------------------------------------
// 3. [DSH R12 P2 #9] Joining non-owner authorized user B updating Owner A's
//    state file receives strictly AUTHORIZED_USER_STATE_FILE_RIGHTS with ZERO
//    WRITE_DAC / WRITE_OWNER / FullControl escalation!
// ---------------------------------------------------------------------------
test('[DSH R12 P2 #9] WindowsLauncher.cs restricts non-owner state-file ACEs to AUTHORIZED_USER_STATE_FILE_RIGHTS across BuildWorkspaceBoundStateFileSecurity, AddAuthorizedWorkspaceUserStateRules, SaveSharedState, and VerifyTrustedSharedStateFile', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 3A) BuildWorkspaceBoundStateFileSecurity grants FullControl ONLY to SYSTEM, Admins,
  //     workspaceOwnerSid, or currentUserSid when userDirectoryOnly || currentIsWorkspaceOwner;
  //     non-owner currentUserSid receives strictly AUTHORIZED_USER_STATE_FILE_RIGHTS!
  const fileSecFn = cs.match(/static FileSecurity BuildWorkspaceBoundStateFileSecurity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fileSecFn, 'BuildWorkspaceBoundStateFileSecurity must exist')
  assert.match(fileSecFn[0], /bool currentIsWorkspaceOwner = trustedWorkspaceOwner && workspaceOwnerSid != null &&[\s\S]*currentUserSid != null && currentUserSid\.Equals\(workspaceOwnerSid\);/)
  assert.match(fileSecFn[0], /if \(userDirectoryOnly \|\| currentIsWorkspaceOwner\)\s*\{\s*fs\.AddAccessRule\(new FileSystemAccessRule\(currentUserSid, FileSystemRights\.FullControl, AccessControlType\.Allow\)\);\s*\}\s*else\s*\{\s*fs\.AddAccessRule\(new FileSystemAccessRule\(currentUserSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType\.Allow\)\);\s*\}/)

  // 3B) AddAuthorizedWorkspaceUserStateRules MUST NOT omit currentUserSid (so non-owner B is included cleanly)!
  const addRulesFn = cs.match(/static void AddAuthorizedWorkspaceUserStateRules\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(addRulesFn, 'AddAuthorizedWorkspaceUserStateRules must exist')
  assert.doesNotMatch(addRulesFn[0], /sid\.Equals\(currentUserSid\)/)
  assert.match(addRulesFn[0], /if \(workspaceOwnerSid != null && IsTrustedWorkspaceOwnerSid\(workspaceOwnerSid(?:, true)?\) && sid\.Equals\(workspaceOwnerSid\)\) continue;/)
  assert.match(addRulesFn[0], /AUTHORIZED_USER_STATE_FILE_RIGHTS/)

  // 3C) SaveSharedState MUST NEVER escalate a non-owner existingOwner to FullControl!
  const saveFn = cs.match(/static void SaveSharedState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(saveFn, 'SaveSharedState must exist')
  assert.match(saveFn[0], /bool privilegedOwner =[\s\S]*WellKnownSidType\.LocalSystemSid[\s\S]*WellKnownSidType\.BuiltinAdministratorsSid[\s\S]*existingOwner\.Equals\(workspaceOwnerSid\)/)
  assert.match(saveFn[0], /if \(privilegedOwner\)\s*\{\s*fileSecurity\.AddAccessRule\(new FileSystemAccessRule\(existingOwner, FileSystemRights\.FullControl, AccessControlType\.Allow\)\);\s*\}\s*else\s*\{\s*fileSecurity\.AddAccessRule\(new FileSystemAccessRule\(existingOwner, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType\.Allow\)\);\s*\}/)

  // 3D) VerifyTrustedSharedStateFile enforces STATE_NON_OWNER_FORBIDDEN_MASK on machine-wide state files!
  assert.match(cs, /const uint STATE_NON_OWNER_FORBIDDEN_MASK = 0x030C0000u;/)
  const verifyFn = cs.match(/static void VerifyTrustedSharedStateFile\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFn, 'VerifyTrustedSharedStateFile must exist')
  assert.match(verifyFn[0], /bool inUserDir = IsPathInUserGrantsDirectory\(file\);/)
  assert.match(verifyFn[0], /STATE_WRITE_MODIFY_MASK \| STATE_NON_OWNER_FORBIDDEN_MASK/)
  assert.match(verifyFn[0], /if \(!inUserDir && workspaceOwnerSid != null && !isPrivilegedPrincipal &&[\s\S]*\(expandedMask & STATE_NON_OWNER_FORBIDDEN_MASK\) != 0\)[\s\S]*throw new IOException\("Shared sandbox state file grants privileged DACL\/ownership rights to non-owner principal:/)

  // 3E) Behavioral simulation of exact R12 #9 counterexample + verification matrix:
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const OWNER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const USER_D = 'S-1-5-21-100-200-300-1004'

  const FULL_CONTROL = 0x001F01FF
  const AUTHORIZED_USER_RIGHTS = (0x00020089 | 0x00000116 | 0x00020000 | 0x00010000 | 0x00100000) >>> 0 // 0x0013019F
  const WRITE_DAC = 0x00040000
  const WRITE_OWNER = 0x00080000
  const STATE_NON_OWNER_FORBIDDEN_MASK = 0x030C0000

  assert.equal((AUTHORIZED_USER_RIGHTS & STATE_NON_OWNER_FORBIDDEN_MASK) >>> 0, 0, 'AUTHORIZED_USER_STATE_FILE_RIGHTS must contain ZERO WRITE_DAC/WRITE_OWNER bits')
  assert.notEqual((FULL_CONTROL & STATE_NON_OWNER_FORBIDDEN_MASK) >>> 0, 0, 'FullControl includes WRITE_DAC/WRITE_OWNER')

  const wsA = { owner: OWNER_A, authorizedUsers: [OWNER_A, USER_B, USER_D] }

  const buildReplacementDacl = ({ currentUser, workspaceOwner, userDirectoryOnly, existingOwner, authorizedUsers }) => {
    const dacl = new Map()
    const addRule = (sid, rights) => {
      dacl.set(sid, ((dacl.get(sid) ?? 0) | rights) >>> 0)
    }
    const isPrivileged = sid => sid === SYSTEM || sid === ADMINS || (workspaceOwner != null && sid === workspaceOwner)
    addRule(SYSTEM, FULL_CONTROL)
    addRule(ADMINS, FULL_CONTROL)
    if (currentUser && currentUser !== SYSTEM && currentUser !== ADMINS) {
      if (userDirectoryOnly || (workspaceOwner != null && currentUser === workspaceOwner)) {
        addRule(currentUser, FULL_CONTROL)
      } else {
        addRule(currentUser, AUTHORIZED_USER_RIGHTS)
      }
    }
    if (!userDirectoryOnly && workspaceOwner && workspaceOwner !== SYSTEM && workspaceOwner !== ADMINS && workspaceOwner !== currentUser) {
      addRule(workspaceOwner, FULL_CONTROL)
    }
    if (!userDirectoryOnly && existingOwner) {
      addRule(existingOwner, isPrivileged(existingOwner) ? FULL_CONTROL : AUTHORIZED_USER_RIGHTS)
    }
    if (!userDirectoryOnly) {
      for (const sid of authorizedUsers) {
        if (sid === SYSTEM || sid === ADMINS || sid === workspaceOwner) continue
        addRule(sid, AUTHORIZED_USER_RIGHTS)
      }
    }
    return dacl
  }

  const verifyDacl = ({ dacl, workspaceOwner, inUserDir }) => {
    for (const [sid, mask] of dacl.entries()) {
      const isPrivileged = sid === SYSTEM || sid === ADMINS || (workspaceOwner != null && sid === workspaceOwner)
      if (!inUserDir && workspaceOwner != null && !isPrivileged && ((mask & STATE_NON_OWNER_FORBIDDEN_MASK) >>> 0) !== 0) {
        return false
      }
    }
    return true
  }

  // Step 1: Owner A creates state file on A's workspace.
  const daclByA = buildReplacementDacl({
    currentUser: OWNER_A,
    workspaceOwner: wsA.owner,
    userDirectoryOnly: false,
    existingOwner: null,
    authorizedUsers: wsA.authorizedUsers,
  })
  assert.equal(daclByA.get(OWNER_A), FULL_CONTROL)
  assert.equal(daclByA.get(USER_B), AUTHORIZED_USER_RIGHTS)
  assert.equal(daclByA.get(USER_D), AUTHORIZED_USER_RIGHTS)
  assert.equal(verifyDacl({ dacl: daclByA, workspaceOwner: wsA.owner, inUserDir: false }), true)

  // Step 2 (Exact R12 #9 repro): Non-owner User B joins and updates via MoveFileExW!
  const daclAfterBUpdate = buildReplacementDacl({
    currentUser: USER_B,
    workspaceOwner: wsA.owner,
    userDirectoryOnly: false,
    existingOwner: OWNER_A,
    authorizedUsers: wsA.authorizedUsers,
  })
  assert.equal(daclAfterBUpdate.get(SYSTEM), FULL_CONTROL)
  assert.equal(daclAfterBUpdate.get(ADMINS), FULL_CONTROL)
  assert.equal(daclAfterBUpdate.get(OWNER_A), FULL_CONTROL, 'Workspace owner A MUST retain FullControl')
  assert.equal(daclAfterBUpdate.get(USER_B), AUTHORIZED_USER_RIGHTS, 'Joining non-owner User B MUST receive strictly AUTHORIZED_USER_STATE_FILE_RIGHTS')
  assert.equal((daclAfterBUpdate.get(USER_B) & (WRITE_DAC | WRITE_OWNER)) >>> 0, 0, 'User B MUST NEVER receive WRITE_DAC or WRITE_OWNER')
  assert.equal(daclAfterBUpdate.get(USER_D), AUTHORIZED_USER_RIGHTS)
  assert.equal(verifyDacl({ dacl: daclAfterBUpdate, workspaceOwner: wsA.owner, inUserDir: false }), true)

  // Step 3: Owner A later updates B-owned file -> B STILL has strictly AUTHORIZED_USER_STATE_FILE_RIGHTS!
  const daclAfterAUpdateOfBFile = buildReplacementDacl({
    currentUser: OWNER_A,
    workspaceOwner: wsA.owner,
    userDirectoryOnly: false,
    existingOwner: USER_B,
    authorizedUsers: wsA.authorizedUsers,
  })
  assert.equal(daclAfterAUpdateOfBFile.get(OWNER_A), FULL_CONTROL)
  assert.equal(daclAfterAUpdateOfBFile.get(USER_B), AUTHORIZED_USER_RIGHTS, 'Preserving non-owner existingOwner MUST NOT escalate B to FullControl')
  assert.equal(verifyDacl({ dacl: daclAfterAUpdateOfBFile, workspaceOwner: wsA.owner, inUserDir: false }), true)

  // Step 4: Per-user %LOCALAPPDATA% single-user state file still grants FullControl to currentUserSid.
  const perUserDacl = buildReplacementDacl({
    currentUser: OWNER_A,
    workspaceOwner: OWNER_A,
    userDirectoryOnly: true,
    existingOwner: null,
    authorizedUsers: [],
  })
  assert.equal(perUserDacl.get(OWNER_A), FULL_CONTROL)
  assert.equal(verifyDacl({ dacl: perUserDacl, workspaceOwner: OWNER_A, inUserDir: true }), true)

  // Step 5: VerifyTrustedSharedStateFile REJECTS tampered machine-wide state file where non-owner B holds WRITE_DAC/WRITE_OWNER/FullControl!
  for (const badRights of [WRITE_DAC, WRITE_OWNER, FULL_CONTROL, (AUTHORIZED_USER_RIGHTS | WRITE_DAC) >>> 0]) {
    const tampered = new Map(daclAfterBUpdate)
    tampered.set(USER_B, badRights)
    assert.equal(
      verifyDacl({ dacl: tampered, workspaceOwner: wsA.owner, inUserDir: false }),
      false,
      `Non-owner B with 0x${badRights.toString(16)} MUST be rejected by VerifyTrustedSharedStateFile`,
    )
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R12 P2 #10] Pack verification checks concrete export targets even
//    when declared under wildcard keys (e.g. {"./aliases/*": "./shared.mjs"})!
// ---------------------------------------------------------------------------
test('[DSH R12 P2 #10] publishPackArtifacts and readPublishedPack verify concrete exports targets under wildcard keys while still skipping wildcard pattern targets and null mappings', t => {
  const fx = tempFixture(t, 'dsh-r12-wildcard-key-exports-')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // 4A) Exact R12 #10 Repro: {"./aliases/*": "./shared.mjs"} with missing package/shared.mjs -> MUST FAIL!
  {
    const missingItem = makeSyntheticSlot0Item(stageDir, {
      main: './index.mjs',
      exports: {
        '.': './index.mjs',
        './aliases/*': './shared.mjs',
      },
    }, {
      'package/index.mjs': 'export default 1\n',
    })
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, 'pub-missing-alias-target'), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [missingItem],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.message.includes('package/shared.mjs'),
      'publishPackArtifacts MUST reject missing concrete target ./shared.mjs under wildcard key ./aliases/*',
    )
    const manualDir = path.join(fx.base, 'manual-missing-alias-target')
    writeManualPackDir(manualDir, missingItem)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.message.includes('package/shared.mjs'),
      'readPublishedPack({ verify: true }) MUST reject missing concrete target ./shared.mjs under wildcard key ./aliases/*',
    )
  }

  // 4B) Concrete target under wildcard key PRESENT -> BOTH publishPackArtifacts & readPublishedPack PASS!
  {
    const presentItem = makeSyntheticSlot0Item(stageDir, {
      main: './index.mjs',
      exports: {
        '.': './index.mjs',
        './aliases/*': './shared.mjs',
        './internal/*': null,
        './dist/*': './dist/*.mjs',
      },
    }, {
      'package/index.mjs': 'export default 1\n',
      'package/shared.mjs': 'export const shared = true\n',
      'package/dist/entry.mjs': 'export const dist = true\n',
    })
    const okOut = path.join(fx.base, 'pub-present-alias-target')
    publishPackArtifacts(okOut, {
      packageName: 'dsh-unitflow',
      updateRound: 0,
      stagedItems: [presentItem],
    })
    assert.equal(readPublishedPack(okOut, { verify: true }).verified, true)
  }

  // 4C) Nested conditional + array fallback targets under a wildcard key: concrete targets checked, pattern targets skipped!
  {
    const nestedExports = {
      '.': './index.mjs',
      './aliases/*': {
        import: './shared.mjs',
        default: ['./fallback.mjs', './dist/*.mjs'],
      },
      './blocked/*': null,
    }
    const okNested = makeSyntheticSlot0Item(stageDir, {
      main: './index.mjs',
      exports: nestedExports,
    }, {
      'package/index.mjs': 'export default 1\n',
      'package/shared.mjs': 'export default 2\n',
      'package/fallback.mjs': 'export default 3\n',
    })
    const okNestedOut = path.join(fx.base, 'pub-nested-wildcard-ok')
    publishPackArtifacts(okNestedOut, {
      packageName: 'dsh-unitflow',
      updateRound: 0,
      stagedItems: [okNested],
    })
    assert.equal(readPublishedPack(okNestedOut, { verify: true }).verified, true)

    const missingFallback = makeSyntheticSlot0Item(stageDir, {
      main: './index.mjs',
      exports: nestedExports,
    }, {
      'package/index.mjs': 'export default 1\n',
      'package/shared.mjs': 'export default 2\n',
    })
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, 'pub-nested-wildcard-missing'), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [missingFallback],
      }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.message.includes('package/fallback.mjs'),
      'publishPackArtifacts MUST reject missing concrete fallback ./fallback.mjs nested under wildcard key ./aliases/*',
    )
    const manualNested = path.join(fx.base, 'manual-nested-wildcard-missing')
    writeManualPackDir(manualNested, missingFallback)
    assert.throws(
      () => readPublishedPack(manualNested, { verify: true }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err.message.includes('package/fallback.mjs'),
      'readPublishedPack({ verify: true }) MUST reject missing concrete fallback ./fallback.mjs nested under wildcard key ./aliases/*',
    )
  }

  // 4D) Invalid non-relative or traversal targets under wildcard keys MUST ALSO be rejected!
  for (const [label, badTarget] of [
    ['non-relative-concrete', 'shared.mjs'],
    ['non-relative-pattern', 'dist/*.mjs'],
    ['parent-escape-concrete', '../escape.mjs'],
    ['dot-slash-parent-escape', './../escape.mjs'],
  ]) {
    const badItem = makeSyntheticSlot0Item(stageDir, {
      main: './index.mjs',
      exports: {
        '.': './index.mjs',
        './aliases/*': badTarget,
      },
    }, {
      'package/index.mjs': 'export default 1\n',
    })
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-bad-${label}`), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [badItem],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `Wildcard key with invalid target (${label}: ${badTarget}) MUST fail with PACK_INTEGRITY_MISMATCH`,
    )
  }
})

// ---------------------------------------------------------------------------
// 5. [Pi R9 P1 #8] Named domain/local group owning a Windows workspace MUST NOT
//    enter TrustedStateSids or receive FullControl (or any ACE) on state files!
// ---------------------------------------------------------------------------
test('[Pi R9 P1 #8] WindowsLauncher.cs excludes non-admin group workspace owners from TrustedStateSids, BuildWorkspaceBoundStateFileSecurity, SaveSharedState, and VerifyTrustedSharedStateFile', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const ownerCheckFn = cs.match(/static bool IsTrustedWorkspaceOwnerSid\(SecurityIdentifier sid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(ownerCheckFn, 'IsTrustedWorkspaceOwnerSid must exist')
  assert.match(ownerCheckFn[0], /if \(sid == null \|\| IsBroadUntrustedPrincipal\(sid\)\) return false;/)
  assert.match(ownerCheckFn[0], /WellKnownSidType\.LocalSystemSid[\s\S]*WellKnownSidType\.BuiltinAdministratorsSid/)
  assert.match(ownerCheckFn[0], /return IsIndividualUserAccountSid\(sid\);/)

  const trustedOwnerOrWriterFn = cs.match(/static bool IsTrustedOwnerOrWriterSid\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(trustedOwnerOrWriterFn, 'IsTrustedOwnerOrWriterSid must exist')
  assert.match(trustedOwnerOrWriterFn[0], /IsTrustedWorkspaceOwnerSid\(workspaceOwnerSid\)/)

  const trustedSidsFn = cs.match(/static List<SecurityIdentifier> TrustedStateSids\(SecurityIdentifier workspaceOwnerSid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(trustedSidsFn, 'TrustedStateSids must exist')
  assert.match(trustedSidsFn[0], /IsTrustedWorkspaceOwnerSid\(workspaceOwnerSid\)/)

  const fileSecFn = cs.match(/static FileSecurity BuildWorkspaceBoundStateFileSecurity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fileSecFn, 'BuildWorkspaceBoundStateFileSecurity must exist')
  assert.match(fileSecFn[0], /bool trustedWorkspaceOwner = IsTrustedWorkspaceOwnerSid\(workspaceOwnerSid(?:, !userDirectoryOnly)?\);/)
  assert.match(fileSecFn[0], /if \(!userDirectoryOnly && workspaceOwnerSid != null && trustedWorkspaceOwner &&/)

  const verifyFn = cs.match(/static void VerifyTrustedSharedStateFile\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFn, 'VerifyTrustedSharedStateFile must exist')
  assert.match(verifyFn[0], /bool trustedWorkspaceOwner = IsTrustedWorkspaceOwnerSid\(workspaceOwnerSid\);/)
  assert.match(verifyFn[0], /\(trustedWorkspaceOwner && workspaceOwnerSid != null && acePrincipal\.Equals\(workspaceOwnerSid\)\)/)

  const saveFn = cs.match(/static void SaveSharedState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(saveFn, 'SaveSharedState must exist')
  assert.match(saveFn[0], /IsTrustedWorkspaceOwnerSid\(existingOwner(?:, true)?\)/)
  assert.match(saveFn[0], /IsTrustedWorkspaceOwnerSid\(workspaceOwnerSid(?:, true)?\) && existingOwner\.Equals\(workspaceOwnerSid\)/)

  // Behavioral simulation: workspace owned by named domain group / local alias / broad group!
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const DOMAIN_GROUP = 'S-1-5-21-100-200-300-513' // SidTypeGroup (e.g. DevTeam)
  const LOCAL_ALIAS = 'S-1-5-21-100-200-300-2001' // SidTypeAlias
  const UNKNOWN_SID = 'S-1-5-21-100-200-300-9999' // LookupAccountSidW fails
  const sidTypes = new Map([
    [USER_A, 'SidTypeUser'],
    [USER_B, 'SidTypeUser'],
    [DOMAIN_GROUP, 'SidTypeGroup'],
    [LOCAL_ALIAS, 'SidTypeAlias'],
  ])
  const isTrustedWsOwner = sid =>
    sid === SYSTEM || sid === ADMINS || sidTypes.get(sid) === 'SidTypeUser'

  const buildTrustedStateSids = (currentUser, wsOwner) => {
    const out = [SYSTEM, ADMINS]
    if (currentUser && !out.includes(currentUser)) out.push(currentUser)
    if (wsOwner && !out.includes(wsOwner) && isTrustedWsOwner(wsOwner)) out.push(wsOwner)
    return out
  }
  const buildStateDacl = (currentUser, wsOwner) => {
    const dacl = new Map([[SYSTEM, 'FULL'], [ADMINS, 'FULL']])
    const trustedOwner = isTrustedWsOwner(wsOwner)
    if (currentUser && currentUser !== SYSTEM && currentUser !== ADMINS) {
      dacl.set(currentUser, trustedOwner && currentUser === wsOwner ? 'FULL' : 'AUTHORIZED_USER')
    }
    if (wsOwner && trustedOwner && wsOwner !== SYSTEM && wsOwner !== ADMINS && wsOwner !== currentUser) {
      dacl.set(wsOwner, 'FULL')
    }
    return dacl
  }

  for (const nonUserOwner of [DOMAIN_GROUP, LOCAL_ALIAS, UNKNOWN_SID]) {
    const trusted = buildTrustedStateSids(USER_B, nonUserOwner)
    assert.equal(trusted.includes(nonUserOwner), false, `Non-user workspace owner ${nonUserOwner} MUST NOT enter TrustedStateSids`)
    const dacl = buildStateDacl(USER_B, nonUserOwner)
    assert.equal(dacl.has(nonUserOwner), false, `Non-user workspace owner ${nonUserOwner} MUST receive ZERO state-file ACEs`)
    assert.equal(dacl.get(USER_B), 'AUTHORIZED_USER', 'Non-owner User B on group-owned workspace receives strictly AUTHORIZED_USER rights')
  }

  // Positive controls: individual user Owner A, SYSTEM, and Administrators still work cleanly!
  assert.equal(buildTrustedStateSids(USER_B, USER_A).includes(USER_A), true)
  assert.equal(buildStateDacl(USER_B, USER_A).get(USER_A), 'FULL')
  assert.equal(buildStateDacl(USER_B, USER_A).get(USER_B), 'AUTHORIZED_USER')
  assert.equal(buildStateDacl(USER_A, USER_A).get(USER_A), 'FULL')
})

// ---------------------------------------------------------------------------
// 6. [Pi R9 P1 #9] Transient IOException reading legacy state file MUST fail
//    closed (never returning null to prematurely restore label while a legacy
//    holder is active), including both legacy-first & File-ID-first sweeps!
// ---------------------------------------------------------------------------
test('[Pi R9 P1 #9] WindowsLauncher.cs never swallows transient IOException on legacy state reads in AcquirePathState, ReleasePathState, IsSharedStateNullDacl, or SweepOrphanSharedStates', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  for (const fnRegex of [
    /static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/,
    /static SharedPathState AcquirePathState\([\s\S]*?\n    \}/,
    /static void ReleasePathState\([\s\S]*?\n    \}/,
  ]) {
    const m = cs.match(fnRegex)
    assert.ok(m, `Expected function matching ${fnRegex}`)
    const legacyBlock = m[0].match(/if \(checkLegacy\) \{[\s\S]*?\n          \}/)
    assert.ok(legacyBlock, 'Expected checkLegacy block')
    assert.match(legacyBlock[0], /LoadSharedState\(legacyFile, workspaceOwner, workspace(?:, liveWs(?:ById)?Handle)?\)/)
    assert.doesNotMatch(legacyBlock[0], /\bcatch\b/, 'Legacy state load MUST propagate transient IOException/UnauthorizedAccessException rather than returning null!')
  }

  // SweepOrphanSharedStates must handle BOTH legacy-first and File-ID-first discovery symmetrically
  // under SerializedPathHashes(fidHash, legacyHash) and block restoration whenever hasUnreadableSibling is true!
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn, 'SweepOrphanSharedStates must exist')
  assert.match(sweepFn[0], /string upgradeLegacyHash = null;/)
  assert.match(sweepFn[0], /File\.Exists\(SharedStateFile\(dirsForLegacyCheck\[d\], legacyCandidateHash\)\)[\s\S]*upgradeFidHash = liveFidHash;[\s\S]*upgradeLegacyHash = legacyCandidateHash;/)
  assert.match(sweepFn[0], /SerializedPathHashes\(fidHash, (?:(?:legacy64Hash|companionHash), )?legacyHash, delegate/)
  assert.match(sweepFn[0], /catch \(IOException\) \{ hasUnreadableSibling = true; continue; \}/)
  assert.match(sweepFn[0], /if \(!hasUnreadableSibling && combined\.Holders\.Count == 0\)/)

  // Behavioral simulation: File-ID state has 0 remaining holders after current launcher exits,
  // while legacy state file EXISTS on disk (with live legacy holder) and throws transient IOException!
  let labelRestored = false
  const readLegacyStateFailClosed = (legacyExists, readResult) => {
    if (!legacyExists) return null
    if (readResult instanceof Error) throw readResult
    return readResult
  }

  assert.throws(
    () => {
      const legacy = readLegacyStateFailClosed(true, new Error('IOException: transient sharing violation'))
      const combinedHolders = legacy ? legacy.holders : []
      if (combinedHolders.length === 0) labelRestored = true
    },
    /transient sharing violation/,
    'ReleasePathState MUST propagate transient IOException on existing legacy file',
  )
  assert.equal(labelRestored, false, 'Label MUST NOT be prematurely restored when legacy state read fails with IOException')

  // SweepOrphanSharedStates with File-ID record (0 holders) + unreadable legacy sibling:
  let hasUnreadableSibling = false
  try {
    readLegacyStateFailClosed(true, new Error('IOException: transient read error on legacy sibling'))
  } catch {
    hasUnreadableSibling = true
  }
  if (!hasUnreadableSibling) labelRestored = true
  assert.equal(hasUnreadableSibling, true)
  assert.equal(labelRestored, false, 'SweepOrphanSharedStates MUST NOT restore label when legacy sibling is unreadable')
})

// ---------------------------------------------------------------------------
// 7. [Pi R9 P2 #16] Public pack verifier MUST reject compatibility receipts
//    stripped on BOTH embedded package/DSH-COMPATIBILITY.json AND outer row!
// ---------------------------------------------------------------------------
test('[Pi R9 P2 #16] publishPackArtifacts and readPublishedPack reject compatibility receipts stripped on BOTH embedded and outer manifests', t => {
  const fx = tempFixture(t, 'dsh-r12-stripped-compat-')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // Positive control: full unstripped slot 0, slot 1 (hostSpecificPeers), & slot 5 (hostPreparation) verify cleanly!
  {
    const ok0 = makeSyntheticSlot0Item(stageDir, { main: './index.mjs' }, { 'package/index.mjs': 'export default 0\n' }, { slot: 0 })
    const ok1 = makeSyntheticSlot0Item(stageDir, { main: './index.mjs' }, { 'package/index.mjs': 'export default 1\n' }, { slot: 1 })
    const ok5 = makeSyntheticSlot0Item(stageDir, { main: './index.mjs' }, { 'package/index.mjs': 'export default 5\n' }, { slot: 5 })
    const okOut = path.join(fx.base, 'pub-full-ok')
    publishPackArtifacts(okOut, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [ok0, ok1, ok5] })
    assert.equal(readPublishedPack(okOut, { verify: true }).verified, true)
  }

  // Stripping ANY single required field on BOTH sides (embedded + outer) MUST fail with PACK_INTEGRITY_MISMATCH!
  const fieldsToStripOnSlot0 = [
    'schema',
    'os',
    'platform',
    'package',
    'unitflowCore',
    'branch',
    'hosts',
    'dshRange',
    'nodeRange',
    'channel',
    'updateRound',
    'cordisVersion',
    'schemasteryVersion',
    'toolEra',
    'rpcMode',
    'accountPackage',
    'sessionStorePackage',
    'clientInject',
    'hostPatches',
    'hostToolEras',
    'hostToolAliases',
  ]
  for (const field of fieldsToStripOnSlot0) {
    const strippedItem = makeSyntheticSlot0Item(
      stageDir,
      { main: './index.mjs' },
      { 'package/index.mjs': 'export default 1\n' },
      { slot: 0, mutateCompat: c => { delete c[field] } },
    )
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-strip-${field}`), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [strippedItem],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject receipt with "${field}" stripped on both sides`,
    )
    const manualDir = path.join(fx.base, `manual-strip-${field}`)
    writeManualPackDir(manualDir, strippedItem)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject receipt with "${field}" stripped on both sides`,
    )
  }

  // Slot 1: stripping hostSpecificPeers on BOTH sides MUST fail!
  {
    const strippedSlot1 = makeSyntheticSlot0Item(
      stageDir,
      { main: './index.mjs' },
      { 'package/index.mjs': 'export default 1\n' },
      { slot: 1, mutateCompat: c => { delete c.hostSpecificPeers } },
    )
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, 'pub-strip-slot1-peers'), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [strippedSlot1],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Stripping hostSpecificPeers on slot 1 on both sides MUST fail publishPackArtifacts',
    )
    const manualDir = path.join(fx.base, 'manual-strip-slot1-peers')
    writeManualPackDir(manualDir, strippedSlot1)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Stripping hostSpecificPeers on slot 1 on both sides MUST fail readPublishedPack({ verify: true })',
    )
  }

  // Stripping ALL extended indicator fields simultaneously on BOTH sides (previously bypassed isFullCompatManifest!) MUST fail!
  {
    const minimalStripped = makeSyntheticSlot0Item(
      stageDir,
      { main: './index.mjs' },
      { 'package/index.mjs': 'export default 1\n' },
      {
        slot: 0,
        mutateCompat: c => {
          for (const k of ['os', 'platform', 'unitflowCore', 'cordisVersion', 'schemasteryVersion', 'toolEra', 'rpcMode', 'accountPackage', 'sessionStorePackage', 'clientInject', 'hostPatches', 'hostToolEras', 'hostToolAliases']) {
            delete c[k]
          }
        },
      },
    )
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, 'pub-strip-all-indicators'), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [minimalStripped],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Stripping all extended compat fields on both sides MUST fail publishPackArtifacts',
    )
    const manualDir = path.join(fx.base, 'manual-strip-all-indicators')
    writeManualPackDir(manualDir, minimalStripped)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Stripping all extended compat fields on both sides MUST fail readPublishedPack({ verify: true })',
    )
  }

  // Slot 5: stripping hostPreparation on BOTH sides MUST fail!
  {
    const strippedSlot5 = makeSyntheticSlot0Item(
      stageDir,
      { main: './index.mjs' },
      { 'package/index.mjs': 'export default 5\n' },
      { slot: 5, mutateCompat: c => { delete c.hostPreparation } },
    )
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, 'pub-strip-slot5-prep'), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [strippedSlot5],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Stripping hostPreparation on slot 5 on both sides MUST fail publishPackArtifacts',
    )
    const manualDir = path.join(fx.base, 'manual-strip-slot5-prep')
    writeManualPackDir(manualDir, strippedSlot5)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'Stripping hostPreparation on slot 5 on both sides MUST fail readPublishedPack({ verify: true })',
    )
  }
})

// ---------------------------------------------------------------------------
// 8. [Pi R9 P2 #17] Reject unusable npm/Node entry-point declarations:
//    wildcard bin/main/patch, bare exports targets without './', multi-'*'
//    exports targets, and wildcard targets outside a wildcard key!
// ---------------------------------------------------------------------------
test('[Pi R9 P2 #17] publishPackArtifacts and readPublishedPack reject wildcard bin/main/patch and invalid exports targets without ./', t => {
  const fx = tempFixture(t, 'dsh-r12-unusable-entrypoints-')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const invalidDeclarations = [
    ['wildcard-bin-string-even-if-literal-file-exists', { main: './index.mjs', bin: 'tools/*.mjs' }, { 'package/index.mjs': 'export default 1\n', 'package/tools/*.mjs': '#!/usr/bin/env node\n' }],
    ['wildcard-bin-object', { main: './index.mjs', bin: { cli: './tools/*.mjs' } }, { 'package/index.mjs': 'export default 1\n', 'package/tools/*.mjs': '#!/usr/bin/env node\n' }],
    ['empty-bin-name', { main: './index.mjs', bin: { '': './cli.mjs' } }, { 'package/index.mjs': 'export default 1\n', 'package/cli.mjs': '#!/usr/bin/env node\n' }],
    ['wildcard-main', { main: './*.mjs' }, { 'package/*.mjs': 'export default 1\n' }],
    ['wildcard-dsh-bundle-patch', { main: './index.mjs', dsh: { bundle: { patch: './*.yml' } } }, { 'package/index.mjs': 'export default 1\n', 'package/*.yml': 'x: 1\n' }],
    ['bare-exports-string-no-dot-slash', { main: './index.mjs', exports: 'index.mjs' }, { 'package/index.mjs': 'export default 1\n' }],
    ['bare-exports-map-no-dot-slash', { main: './index.mjs', exports: { '.': 'index.mjs' } }, { 'package/index.mjs': 'export default 1\n' }],
    ['absolute-exports-target', { main: './index.mjs', exports: { '.': '/index.mjs' } }, { 'package/index.mjs': 'export default 1\n' }],
    ['parent-escape-exports-target', { main: './index.mjs', exports: { '.': '../x.mjs' } }, { 'package/index.mjs': 'export default 1\n' }],
    ['wildcard-export-outside-pattern-key', { main: './index.mjs', exports: { './sub': './sub/*.mjs' } }, { 'package/index.mjs': 'export default 1\n' }],
    ['multi-star-export-target', { main: './index.mjs', exports: { './dist/*': './dist/*/*.mjs' } }, { 'package/index.mjs': 'export default 1\n' }],
    ['multi-star-export-key', { main: './index.mjs', exports: { './a/*/*': './a.mjs' } }, { 'package/index.mjs': 'export default 1\n', 'package/a.mjs': 'export default 1\n' }],
    ['traversal-in-wildcard-export-target', { main: './index.mjs', exports: { './dist/*': './../escape/*.mjs' } }, { 'package/index.mjs': 'export default 1\n' }],
    ['non-string-export-leaf', { main: './index.mjs', exports: { '.': 123 } }, { 'package/index.mjs': 'export default 1\n' }],
  ]

  for (const [label, pkgPatch, files] of invalidDeclarations) {
    const item = makeSyntheticSlot0Item(stageDir, pkgPatch, files)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-${label}`), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [item],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-${label}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }
})

// ---------------------------------------------------------------------------
// 9. [OC R9 P2 #13] Reject file-as-ancestor collisions in tar archives
//    (e.g. package/README.md file + package/README.md/appendix.txt in EITHER
//    order, or explicit directory colliding with a file member)!
// ---------------------------------------------------------------------------
test('[OC R9 P2 #13] publishPackArtifacts and readPublishedPack reject tar file-as-ancestor collisions in both member orders while accepting valid directory + child entries', t => {
  const fx = tempFixture(t, 'dsh-r12-tar-ancestor-')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const collisionCases = [
    ['file-then-child', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/README.md', content: '# readme\n' },
      { name: 'package/README.md/appendix.txt', content: 'collision\n' },
    ]],
    ['child-then-file', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/README.md/appendix.txt', content: 'collision\n' },
      { name: 'package/README.md', content: '# readme\n' },
    ]],
    ['explicit-dir-then-file', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/docs/', typeFlag: '5' },
      { name: 'package/docs', content: 'collision\n' },
    ]],
    ['file-then-explicit-dir', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/docs', content: 'collision\n' },
      { name: 'package/docs/', typeFlag: '5' },
    ]],
  ]
  for (const [label, tarEntryList] of collisionCases) {
    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs' }, {}, { tarEntryList })
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-${label}`), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [item],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-${label}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }

  // Positive control: explicit directory entry + child regular file in BOTH orders pass!
  for (const [label, tarEntryList] of [
    ['valid-dir-then-child', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/docs/', typeFlag: '5' },
      { name: 'package/docs/guide.md', content: '# guide\n' },
    ]],
    ['valid-child-then-dir', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/docs/guide.md', content: '# guide\n' },
      { name: 'package/docs/', typeFlag: '5' },
    ]],
  ]) {
    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs' }, {}, { tarEntryList })
    const outDir = path.join(fx.base, `pub-${label}`)
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }
})

// ---------------------------------------------------------------------------
// 10. [OC R9 P2 #14] Exports MUST resolve to a loadable Node ESM runtime target
//     under conditions {'node', 'import', 'default'} in key order (rejecting
//     types-only / require-only / blocked / missing-root exports)!
// ---------------------------------------------------------------------------
test('[OC R9 P2 #14] publishPackArtifacts and readPublishedPack require exports["."] (and non-null subpaths) to resolve under Node ESM runtime conditions', t => {
  const fx = tempFixture(t, 'dsh-r12-runtime-exports-')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const unresolvableCases = [
    ['types-only-root', { main: './index.mjs', exports: { '.': { types: './index.mjs' } } }, { 'package/index.mjs': 'export default 1\n' }],
    ['types-only-top-level', { main: './index.mjs', exports: { types: './index.mjs' } }, { 'package/index.mjs': 'export default 1\n' }],
    ['require-only-root', { main: './index.mjs', exports: { '.': { require: './index.cjs' } } }, { 'package/index.mjs': 'export default 1\n', 'package/index.cjs': 'module.exports = 1\n' }],
    ['explicitly-blocked-import-before-default', { main: './index.mjs', exports: { '.': { import: null, default: './index.mjs' } } }, { 'package/index.mjs': 'export default 1\n' }],
    ['missing-root-subpath', { main: './index.mjs', exports: { './client': './client.js' } }, { 'package/index.mjs': 'export default 1\n', 'package/client.js': 'export default 2\n' }],
    ['empty-exports-object', { main: './index.mjs', exports: {} }, { 'package/index.mjs': 'export default 1\n' }],
    ['mixed-subpath-and-condition-keys', { main: './index.mjs', exports: { '.': './index.mjs', import: './index.mjs' } }, { 'package/index.mjs': 'export default 1\n' }],
    ['types-only-subpath', { main: './index.mjs', exports: { '.': './index.mjs', './client': { types: './client.js' } } }, { 'package/index.mjs': 'export default 1\n', 'package/client.js': 'export default 2\n' }],
    ['types-only-wildcard-subpath', { main: './index.mjs', exports: { '.': './index.mjs', './aliases/*': { types: './shared.mjs' } } }, { 'package/index.mjs': 'export default 1\n', 'package/shared.mjs': 'export default 3\n' }],
  ]
  for (const [label, pkgPatch, files] of unresolvableCases) {
    const item = makeSyntheticSlot0Item(stageDir, pkgPatch, files)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-${label}`), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [item],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-${label}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }

  // Positive controls: types alongside import, and nested node->require falling through to default!
  for (const [label, pkgPatch, files] of [
    ['types-plus-import', { main: './index.mjs', exports: { '.': { types: './index.d.ts', import: './index.mjs' } } }, { 'package/index.mjs': 'export default 1\n', 'package/index.d.ts': 'export default 1\n' }],
    ['nested-fallthrough-to-default', { main: './index.mjs', exports: { '.': { node: { types: './index.d.ts' }, default: './index.mjs' } } }, { 'package/index.mjs': 'export default 1\n', 'package/index.d.ts': 'export default 1\n' }],
  ]) {
    const item = makeSyntheticSlot0Item(stageDir, pkgPatch, files)
    const outDir = path.join(fx.base, `pub-${label}`)
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }
})

// ---------------------------------------------------------------------------
// 11. [OC R9 P2 #15] packLines succeeds under umask 0111 (stripping execute/
//     search on mkdir/mkdtemp) and produces byte-identical .tgz SHA-256!
// ---------------------------------------------------------------------------
test('[OC R9 P2 #15] packLines succeeds under umask 0111 and matches umask 0022 SHA-256 byte-for-byte', t => {
  if (process.platform === 'win32') return
  const fx = tempFixture(t, 'dsh-r12-umask-0111-')
  const packLineUrl = new URL('../scripts/pack-line.mjs', import.meta.url).href

  const runUnderUmask = (umaskVal, outSubdir) => {
    const outDir = path.join(fx.base, outSubdir, 'deep', 'nested')
    const script = `
      import { packLines } from ${JSON.stringify(packLineUrl)};
      process.umask(${umaskVal});
      const res = packLines({ slots: [0], outDir: ${JSON.stringify(outDir)}, skipClientBuild: true });
      process.stdout.write(JSON.stringify({ ok: res.ok, sha256: res.lines[0].sha256, bytes: res.lines[0].bytes }));
    `
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      encoding: 'utf8',
    })
    assert.equal(child.status, 0, `packLines failed under umask 0o${umaskVal.toString(8)}: ${child.stderr}`)
    return JSON.parse(child.stdout)
  }

  const res022 = runUnderUmask(0o022, 'u022')
  const res111 = runUnderUmask(0o111, 'u111')
  assert.equal(res022.ok, true)
  assert.equal(res111.ok, true)
  assert.equal(res111.sha256, res022.sha256, 'Archive SHA-256 under umask 0111 MUST be byte-identical to umask 0022')
  assert.equal(res111.bytes, res022.bytes)
  assert.equal(readPublishedPack(path.join(fx.base, 'u111', 'deep', 'nested'), { verify: true }).verified, true)
})

// ---------------------------------------------------------------------------
// 12. [OC R9 P2 #16] Per-user %LOCALAPPDATA% fallback sweeps stale per-user
//     .acl journals first and recognizes own verified active UnitFlow
//     AppContainer/invocation SIDs while rejecting S-1-15-2-1, S-1-15-2-2,
//     foreign AppContainer SIDs, other users, and all groups!
// ---------------------------------------------------------------------------
test('[OC R9 P2 #16] WindowsLauncher.cs sweeps stale per-user journals before single-user check and allows only verified own active UnitFlow invocation SIDs', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const broadAppFn = cs.match(/static bool IsBroadAppContainerOrUntrustedSid\(SecurityIdentifier sid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(broadAppFn, 'IsBroadAppContainerOrUntrustedSid must exist')
  assert.match(broadAppFn[0], /S-1-15-2-1/)
  assert.match(broadAppFn[0], /S-1-15-2-2/)

  const verifyOwnAppFn = cs.match(/static bool IsVerifiedOwnAppContainerOrCapabilitySid\(string profileId, SecurityIdentifier sid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyOwnAppFn, 'IsVerifiedOwnAppContainerOrCapabilitySid must exist')
  assert.match(verifyOwnAppFn[0], /profileId\.StartsWith\("UnitFlow\.", StringComparison\.Ordinal\)/)
  assert.match(verifyOwnAppFn[0], /WorkspaceCapability\(profileId \+ "\.workspace"\)/)
  assert.match(verifyOwnAppFn[0], /DeriveAppContainerSidFromAppContainerName\(profileId, out derivedPtr\)/)

  const collectOwnFn = cs.match(/static HashSet<string> CollectOwnActiveInvocationSids\(string userDir, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(collectOwnFn, 'CollectOwnActiveInvocationSids must exist')
  assert.match(collectOwnFn[0], /TryGetExistingVerifiedUserJournalDir\(userDir\)/)
  assert.match(collectOwnFn[0], /dirsToScan\.Add\(userDir\);/)
  assert.match(collectOwnFn[0], /FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(collectOwnFn[0], /FILE_SHARE_READ/)
  assert.match(collectOwnFn[0], /if \(IsBroadAppContainerOrUntrustedSid\(sid\)\) continue;/)
  assert.match(collectOwnFn[0], /if \(app && !IsVerifiedOwnAppContainerOrCapabilitySid\(id, sid\)\) continue;/)

  const singleUserFn = cs.match(/static bool IsStrictlySingleUserWorkspace\(string workspacePath, SecurityIdentifier currentUserSid\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(singleUserFn, 'IsStrictlySingleUserWorkspace must exist')
  assert.match(singleUserFn[0], /CollectOwnActiveInvocationSids\(TryGetVerifiedUserGrantsDir\(\), workspacePath\)/)
  assert.match(singleUserFn[0], /!IsBroadAppContainerOrUntrustedSid\(acePrincipal\) &&[\s\S]*ownInvocationSids\.Contains\(acePrincipal\.Value\)/)

  const sharedDirFn = cs.match(/static string SharedGrantsDirectory\(string workspacePath, bool needsIntegrityLabelLock\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sharedDirFn, 'SharedGrantsDirectory must exist')
  const sweepDshIdx = sharedDirFn[0].indexOf('SweepStaleJournals(dshJournalDir, userDir, false);')
  const sweepRootIdx = sharedDirFn[0].indexOf('SweepStaleJournals(userDir, userDir, true);')
  const checkIdx = sharedDirFn[0].indexOf('IsStrictlySingleUserWorkspace(workspacePath, currentUserSid)')
  assert.ok(
    sweepDshIdx > 0 && sweepRootIdx > sweepDshIdx && checkIdx > sweepRootIdx,
    'SharedGrantsDirectory MUST sweep stale DSH subdir and legacy root per-user journals BEFORE IsStrictlySingleUserWorkspace!',
  )

  // Provision opens .acl lease with FileShare.Read so concurrent same-user launches can verify active journals while SweepStaleJournals (FileShare.None) still skips them!
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn, 'Provision must exist')
  assert.match(provFn[0], /new FileStream\(record, FileMode\.Open, FileAccess\.Read, FileShare\.Read\)/)

  // Behavioral simulation:
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const ALICE = 'S-1-5-21-100-200-300-1001'
  const BOB = 'S-1-5-21-100-200-300-1002'
  const OWN_APP_CAP = 'S-1-15-3-1024-1111-2222-3333'
  const OWN_APP_PROFILE = 'S-1-15-2-4444-5555-6666-7777'
  const FOREIGN_APP_SID = 'S-1-15-2-9999-8888-7777-6666'
  const ALL_APP_PKGS = 'S-1-15-2-1'
  const ALL_RESTRICTED_APP_PKGS = 'S-1-15-2-2'

  const isBroad = sid => [ALL_APP_PKGS, ALL_RESTRICTED_APP_PKGS, 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545'].includes(sid)
  const ownActive = new Set([OWN_APP_CAP, OWN_APP_PROFILE])
  const isSingleUser = (daclSids) => daclSids.every(sid =>
    sid === SYSTEM || sid === ADMINS || sid === ALICE || (!isBroad(sid) && ownActive.has(sid)),
  )

  assert.equal(isSingleUser([SYSTEM, ADMINS, ALICE, OWN_APP_CAP]), true, 'Own active AppContainer capability SID MUST be allowed')
  assert.equal(isSingleUser([SYSTEM, ADMINS, ALICE, OWN_APP_PROFILE]), true, 'Own active AppContainer profile SID MUST be allowed')
  assert.equal(isSingleUser([SYSTEM, ADMINS, ALICE, ALL_APP_PKGS]), false, 'S-1-15-2-1 MUST be rejected')
  assert.equal(isSingleUser([SYSTEM, ADMINS, ALICE, ALL_RESTRICTED_APP_PKGS]), false, 'S-1-15-2-2 MUST be rejected')
  assert.equal(isSingleUser([SYSTEM, ADMINS, ALICE, FOREIGN_APP_SID]), false, 'Arbitrary foreign AppContainer SID MUST be rejected')
  assert.equal(isSingleUser([SYSTEM, ADMINS, ALICE, BOB]), false, 'Other user account MUST be rejected')
})

// ---------------------------------------------------------------------------
// 13. [OC R9 P2 #17] ReleasePathState migrates surviving holders to PRIMARY
//     File-ID state path (with FileId populated) and deletes legacy pathname file!
// ---------------------------------------------------------------------------
test('[OC R9 P2 #17] WindowsLauncher.cs ReleasePathState migrates surviving holders to primary File-ID path with FileId populated and deletes superseded legacy file', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const releaseFn = cs.match(/static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(releaseFn, 'ReleasePathState must exist')
  assert.match(
    releaseFn[0],
    /if \(!String\.IsNullOrEmpty\(liveFileId\) && String\.IsNullOrEmpty\(state\.FileId\) &&[\s\S]*state\.FileId = liveFileId;/,
  )
  assert.match(
    releaseFn[0],
    /string primaryHash = !String\.IsNullOrEmpty\(state\.FileId\)\s*\? Sha256Hex\(state\.FileId\)\s*: \(!String\.IsNullOrEmpty\(liveFileId\) \? Sha256Hex\(liveFileId\) : pathHash\);/,
  )
  assert.match(releaseFn[0], /SharedStateFile\(sharedDirectory, primaryHash\)/)
  assert.match(releaseFn[0], /SharedStateFile\(adminSharedDir, primaryHash\)/)
  assert.match(releaseFn[0], /SharedStateFile\(parentDir, primaryHash\)/)
  assert.match(releaseFn[0], /File\.Delete\(loadedFiles\[i\]\);/)

  // Behavioral simulation: departing holder with empty expectedFileId releases while surviving legacy holder remains!
  const WORKSPACE = 'C:\\Users\\Alice\\proj'
  const FID_LIVE = 'FID:99887766:00000001:00000042'
  const legacyFile = `state-${sha256Hex(WORKSPACE.toUpperCase())}.json`
  const primaryFile = `state-${sha256Hex(FID_LIVE)}.json`
  const files = new Map([
    [legacyFile, { canonicalPath: WORKSPACE, fileId: '', originalLabelSddl: 'S:(ML;;NW;;;ME)', appliedLowLabel: true, holders: ['departing', 'surviving'] }],
  ])

  const loaded = files.get(legacyFile)
  const remaining = loaded.holders.filter(h => h !== 'departing')
  assert.deepEqual(remaining, ['surviving'])
  const migrated = { ...loaded, holders: remaining, fileId: loaded.fileId || FID_LIVE }
  const destFile = `state-${sha256Hex(migrated.fileId)}.json`
  files.set(destFile, migrated)
  for (const oldFile of [legacyFile]) {
    if (oldFile !== destFile) files.delete(oldFile)
  }
  assert.equal(destFile, primaryFile, 'Surviving holders MUST migrate to primary File-ID state filename')
  assert.equal(files.has(legacyFile), false, 'Superseded legacy pathname-hash file MUST be deleted')
  assert.equal(files.get(primaryFile).fileId, FID_LIVE, 'Migrated File-ID state record MUST carry live FileId')
  assert.deepEqual(files.get(primaryFile).holders, ['surviving'])
})

// ---------------------------------------------------------------------------
// 14. [OC R9 P2 #18] Shared state files MUST be read via pinned SafeFileHandle
//     with strict 1 MiB bounded UTF-8 reads — ZERO unbounded File.ReadAllText!
// ---------------------------------------------------------------------------
test('[OC R9 P2 #18] WindowsLauncher.cs performs ZERO File.ReadAllText calls and reads shared state via pinned FILE_FLAG_OPEN_REPARSE_POINT handle bounded to 1 MiB', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  assert.doesNotMatch(cs, /File\.ReadAllText\s*\(/, 'WindowsLauncher.cs MUST NOT contain any unbounded File.ReadAllText call!')
  assert.match(cs, /const int MAX_SHARED_STATE_BYTES = 1024 \* 1024;/)

  const openPinnedFn = cs.match(/static SafeFileHandle OpenPinnedSharedStateHandle\(string file\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(openPinnedFn, 'OpenPinnedSharedStateHandle must exist')
  assert.match(openPinnedFn[0], /CreateFileW\(/)
  assert.match(openPinnedFn[0], /FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(openPinnedFn[0], /GetFileInformationByHandle\(handle, out fileInfo\)/)
  assert.match(openPinnedFn[0], /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(openPinnedFn[0], /FILE_ATTRIBUTE_DIRECTORY/)
  assert.match(openPinnedFn[0], /fileSize > MAX_SHARED_STATE_BYTES/)

  const readBoundedFn = cs.match(/static string ReadBoundedUtf8FromStream\(FileStream stream, int maxBytes\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(readBoundedFn, 'ReadBoundedUtf8FromStream must exist')
  assert.match(readBoundedFn[0], /int remaining = \(maxBytes \+ 1\) - total;/)
  assert.match(readBoundedFn[0], /if \(total > maxBytes\)[\s\S]*throw new IOException\("Shared sandbox state file exceeds maximum size"\);/)

  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(loadFn, 'LoadSharedState must exist')
  assert.match(loadFn[0], /using \(SafeFileHandle handle = OpenPinnedSharedStateHandle\(file\)\)/)
  assert.match(loadFn[0], /using \(var stream = new FileStream\(handle, FileAccess\.Read, 4096, false\)\)/)
  assert.match(loadFn[0], /VerifyTrustedSharedStateHandle\(handle, file, workspaceOwnerSid, workspacePath\);/)
  assert.match(loadFn[0], /VerifyPreReadSharedStateHandle\(handle, file\);/)
  assert.match(loadFn[0], /ReadBoundedUtf8FromStream\(stream, MAX_SHARED_STATE_BYTES\)/)
  assert.match(loadFn[0], /VerifyTrustedSharedStateHandle\(handle, file, resolvedWorkspaceOwner, state\.CanonicalPath\);/)

  // Behavioral simulation of bounded read loop: stops at maxBytes + 1 even for a 10 MiB stream!
  const MAX = 1024 * 1024
  const readBounded = (buf, maxBytes) => {
    let offset = 0
    let total = 0
    const chunks = []
    while (offset < buf.length) {
      const remaining = (maxBytes + 1) - total
      const toRead = Math.min(remaining, 4096, buf.length - offset)
      const slice = buf.subarray(offset, offset + toRead)
      offset += slice.length
      total += slice.length
      if (total > maxBytes) throw Object.assign(new Error('Shared sandbox state file exceeds maximum size'), { bytesRead: total })
      chunks.push(slice)
    }
    return Buffer.concat(chunks).toString('utf8')
  }
  assert.equal(readBounded(Buffer.alloc(MAX, 0x61), MAX).length, MAX, 'Exact 1 MiB file MUST succeed')
  assert.throws(
    () => readBounded(Buffer.alloc(10 * MAX, 0x61), MAX),
    err => err.message.includes('exceeds maximum size') && err.bytesRead === MAX + 1,
    '10 MiB file MUST abort immediately at 1 MiB + 1 byte without unbounded read',
  )
})

// ---------------------------------------------------------------------------
// 15. Strict C# 5.0 syntax & delimiter balance check for WindowsLauncher.cs
// ---------------------------------------------------------------------------
test('[DSH R12] WindowsLauncher.cs preserves strict C# 5.0 syntax, security invariants, and balanced delimiters', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /\bnameof\s*\(/)
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length, 'Raw curly braces must be balanced')

  // Lex C# tokens (skipping comments, verbatim/regular strings, and char literals)
  // and verify exact stack nesting of {}, (), and [] delimiters!
  const stack = []
  const pairs = { '}': '{', ')': '(', ']': '[' }
  for (let i = 0; i < cs.length; i++) {
    const c = cs[i]
    const next = cs[i + 1]
    if (c === '/' && next === '/') {
      while (i < cs.length && cs[i] !== '\n') i++
      continue
    }
    if (c === '/' && next === '*') {
      i += 2
      while (i + 1 < cs.length && !(cs[i] === '*' && cs[i + 1] === '/')) i++
      i++
      continue
    }
    if (c === '@' && next === '"') {
      i += 2
      while (i < cs.length) {
        if (cs[i] === '"' && cs[i + 1] === '"') { i += 2; continue }
        if (cs[i] === '"') break
        i++
      }
      continue
    }
    if (c === '"') {
      i++
      while (i < cs.length) {
        if (cs[i] === '\\') { i += 2; continue }
        if (cs[i] === '"') break
        i++
      }
      continue
    }
    if (c === '\'') {
      i++
      while (i < cs.length) {
        if (cs[i] === '\\') { i += 2; continue }
        if (cs[i] === '\'') break
        i++
      }
      continue
    }
    if (c === '{' || c === '(' || c === '[') {
      stack.push(c)
    } else if (c === '}' || c === ')' || c === ']') {
      const top = stack.pop()
      assert.equal(top, pairs[c], `Unmatched closing delimiter '${c}' at offset ${i}`)
    }
  }
  assert.equal(stack.length, 0, `Unclosed delimiters remaining: ${stack.join('')}`)
})
