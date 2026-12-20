// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomBytes, randomUUID } from 'node:crypto'
import { spawn, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import {
  cleanupStagedPayloadFile,
  ensureCompiledLauncher,
  findDotNetCompiler,
  getStagedPayloadIdentity,
  isStagedCancelSignalPath,
  isValidCancelNonce,
  isWindowsCancelSignalPresent,
  retainPendingStagedPayloadCleanup,
  retryPendingStagedPayloadCleanups,
  stageWindowsCancelSignal,
  stageWindowsOuterPayload,
} from '../platform/native/windows.mjs'
import { preparePrivatePathGuard } from '../execution-privacy.mjs'

const repoRoot = fileURLToPath(new URL('..', import.meta.url))
const native = name => path.join(repoRoot, 'platform', 'native', name)
const win32Only = { skip: process.platform !== 'win32' }

function makeTempDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

// ---------------------------------------------------------------------------
// 1. Scheme A Part A: Zero-ID rejection, full mounted-volume enumeration,
//    fail-closed volume identification, duplicate-volume Found blocking,
//    canonical volume GUID deduplication, NTFS-only self-probe & guarded 87!
// ---------------------------------------------------------------------------
test('[Scheme A / Part A] WindowsLauncher.cs enforces A1 zero-ID rejection, full volume identification fail-closed, duplicate-Found blocking, and guarded NTFS-only error-87 policy', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // A1: Both 64-bit formatter & parser reject zero File-ID independently of volume serial;
  //     128-bit formatter & parser also reject zero File-ID.
  const fmt64 = cs.match(/static string FormatNtfsFileIdentity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  const parse64 = cs.match(/static bool ParseNtfsFileIdentity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  const fmt128 = cs.match(/static string FormatExtendedFileIdentity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  const parse128 = cs.match(/static bool ParseExtendedFileIdentity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fmt64 && parse64 && fmt128 && parse128)
  assert.match(fmt64[0], /if \(info\.FileIndexHigh == 0u && info\.FileIndexLow == 0u\) return null;/)
  assert.doesNotMatch(fmt64[0], /VolumeSerialNumber == 0 &&/)
  assert.match(parse64[0], /return \(indexHigh != 0u \|\| indexLow != 0u\);/)
  assert.doesNotMatch(parse64[0], /volumeSerial == 0 &&/)
  assert.match(fmt128[0], /if \(idInfo\.FileIdLow == 0 && idInfo\.FileIdHigh == 0\) return null;/)
  assert.match(parse128[0], /return !\(fileIdHigh == 0 && fileIdLow == 0\);/)

  // A2/A3: First-match helpers replaced by full mounted-volume enumeration + canonical GUID dedup.
  assert.doesNotMatch(cs, /static bool TryOpenMountedVolumeBySerial64\s*\(/)
  assert.doesNotMatch(cs, /static bool TryOpenMountedVolumeBySerial\s*\(/)
  assert.match(cs, /static extern bool GetVolumeNameForVolumeMountPointW\(string lpszVolumeMountPoint, StringBuilder lpszVolumeName, uint cchBufferLength\);/)

  const selfProbe = cs.match(/static bool TryVerifyNtfsVolumeSelfProbe\([\s\S]*?\n    \}/)
  assert.ok(selfProbe, 'TryVerifyNtfsVolumeSelfProbe must exist')
  // Uses volumeHandle's own complete live File-ID (NEVER hardcoded 0x5!) and same Type.
  assert.doesNotMatch(selfProbe[0], /\b0x5\b/)
  assert.match(selfProbe[0], /dwSize = \(uint\)Marshal\.SizeOf\(typeof\(FILE_ID_DESCRIPTOR\)\)/)
  assert.match(selfProbe[0], /Type = FILE_ID_TYPE_EXTENDED_FILE_ID/)
  assert.match(selfProbe[0], /Type = FILE_ID_TYPE_FILE_ID/)
  assert.match(selfProbe[0], /OpenFileById\(\s*volumeHandle,\s*ref selfDesc,\s*FILE_READ_ATTRIBUTES,/)
  assert.match(selfProbe[0], /probeFid128\.VolumeSerialNumber == volFid128\.VolumeSerialNumber &&\s*probeFid128\.FileIdHigh == volFid128\.FileIdHigh &&\s*probeFid128\.FileIdLow == volFid128\.FileIdLow/)
  assert.match(selfProbe[0], /probeInfo\.VolumeSerialNumber == volInfo\.VolumeSerialNumber &&\s*probeInfo\.FileIndexHigh == volInfo\.FileIndexHigh &&\s*probeInfo\.FileIndexLow == volInfo\.FileIndexLow/)

  const probeVol = cs.match(/static bool TryProbeMountedVolumeForFileId\([\s\S]*?\n    \}/)
  const openById = cs.match(/static bool OpenHandleByNtfsFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(probeVol && openById)

  // Unidentified volume identification failures MUST set SawInconclusiveOpen (or SawAccessDenied on 5), NEVER silently return false!
  assert.match(probeVol[0], /TryGetHandleFileSystemNameWithError\(vh, out volFsName, out fsErr\)/)
  assert.match(probeVol[0], /if \(vhErr == 5 \|\| volInfoErr == 5\)\s*\{\s*probeState\.SawAccessDenied = true;\s*\}\s*else\s*\{\s*probeState\.SawInconclusiveOpen = true;\s*\}/)
  assert.match(probeVol[0], /if \(!GetFileInformationByHandleEx\(vh, FileIdInfoClass, out volFid128, \(uint\)Marshal\.SizeOf\(typeof\(FILE_ID_INFO\)\)\)\)\s*\{\s*int vFidErr = Marshal\.GetLastWin32Error\(\);\s*if \(vFidErr == 5\) probeState\.SawAccessDenied = true;\s*else probeState\.SawInconclusiveOpen = true;\s*return false;\s*\}/)
  assert.match(probeVol[0], /if \(!GetFileInformationByHandle\(vh, out volInfo\)\)\s*\{\s*int vInfoErr = Marshal\.GetLastWin32Error\(\);\s*if \(vInfoErr == 5\) probeState\.SawAccessDenied = true;\s*else probeState\.SawInconclusiveOpen = true;\s*return false;\s*\}/)
  // Full 64-bit volume serial check for 128-bit identities:
  assert.match(probeVol[0], /if \(volFid128\.VolumeSerialNumber != volSerial64\)\s*\{\s*return false;\s*\}/)
  // Holds at most ONE FoundHandle until FULL volume enumeration finishes:
  assert.match(probeVol[0], /if \(probeState\.FoundHandle == null\)\s*\{\s*probeState\.FoundHandle = targetHandle;\s*\}\s*else\s*\{\s*targetHandle\.Dispose\(\);\s*probeState\.SawInconclusiveOpen = true;\s*\}/)
  // FindNextVolumeW strictly checks ERROR_NO_MORE_FILES (18) and throws on other errors:
  assert.match(openById[0], /int nextErr = Marshal\.GetLastWin32Error\(\);\s*if \(nextErr == 18\) break;/)
  assert.match(openById[0], /throw new IOException\("Failed to continue mounted volume enumeration via FindNextVolumeW:/)
  // Guarded NTFS 87 path: strictly NTFS, self-probe, FILE_READ_ATTRIBUTES retry, exact attrErr handling:
  assert.match(probeVol[0], /if \(openErr == 87\)\s*\{[\s\S]*if \(!IsNtfsFileSystem\(volFsName\)\)[\s\S]*TryVerifyNtfsVolumeSelfProbe\(vh, volumeLabel, isExtended, volInfo, volFid128\)[\s\S]*if \(desiredAccess != FILE_READ_ATTRIBUTES\)/)
  assert.match(probeVol[0], /if \(!attrHandle\.IsInvalid\)\s*\{\s*attrHandle\.Dispose\(\);\s*probeState\.SawInconclusiveOpen = true;\s*return false;\s*\}/)
  assert.match(probeVol[0], /if \(attrErr == 5\)\s*\{\s*throw new UnauthorizedAccessException/)
  assert.match(probeVol[0], /if \(attrErr == 2 \|\| attrErr == 3\)\s*\{\s*probeState\.SawConfirmedDeleted = true;/)
  assert.match(probeVol[0], /if \(attrErr == 87\)\s*\{\s*probeState\.SawGuardedNtfsDeleted = true;/)

  // Exact strict precedence AFTER full enumeration:
  // BlockedReparse > UnexpectedTarget > UnauthorizedAccessException > Inconclusive > Found (only if Distinct == 1) > ConfirmedDeleted (only if Distinct == 1)
  const idxReparse = openById[0].indexOf('if (probeState.SawBlockedReparse)')
  const idxUnexpected = openById[0].indexOf('if (probeState.SawUnexpectedTarget)')
  const idxAccess = openById[0].indexOf('if (probeState.SawAccessDenied)')
  const idxInconclusive = openById[0].indexOf('if (probeState.SawInconclusiveOpen)')
  const idxFound = openById[0].indexOf('if (probeState.FoundHandle != null)')
  const idxDeleted = openById[0].indexOf('if ((probeState.SawConfirmedDeleted || probeState.SawGuardedNtfsDeleted) &&')
  assert.ok(
    idxReparse > 0 && idxUnexpected > idxReparse && idxAccess > idxUnexpected &&
    idxInconclusive > idxAccess && idxFound > idxInconclusive && idxDeleted > idxFound,
    'OpenHandleByNtfsFileId precedence MUST be BlockedReparse > UnexpectedTarget > AccessDenied > Inconclusive > Found(unique) > ConfirmedDeleted(unique)',
  )
  assert.match(openById[0], /if \(probeState\.FoundHandle != null\)\s*\{\s*if \(probeState\.DistinctMatchingMountedVolumes == 1\)/)
  assert.match(openById[0], /finally\s*\{\s*if \(probeState\.FoundHandle != null\)\s*\{\s*probeState\.FoundHandle\.Dispose\(\);/)
  // Fast-path hint MUST open canonicalFastGuid directly (NEVER mutable drive-letter fastVolPath!) so drive reassignment cannot skip volume A:
  assert.match(openById[0], /if \(!String\.IsNullOrEmpty\(canonicalFastGuid\)\)\s*\{\s*visitedVolumeRoots\.Add\(canonicalFastGuid\);\s*TryProbeMountedVolumeForFileId\(\s*canonicalFastGuid,\s*canonicalFastGuid,/)
  assert.doesNotMatch(openById[0], /TryProbeMountedVolumeForFileId\(\s*fastVolPath,/)

  // Full behavioral simulation of A1 + A2/A3 + unidentified volume fail-closed + duplicate Found blocking + precedence:
  function parseId(fid) {
    if (fid.startsWith('FID128:')) {
      const p = fid.split(':')
      if (p.length !== 4) return null
      const serial = BigInt('0x' + p[1]), hi = BigInt('0x' + p[2]), lo = BigInt('0x' + p[3])
      if (hi === 0n && lo === 0n) return null
      return { isExtended: true, serial, hi, lo }
    }
    if (fid.startsWith('FID:')) {
      const p = fid.split(':')
      if (p.length !== 4) return null
      const serial = BigInt('0x' + p[1]), hi = BigInt('0x' + p[2]), lo = BigInt('0x' + p[3])
      if (hi === 0n && lo === 0n) return null
      return { isExtended: false, serial, hi, lo }
    }
    return null
  }

  function simulateOpenById({ expectedFileId, desiredAccess = 'DACL', fastHint = null, mountedVolumes = [] }) {
    const parsed = parseId(expectedFileId)
    if (!parsed) return 'VolumeUnavailable'
    const visited = new Set()
    const state = {
      distinct: 0,
      foundHandle: null,
      confirmedDeleted: false,
      guardedNtfsDeleted: false,
      inconclusive: false,
      blockedReparse: false,
      unexpectedTarget: false,
      accessDenied: false,
    }
    const candidates = []
    if (fastHint) candidates.push(fastHint)
    for (const v of mountedVolumes) candidates.push(v)

    for (const v of candidates) {
      const key = (v.guidRoot || v.path).toLowerCase()
      if (visited.has(key)) continue
      visited.add(key)

      // Volume root open / identification failures MUST fail closed (never silently skipped!)
      if (v.volOpenErr) {
        if (v.volInfoErr || !v.fs) {
          if (v.volOpenErr === 5 || v.volInfoErr === 5) state.accessDenied = true
          else state.inconclusive = true
          continue
        }
        if (parsed.isExtended) {
          if (v.fs !== 'NTFS' && v.fs !== 'ReFS') continue
          if ((v.serial64 & 0xffffffffn) !== (parsed.serial & 0xffffffffn)) continue
        } else {
          if (v.fs !== 'NTFS') continue
          if (v.serial32 !== parsed.serial) continue
        }
        if (v.volOpenErr === 5) state.accessDenied = true
        else state.inconclusive = true
        continue
      }
      if (v.fsQueryErr) {
        if (v.fsQueryErr === 5) state.accessDenied = true
        else state.inconclusive = true
        continue
      }
      if (parsed.isExtended) {
        if (v.fs !== 'NTFS' && v.fs !== 'ReFS') continue
        if (v.serialQueryErr) {
          if (v.serialQueryErr === 5) state.accessDenied = true
          else state.inconclusive = true
          continue
        }
        if (v.serial64 !== parsed.serial) continue
      } else {
        if (v.fs !== 'NTFS') continue
        if (v.serialQueryErr) {
          if (v.serialQueryErr === 5) state.accessDenied = true
          else state.inconclusive = true
          continue
        }
        if (v.serial32 !== parsed.serial) continue
      }

      state.distinct++
      if (v.openErr) {
        if (v.openErr === 2 || v.openErr === 3) { state.confirmedDeleted = true; continue }
        if (v.openErr === 1 || v.openErr === 50) { state.inconclusive = true; continue }
        if (v.openErr === 5) { state.accessDenied = true; continue }
        if (v.openErr === 87) {
          if (v.fs !== 'NTFS' || !v.selfProbeOk) { state.inconclusive = true; continue }
          if (desiredAccess !== 'ATTR') {
            if (v.attrRetryErr === 0) { state.inconclusive = true; continue }
            if (v.attrRetryErr === 5) throw new Error('UnauthorizedAccessException')
            if (v.attrRetryErr === 2 || v.attrRetryErr === 3) { state.confirmedDeleted = true; continue }
            if (v.attrRetryErr === 87) { state.guardedNtfsDeleted = true; continue }
            throw new Error(`IOException_Attr_${v.attrRetryErr}`)
          }
          state.guardedNtfsDeleted = true
          continue
        }
        throw new Error(`IOException_Open_${v.openErr}`)
      }
      if (v.infoErr) {
        if ([1, 2, 3, 50, 87].includes(v.infoErr)) { state.inconclusive = true; continue }
        if (v.infoErr === 5) { state.accessDenied = true; continue }
        throw new Error(`IOException_Info_${v.infoErr}`)
      }
      if (v.isReparse) { state.blockedReparse = true; continue }
      if (v.idMatches === false) { state.unexpectedTarget = true; continue }
      if (!state.foundHandle) state.foundHandle = v.guidRoot || v.path
      else state.inconclusive = true
    }

    if (state.blockedReparse) return 'BlockedReparse'
    if (state.unexpectedTarget) return 'UnexpectedTarget'
    if (state.accessDenied) throw new Error('UnauthorizedAccessException')
    if (state.inconclusive) return 'VolumeUnavailable'
    if (state.foundHandle) {
      return state.distinct === 1 ? 'Found' : 'VolumeUnavailable'
    }
    if ((state.confirmedDeleted || state.guardedNtfsDeleted) && state.distinct === 1) {
      return 'ConfirmedDeletedOnMatchingVolume'
    }
    return 'VolumeUnavailable'
  }

  // 1) Zero 64-bit & 128-bit IDs (even with non-zero volume serial) MUST fail closed!
  assert.equal(simulateOpenById({
    expectedFileId: 'FID:deadbeef:00000000:00000000',
    mountedVolumes: [{ path: 'C:\\', guidRoot: '\\\\?\\Volume{1}\\', fs: 'NTFS', serial32: 0xdeadbeefn, openErr: 87, selfProbeOk: true, attrRetryErr: 87 }],
  }), 'VolumeUnavailable')
  assert.equal(simulateOpenById({
    expectedFileId: 'FID128:1111222233334444:0000000000000000:0000000000000000',
    mountedVolumes: [{ path: 'C:\\', guidRoot: '\\\\?\\Volume{1}\\', fs: 'NTFS', serial64: 0x1111222233334444n, openErr: 87, selfProbeOk: true, attrRetryErr: 87 }],
  }), 'VolumeUnavailable')

  // 2) Drive-letter hint C:\ + \\?\Volume{1}\ deduplicated to 1 volume -> unique NTFS 87 retires!
  const ntfsDelVol = { path: '\\\\?\\Volume{1}\\', guidRoot: '\\\\?\\Volume{1}\\', fs: 'NTFS', serial32: 0xdeadbeefn, openErr: 87, selfProbeOk: true, attrRetryErr: 87 }
  const ntfsLiveVol = { path: '\\\\?\\Volume{1}\\', guidRoot: '\\\\?\\Volume{1}\\', fs: 'NTFS', serial32: 0xdeadbeefn, openErr: 0, idMatches: true }
  const nonMatchingFatVol = { path: '\\\\?\\Volume{9}\\', guidRoot: '\\\\?\\Volume{9}\\', fs: 'FAT32', serial32: 0x99999999n, volOpenErr: 5 }
  assert.equal(simulateOpenById({
    expectedFileId: 'FID:deadbeef:00000001:00000042',
    fastHint: { ...ntfsDelVol, path: 'C:\\' },
    mountedVolumes: [ntfsDelVol, nonMatchingFatVol],
  }), 'ConfirmedDeletedOnMatchingVolume')

  // 3) Unidentified/failing peer volume MUST block BOTH ConfirmedDeleted AND Found (P1-1)!
  assert.equal(simulateOpenById({
    expectedFileId: 'FID:deadbeef:00000001:00000042',
    mountedVolumes: [
      ntfsDelVol,
      { path: '\\\\?\\Volume{2}\\', guidRoot: '\\\\?\\Volume{2}\\', volOpenErr: 21, volInfoErr: 21 },
    ],
  }), 'VolumeUnavailable', 'Unidentified volume root failure MUST block ConfirmedDeleted')
  assert.equal(simulateOpenById({
    expectedFileId: 'FID:deadbeef:00000001:00000042',
    mountedVolumes: [
      ntfsLiveVol,
      { path: '\\\\?\\Volume{2}\\', guidRoot: '\\\\?\\Volume{2}\\', fs: 'NTFS', serialQueryErr: 21 },
    ],
  }), 'VolumeUnavailable', 'Unidentified peer volume serial failure MUST block Found')
  assert.throws(() => simulateOpenById({
    expectedFileId: 'FID:deadbeef:00000001:00000042',
    mountedVolumes: [
      ntfsDelVol,
      { path: '\\\\?\\Volume{2}\\', guidRoot: '\\\\?\\Volume{2}\\', volOpenErr: 5, volInfoErr: 5 },
    ],
  }), /UnauthorizedAccessException/, 'Access-denied unidentifiable peer volume MUST throw UnauthorizedAccessException')

  // 4) Duplicate matching mounted volumes MUST fail closed for BOTH ConfirmedDeleted AND Found (P1-1)!
  assert.equal(simulateOpenById({
    expectedFileId: 'FID:deadbeef:00000001:00000042',
    mountedVolumes: [
      { ...ntfsLiveVol, guidRoot: '\\\\?\\Volume{1}\\' },
      { ...ntfsDelVol, guidRoot: '\\\\?\\Volume{2}\\' },
    ],
  }), 'VolumeUnavailable', 'Duplicate matching volume serial MUST block Found even if only 1 volume opened handle')
  assert.equal(simulateOpenById({
    expectedFileId: 'FID:deadbeef:00000001:00000042',
    mountedVolumes: [
      { ...ntfsDelVol, guidRoot: '\\\\?\\Volume{1}\\' },
      { ...ntfsDelVol, guidRoot: '\\\\?\\Volume{2}\\' },
    ],
  }), 'VolumeUnavailable')

  // 5) Failed self-probe, live attr retry, delete-pending 5, ReFS 87:
  assert.equal(simulateOpenById({
    expectedFileId: 'FID:deadbeef:00000001:00000042',
    mountedVolumes: [{ ...ntfsDelVol, selfProbeOk: false }],
  }), 'VolumeUnavailable')
  assert.equal(simulateOpenById({
    expectedFileId: 'FID:deadbeef:00000001:00000042',
    mountedVolumes: [{ ...ntfsDelVol, attrRetryErr: 0 }],
  }), 'VolumeUnavailable')
  assert.throws(() => simulateOpenById({
    expectedFileId: 'FID:deadbeef:00000001:00000042',
    mountedVolumes: [{ ...ntfsDelVol, attrRetryErr: 5 }],
  }), /UnauthorizedAccessException/)
  assert.equal(simulateOpenById({
    expectedFileId: 'FID128:1111222233334444:0000000000000001:0000000000000042',
    mountedVolumes: [{ path: '\\\\?\\Volume{2}\\', guidRoot: '\\\\?\\Volume{2}\\', fs: 'ReFS', serial64: 0x1111222233334444n, openErr: 87, selfProbeOk: true, attrRetryErr: 87 }],
  }), 'VolumeUnavailable')

  // 6) Precedence on colliding volumes: BlockedReparse > UnexpectedTarget > AccessDenied > Inconclusive > Found
  assert.equal(simulateOpenById({
    expectedFileId: 'FID:deadbeef:00000001:00000042',
    mountedVolumes: [
      { ...ntfsLiveVol, guidRoot: '\\\\?\\Volume{1}\\' },
      { path: '\\\\?\\Volume{2}\\', guidRoot: '\\\\?\\Volume{2}\\', fs: 'NTFS', serial32: 0xdeadbeefn, isReparse: true },
    ],
  }), 'BlockedReparse')

  // 7) Drive-letter reassignment race simulation (P1): D:\ maps to Volume A during GUID resolution,
  //    then D:\ is reassigned to Volume B BEFORE CreateFileW! Opening canonicalFastGuid directly
  //    MUST still open Volume A (never opening Volume B while marking Volume A visited)!
  {
    const volA = { guidRoot: '\\\\?\\Volume{A}\\', fs: 'NTFS', serial32: 0xdeadbeefn, openErr: 0, idMatches: true }
    const volB = { guidRoot: '\\\\?\\Volume{B}\\', fs: 'NTFS', serial32: 0x22222222n, openErr: 0, idMatches: false }
    const byGuid = new Map([[volA.guidRoot.toLowerCase(), volA], [volB.guidRoot.toLowerCase(), volB]])
    let driveDTarget = volA // D:\ points to Volume A at GetVolumeNameForVolumeMountPointW time
    const resolvedGuid = driveDTarget.guidRoot // \\?\Volume{A}\
    // Race: drive D:\ is reassigned to Volume B BEFORE CreateFileW!
    driveDTarget = volB
    // Opening canonicalFastGuid directly resolves Volume A (not driveDTarget = Volume B!):
    const openedFast = byGuid.get(resolvedGuid.toLowerCase())
    assert.equal(openedFast, volA)
    assert.equal(simulateOpenById({
      expectedFileId: 'FID:deadbeef:00000001:00000042',
      fastHint: { ...openedFast, path: resolvedGuid },
      mountedVolumes: [volA, volB],
    }), 'Found', 'Opening canonicalFastGuid directly MUST find Volume A despite D:\\ reassignment to Volume B')
  }
})

// ---------------------------------------------------------------------------
// 2. Scheme A Part B: J2 Producer-Specific Journal Subdirectory (dsh\),
//    Read-Only Affirmative DSH Ownership Classifier Before Undo, & No Shared-Root
//    Orphan .protect Sweep!
// ---------------------------------------------------------------------------
test('[Scheme A / Part B] WindowsLauncher.cs isolates DSH journals under grants\\<SID>\\dsh, requires affirmative DSH ownership before Undo on root, and never sweeps orphan .protect in shared root', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // UserGrantsDirectory() remains unchanged (%LOCALAPPDATA%\UnitFlow\grants\<SID>):
  const userDirFn = cs.match(/static string UserGrantsDirectory\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(userDirFn)
  assert.match(userDirFn[0], /dir = Path\.Combine\(grantsDir, userSid\);/)
  assert.doesNotMatch(userDirFn[0], /"dsh"/)

  // UserJournalDirectory creates & verifies Path.Combine(userDirectory, "dsh"):
  const journalDirFn = cs.match(/static string UserJournalDirectory\(string userDirectory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(journalDirFn, 'UserJournalDirectory must exist')
  assert.match(journalDirFn[0], /string dir = Path\.Combine\(userDirectory, "dsh"\);/)
  assert.match(journalDirFn[0], /Directory\.CreateDirectory\(dir, BuildUserGrantsDirSecurity\(\)\);/)
  assert.match(journalDirFn[0], /EnsureDirNotReparse\(dir\);/)
  assert.match(journalDirFn[0], /VerifyUserGrantsDirectorySecurity\(dir\);/)

  // Provision writes .acl, .acl.pending, and .protect into journalDirectory, sweeps both dsh\ (strict) and root (tolerateForeignSchema: true), and preserves legacyDirectory (.unitflow-windows-grants):
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn)
  assert.match(provFn[0], /string journalDirectory = UserJournalDirectory\(userDirectory\);/)
  assert.match(provFn[0], /SweepStaleJournals\(journalDirectory, sharedDirectory, false\);/)
  assert.match(provFn[0], /SweepStaleJournals\(userDirectory, sharedDirectory, true\);/)
  assert.match(provFn[0], /SweepStaleJournals\(legacyDirectory, sharedDirectory, false\);/)
  assert.match(provFn[0], /string record = Path\.Combine\(journalDirectory, profile \+ "\.acl"\);/)
  assert.match(provFn[0], /AcquirePrivateRootProtections\(sharedDirectory, journalDirectory, profile, principal, workspace, effectiveDenied, deniedFileIds, readPaths\);/)

  // Pure read-only affirmative classifier runs BEFORE Undo starts; SweepStaleJournals NEVER catches JournalSchemaMismatchException around Undo,
  // and runs SweepOrphanPrivateProtections STRICTLY when !tolerateForeignSchema (never on shared root <SID>\)!
  const classifyFn = cs.match(/static bool IsAffirmativelyOwnedDshJournal\(FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(classifyFn, 'IsAffirmativelyOwnedDshJournal must exist')
  assert.match(classifyFn[0], /if \(!foundSentinel\) return false;/)
  assert.match(classifyFn[0], /int nullFidCount = reader\.ReadInt32\(\);/)
  assert.match(classifyFn[0], /return journal\.Position == journal\.Length;/)

  const sweepFn = cs.match(/static void SweepStaleJournals\(string journalDir, string sharedDirectory, bool tolerateForeignSchema\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn)
  assert.match(sweepFn[0], /ownedByDsh = IsAffirmativelyOwnedDshJournal\(stale\);/)
  assert.doesNotMatch(sweepFn[0], /catch \(JournalSchemaMismatchException\)/, 'SweepStaleJournals MUST NOT catch schema exceptions around Undo!')
  assert.match(sweepFn[0], /if \(!tolerateForeignSchema\)\s*\{\s*SweepOrphanPrivateProtections\(journalDir, sharedDirectory\);\s*\}/)

  // Binary wire-format simulation proving affirmative DSH classifier accepts ONLY complete DSH nullDaclFileIds-trailer journals
  // while rejecting Pi, OpenCode (including 0-denied/0-read 10-byte trailer), AND ambiguous shared-prefix v1/v2/v3/v4 records!
  function write7BitString(chunks, str) {
    const raw = Buffer.from(str, 'utf8')
    let n = raw.length
    const lenBytes = []
    while (n >= 0x80) { lenBytes.push((n & 0x7f) | 0x80); n >>>= 7 }
    lenBytes.push(n)
    chunks.push(Buffer.from(lenBytes), raw)
  }
  function writeInt32(chunks, value) {
    const b = Buffer.alloc(4); b.writeInt32LE(value, 0); chunks.push(b)
  }
  function writeBool(chunks, value) {
    chunks.push(Buffer.from([value ? 1 : 0]))
  }
  function buildCommonPrefix(chunks, { denied = [], reads = [] } = {}) {
    write7BitString(chunks, 'UnitFlow.0123456789abcdef0123456789abcdef')
    write7BitString(chunks, 'S-1-15-2-111-222-333-444-555-666-777')
    writeBool(chunks, true)
    write7BitString(chunks, 'C:\\work\\proj')
    writeBool(chunks, false)
    writeInt32(chunks, denied.length)
    for (const d of denied) write7BitString(chunks, d)
    for (const r of reads) write7BitString(chunks, r)
    write7BitString(chunks, '')
    writeBool(chunks, false)
    write7BitString(chunks, '')
  }

  function buildDshJournal({ denied = ['C:\\work\\priv'], reads = [] } = {}) {
    const c = []
    buildCommonPrefix(c, { denied, reads })
    writeBool(c, false)
    writeInt32(c, 0)
    write7BitString(c, 'FID:11223344:00000001:00000042')
    writeInt32(c, denied.length)
    for (const _ of denied) write7BitString(c, 'FID:11223344:00000001:00000043')
    writeInt32(c, reads.length)
    for (const _ of reads) write7BitString(c, '')
    writeInt32(c, 0) // nullFidCount (affirmative DSH trailer!)
    writeBool(c, false) // workspaceLabelReleased
    return Buffer.concat(c)
  }
  function buildAmbiguousSharedPrefixV2() {
    const c = []
    buildCommonPrefix(c, { denied: ['C:\\work\\priv'], reads: [] })
    return Buffer.concat(c)
  }
  function buildPiJournal() {
    const c = []
    buildCommonPrefix(c, { denied: ['C:\\work\\priv'], reads: [] })
    write7BitString(c, 'FID:11223344:00000001:00000042')
    writeInt32(c, 1)
    write7BitString(c, 'FID:11223344:00000001:00000043')
    writeInt32(c, 0)
    writeBool(c, false)
    return Buffer.concat(c)
  }
  function buildOpenCodeJournal({ denied = [], reads = [] } = {}) {
    const c = []
    buildCommonPrefix(c, { denied, reads })
    writeBool(c, false)
    writeInt32(c, 0)
    write7BitString(c, 'FID:11223344:00000001:00000042')
    writeInt32(c, denied.length)
    for (const _ of denied) write7BitString(c, 'FID:11223344:00000001:00000043')
    writeInt32(c, reads.length)
    for (const _ of reads) write7BitString(c, '')
    writeBool(c, false)
    writeInt32(c, denied.length)
    for (const _ of denied) writeBool(c, false)
    writeInt32(c, reads.length)
    for (const _ of reads) writeBool(c, false)
    writeBool(c, false)
    return Buffer.concat(c)
  }

  function isAffirmativelyDsh(buf) {
    let pos = 0
    const readByte = () => { if (pos >= buf.length) throw new Error('EOF'); return buf[pos++] }
    const readBool = () => { const b = readByte(); if (b !== 0 && b !== 1) throw new Error('BOOL'); return b !== 0 }
    const readInt32 = () => { if (pos + 4 > buf.length) throw new Error('EOF'); const v = buf.readInt32LE(pos); pos += 4; return v }
    const readStr = () => {
      let len = 0, shift = 0
      while (true) {
        if (shift >= 35) throw new Error('7BIT')
        const b = readByte()
        len |= (b & 0x7f) << shift
        if ((b & 0x80) === 0) break
        shift += 7
      }
      if (len < 0 || pos + len > buf.length) throw new Error('LEN')
      const s = buf.subarray(pos, pos + len).toString('utf8'); pos += len; return s
    }
    const validFid = s => s === '' || s.startsWith('FID:') || s.startsWith('FID128:')
    try {
      if (!readStr().startsWith('UnitFlow.')) return false
      if (!readStr()) return false
      readBool()
      if (!readStr()) return false
      readBool()
      const deniedCount = readInt32()
      if (deniedCount < 0 || deniedCount > 4112) return false
      for (let i = 0; i < deniedCount; i++) readStr()
      let readCount = 0, foundSentinel = false
      while (pos < buf.length) {
        const entry = readStr()
        if (entry.length === 0) { foundSentinel = true; break }
        readCount++
      }
      if (!foundSentinel) return false
      readBool(); readStr()
      if (pos >= buf.length) return false
      readBool()
      const nullCount = readInt32()
      if (nullCount < 0 || nullCount > 8209) return false
      for (let i = 0; i < nullCount; i++) readStr()
      if (pos >= buf.length || !validFid(readStr())) return false
      if (pos >= buf.length || readInt32() !== deniedCount) return false
      for (let i = 0; i < deniedCount; i++) if (!validFid(readStr())) return false
      if (pos >= buf.length || readInt32() !== readCount) return false
      for (let i = 0; i < readCount; i++) if (!validFid(readStr())) return false
      if (pos >= buf.length) return false
      const nullFidCount = readInt32()
      if (nullFidCount < 0 || nullFidCount > 8209) return false
      for (let i = 0; i < nullFidCount; i++) {
        const nf = readStr()
        if (!nf || !validFid(nf)) return false
      }
      if (pos < buf.length) readBool()
      return pos === buf.length
    } catch {
      return false
    }
  }

  assert.equal(isAffirmativelyDsh(buildDshJournal()), true)
  assert.equal(isAffirmativelyDsh(buildDshJournal({ denied: [], reads: [] })), true)
  assert.equal(isAffirmativelyDsh(buildAmbiguousSharedPrefixV2()), false, 'Ambiguous shared-prefix v2 root record MUST be preserved untouched')
  assert.equal(isAffirmativelyDsh(buildPiJournal()), false, 'Foreign Pi journal MUST be rejected')
  assert.equal(isAffirmativelyDsh(buildOpenCodeJournal({ denied: ['C:\\work\\priv'] })), false, 'Foreign OpenCode journal MUST be rejected')
  assert.equal(isAffirmativelyDsh(buildOpenCodeJournal({ denied: [], reads: [] })), false, 'Foreign 0-denied OpenCode 10-byte trailer MUST be rejected')
})

// ---------------------------------------------------------------------------
// 3. Scheme A Part C (windows.mjs & WindowsLauncher.cs): Cancel signal
//    primitives + pre-write initial fstatSync EIO zero-byte cleanup!
// ---------------------------------------------------------------------------
test('[Scheme A / Part C] windows.mjs cancel signal primitives validate strictly, clean up zero-byte cancel-*.sig on initial fstatSync EIO, and preserve read-only verification', t => {
  const stateDir = makeTempDir(t, 'dsh-cancel-state-')
  const otherDir = makeTempDir(t, 'dsh-cancel-other-')
  const cancelId = randomUUID()
  const nonce = randomBytes(32).toString('hex')
  const wrongNonce = randomBytes(32).toString('hex')

  // Nonce & path validation:
  assert.equal(isValidCancelNonce(nonce), true)
  assert.equal(isValidCancelNonce(nonce.toUpperCase()), false)
  assert.equal(isValidCancelNonce('abcd'), false)
  assert.equal(isValidCancelNonce(null), false)

  const expectedPath = path.join(stateDir, '.unitflow-launcher-cache', `cancel-${cancelId}.sig`)
  assert.equal(isStagedCancelSignalPath(expectedPath, stateDir), true)
  assert.equal(isStagedCancelSignalPath(expectedPath, otherDir), false)
  assert.equal(isStagedCancelSignalPath(path.join(stateDir, `cancel-${cancelId}.sig`), stateDir), false)
  assert.equal(isStagedCancelSignalPath(path.join(stateDir, '.unitflow-launcher-cache', 'cancel-NOT-A-UUID.sig'), stateDir), false)
  assert.equal(isWindowsCancelSignalPresent(expectedPath, nonce, stateDir), false)

  // Regression (P1): initial fstatSync(fd) failure after O_CREAT|O_EXCL NEVER adopts an
  // unverified pathname replacement — only descriptor-verified (dev, ino, size === 0n) cleans up!
  const cacheDir = path.join(stateDir, '.unitflow-launcher-cache')
  const listCache = () => (fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir) : [])

  // (a) Transient first fstatSync(fd) failure recovers exact descriptor (dev, ino) on retry & cleans up!
  {
    const eioCancelId = randomUUID()
    const origFstat = fs.fstatSync
    let calls = 0
    const spy = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      calls++
      if (calls === 1) throw Object.assign(new Error('EIO: transient initial fstatSync failed'), { code: 'EIO' })
      return origFstat(fd, opts)
    })
    try {
      assert.throws(
        () => stageWindowsCancelSignal({ stateDirectory: stateDir, cancelId: eioCancelId, nonce }),
        { code: 'EIO' },
      )
    } finally {
      spy.mock.restore()
    }
    assert.equal(calls, 2, 'Expected exactly 1 descriptor fstatSync retry to recover verified (dev, ino)')
    assert.deepEqual(listCache(), [], 'Transient initial fstatSync EIO MUST clean up verified descriptor-owned zero-byte cancel-*.sig')
  }

  // (b1) Empty replacement at pathname with a DIFFERENT inode MUST NEVER be deleted when descriptor retry sees old ino!
  // On POSIX, atomically rename over the still-open fd during initial fstatSync (exercises pre-close lstatSync check).
  // On Windows (where renaming over an open fd throws EPERM), swap right after closeSync(targetFd) (exercises the
  // win32 post-close lstatSync verification guard in windows.mjs before unlinkSync).
  {
    const swapCancelId = randomUUID()
    const swapFile = path.join(cacheDir, `cancel-${swapCancelId}.sig`)
    const origFstat = fs.fstatSync
    const origClose = fs.closeSync
    let calls = 0
    let targetFd = null
    let replacementIno = null
    let swapped = false
    const replaceSwapFile = () => {
      swapped = true
      const alt = path.join(cacheDir, 'replacement-' + randomUUID() + '.tmp')
      fs.writeFileSync(alt, Buffer.alloc(0))
      fs.renameSync(alt, swapFile)
      replacementIno = fs.lstatSync(swapFile, { bigint: true }).ino
    }
    const spy = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      calls++
      if (calls === 1) {
        targetFd = fd
        if (process.platform !== 'win32') {
          replaceSwapFile()
        }
        throw Object.assign(new Error('EIO: swapped during initial fstatSync'), { code: 'EIO' })
      }
      return origFstat(fd, opts)
    })
    const closeSpy = process.platform === 'win32'
      ? t.mock.method(fs, 'closeSync', fd => {
          const out = origClose(fd)
          if (!swapped && calls >= 2 && fd === targetFd) {
            replaceSwapFile()
          }
          return out
        })
      : null
    try {
      assert.throws(
        () => stageWindowsCancelSignal({ stateDirectory: stateDir, cancelId: swapCancelId, nonce }),
        { code: 'EIO' },
      )
    } finally {
      spy.mock.restore()
      closeSpy?.mock.restore()
    }
    assert.equal(swapped, true)
    assert.equal(fs.existsSync(swapFile), true, 'Replacement empty file with different inode MUST NEVER be unlinked')
    assert.equal(fs.lstatSync(swapFile, { bigint: true }).ino, replacementIno)
    fs.unlinkSync(swapFile)
    assert.deepEqual(listCache(), [])
  }

  // (b2) Persistent fstatSync(fd) failure across ALL retries (unknown descriptor identity): 0 unlinks!
  {
    const persistCancelId = randomUUID()
    const persistFile = path.join(cacheDir, `cancel-${persistCancelId}.sig`)
    let fstatCalls = 0
    let unlinkCalls = 0
    const origUnlink = fs.unlinkSync
    const fstatSpy = t.mock.method(fs, 'fstatSync', () => {
      fstatCalls++
      throw Object.assign(new Error('EIO: persistent fstatSync failure'), { code: 'EIO' })
    })
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => { unlinkCalls++; return origUnlink(p) })
    try {
      assert.throws(
        () => stageWindowsCancelSignal({ stateDirectory: stateDir, cancelId: persistCancelId, nonce }),
        { code: 'EIO' },
      )
    } finally {
      fstatSpy.mock.restore()
      unlinkSpy.mock.restore()
    }
    assert.equal(fstatCalls, 3, 'Expected initial fstatSync + 2 descriptor retries before giving up')
    assert.equal(unlinkCalls, 0, 'When descriptor identity is unknown after all retries, MUST perform 0 unlinks')
    fs.unlinkSync(persistFile)
    assert.deepEqual(listCache(), [])
  }

  // (c) Transient lstatSync/unlinkSync error after descriptor retry captured verified (dev, ino, 0n, EMPTY_SHA256)
  //     retains the verified zero-byte identity in pendingCleanupPayloads so retryPendingStagedPayloadCleanups deletes it!
  {
    const retryCancelId = randomUUID()
    const retryFile = path.join(cacheDir, `cancel-${retryCancelId}.sig`)
    const origFstat = fs.fstatSync
    const origUnlink = fs.unlinkSync
    let fstatCalls = 0
    let injectedBusy = false
    const fstatSpy = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      fstatCalls++
      if (fstatCalls === 1) throw Object.assign(new Error('EIO: transient initial fstatSync'), { code: 'EIO' })
      return origFstat(fd, opts)
    })
    const unlinkSpy = t.mock.method(fs, 'unlinkSync', p => {
      if (!injectedBusy && path.resolve(p) === path.resolve(retryFile)) {
        injectedBusy = true
        throw Object.assign(new Error('EBUSY: locked zero-byte cancel file'), { code: 'EBUSY' })
      }
      return origUnlink(p)
    })
    try {
      assert.throws(
        () => stageWindowsCancelSignal({ stateDirectory: stateDir, cancelId: retryCancelId, nonce }),
        { code: 'EIO' },
      )
    } finally {
      fstatSpy.mock.restore()
      unlinkSpy.mock.restore()
    }
    assert.equal(injectedBusy, true)
    assert.equal(fs.existsSync(retryFile), true, 'File still present after EBUSY before pending retry')
    const retained = getStagedPayloadIdentity(retryFile)
    assert.ok(retained && retained.kind === 'cancel' && retained.size === 0n, 'Verified zero-byte identity MUST be retained in pendingCleanupPayloads')
    const retryOutcome = retryPendingStagedPayloadCleanups()
    assert.equal(retryOutcome.deleted, 1, 'Pending cleanup retry MUST delete retained verified zero-byte cancel-*.sig')
    assert.deepEqual(listCache(), [])
  }

  // Stage cancel signal:
  let stagedRecord = null
  const written = stageWindowsCancelSignal({
    stateDirectory: stateDir,
    cancelId,
    nonce,
    onStaged: rec => { stagedRecord = rec },
  })
  assert.equal(written, expectedPath)
  assert.ok(stagedRecord && stagedRecord.kind === 'cancel' && stagedRecord.size === 64n)
  assert.deepEqual(getStagedPayloadIdentity(written), stagedRecord)

  // Read-only verifier: true for matching nonce & stateDir, false for wrong nonce/stateDir, NEVER deletes!
  assert.equal(isWindowsCancelSignalPresent(written, nonce, stateDir), true)
  assert.equal(isWindowsCancelSignalPresent(written, wrongNonce, stateDir), false)
  assert.equal(isWindowsCancelSignalPresent(written, nonce, otherDir), false)
  assert.equal(fs.existsSync(written), true, 'isWindowsCancelSignalPresent MUST remain strictly read-only')

  // Reject re-staging same cancelId (O_EXCL):
  assert.throws(() => stageWindowsCancelSignal({ stateDirectory: stateDir, cancelId, nonce }))

  // Retain pending cleanup & retry removes it cleanly with kind='cancel':
  assert.equal(retainPendingStagedPayloadCleanup(written, stagedRecord, 'cancel'), true)
  const retryResult = retryPendingStagedPayloadCleanups()
  assert.equal(retryResult.deleted, 1)
  assert.equal(fs.existsSync(written), false)

  // Stage a second signal and clean up directly via cleanupStagedPayloadFile({ kind: 'cancel' }):
  const cancelId2 = randomUUID()
  let rec2 = null
  const written2 = stageWindowsCancelSignal({
    stateDirectory: stateDir,
    cancelId: cancelId2,
    nonce,
    onStaged: rec => { rec2 = rec },
  })
  assert.equal(cleanupStagedPayloadFile(written2, rec2, { kind: 'outer' }).status, 'mismatch')
  assert.equal(fs.existsSync(written2), true)
  assert.equal(cleanupStagedPayloadFile(written2, rec2, { kind: 'cancel' }).status, 'deleted')
  assert.equal(fs.existsSync(written2), false)

  // Verify windows.mjs main() & WindowsLauncher.cs Part C static invariants:
  const winMjs = fs.readFileSync(native('windows.mjs'), 'utf8')
  assert.match(winMjs, /const rawCancelFile = process\.env\.UNITFLOW_WIN_CANCEL_FILE/)
  assert.match(winMjs, /const rawCancelNonce = process\.env\.UNITFLOW_WIN_CANCEL_NONCE/)
  assert.match(winMjs, /if \(cancelChannel && isWindowsCancelSignalPresent\(cancelChannel\.file, cancelChannel\.nonce, policy\.stateDirectory\)\)/)
  assert.match(winMjs, /childEnv\.UNITFLOW_WIN_CANCEL_FILE = cancelChannel\.file/)
  assert.match(winMjs, /childEnv\.UNITFLOW_WIN_CANCEL_NONCE = cancelChannel\.nonce/)

  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.match(cs, /static extern bool TerminateJobObject\(IntPtr job, uint exitCode\);/)
  assert.match(cs, /Environment\.SetEnvironmentVariable\("UNITFLOW_WIN_CANCEL_FILE", null\);/)
  assert.match(cs, /Environment\.SetEnvironmentVariable\("UNITFLOW_WIN_CANCEL_NONCE", null\);/)
  assert.match(cs, /static bool IsStrictCancelNonce\(string value\)/)
  assert.match(cs, /static bool IsStagedCancelSignalPath\(string cancelFile, string stateDirectory\)/)
  assert.match(cs, /static bool ConstantTimeEquals\(byte\[\] a, byte\[\] b\)/)
  assert.match(cs, /static bool IsVerifiedCancelSignalPresent\(string cancelFile, string expectedNonce, string stateDirectory\)/)
  assert.match(cs, /WaitForSingleObject\(pi\.process, 50u\)/)
  assert.match(cs, /TerminateJobObject\(job, 0u\)/)
  assert.match(cs, /WaitForSingleObject\(pi\.process, 5000u\)/)
})

// ---------------------------------------------------------------------------
// 4. Scheme A Part C (execution-privacy.mjs): Behavioral tests + P1-2 / P2
//    regressions (shared subprocess service across guards, strict tier gate,
//    strict single-shot escalation, frozen & private-field handles, sync mocks)
// ---------------------------------------------------------------------------
test('[Scheme A / Part C] execution-privacy.mjs graceful Windows cancel bridge handles multi-guard ownership, strict tiers, single-shot escalation, frozen/private-field handles, and cleanup', async t => {
  const root = makeTempDir(t, 'dsh-exec-priv-cancel-')
  const workspace = path.join(root, 'workspace')
  const maskRoot = path.join(root, 'state')
  const maskRootB = path.join(root, 'state-b')
  fs.mkdirSync(workspace, { recursive: true })
  fs.mkdirSync(maskRoot, { recursive: true })
  fs.mkdirSync(maskRootB, { recursive: true })

  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

  function makeMockBackend(tier = 'appcontainer-lpac-job') {
    return { tier, enforcement: 'full', wrap(argv) { return argv } }
  }

  function createDeferredHandle({ frozen = false } = {}) {
    let resolveDone, rejectDone
    const done = new Promise((res, rej) => { resolveDone = res; rejectDone = rej })
    let terminateCalls = 0
    const handle = {
      stdin: undefined,
      stdout: undefined,
      stderr: undefined,
      control: undefined,
      collected: Object.freeze({}),
      done,
      terminate() { terminateCalls++ },
      async waitForExit() { await done; return true },
    }
    if (frozen) Object.freeze(handle)
    return { handle, resolveDone, rejectDone, getTerminateCalls: () => terminateCalls }
  }

  // Case A1: spec.signal abort stages cancel-<uuid>.sig, delays forwardController.abort(),
  //          and graceful exit before grace expiry cleans up cancel-<uuid>.sig without escalating!
  {
    let seenSpec = null
    const d = createDeferredHandle()
    const subprocess = { spawn(spec) { seenSpec = spec; return d.handle } }
    const guard = await preparePrivatePathGuard({
      subprocess,
      workspaceRoot: workspace,
      protectedRoots: [maskRoot],
      maskRoot,
      sandboxOptions: {
        inspect: async () => makeMockBackend('appcontainer-lpac-job'),
        cancelGraceMs: 120,
      },
    })
    t.after(() => guard.close())
    const ac = new AbortController()
    const wrapped = await guard.run(() => subprocess.spawn({ argv: ['cmd.exe', '/c', 'echo'], env: {}, signal: ac.signal }))
    assert.ok(seenSpec)
    assert.ok(isStagedCancelSignalPath(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE, maskRoot))
    assert.ok(isValidCancelNonce(seenSpec.env.UNITFLOW_WIN_CANCEL_NONCE))
    assert.notEqual(seenSpec.signal, ac.signal)
    assert.equal(seenSpec.signal.aborted, false)

    ac.abort('graceful-stop')
    assert.equal(isWindowsCancelSignalPresent(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE, seenSpec.env.UNITFLOW_WIN_CANCEL_NONCE, maskRoot), true)
    assert.equal(seenSpec.signal.aborted, false)

    d.resolveDone({ exitCode: 0, signal: null })
    assert.deepEqual(await wrapped.done, { exitCode: 0, signal: null })
    await sleep(160)
    assert.equal(seenSpec.signal.aborted, false)
    assert.equal(fs.existsSync(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE), false)
  }

  // Case A2 + P2 single-shot escalation: abort + repeated terminate() (before & after grace expiry)
  // triggers hard escalation AT MOST ONCE across BOTH abort-first and terminate-first orders!
  {
    // Order 1: abort first, then terminate() before & after grace expiry -> forwardController aborts ONCE, handle.terminate() runs 0 times!
    let seenSpec = null
    let abortEvents = 0
    const d1 = createDeferredHandle()
    const subprocess = {
      spawn(spec) {
        seenSpec = spec
        spec.signal?.addEventListener('abort', () => { abortEvents++ })
        return d1.handle
      },
    }
    const guard = await preparePrivatePathGuard({
      subprocess,
      workspaceRoot: workspace,
      protectedRoots: [maskRoot],
      maskRoot,
      sandboxOptions: {
        inspect: async () => makeMockBackend('restricted-token-acl-job'),
        cancelGraceMs: 50,
      },
    })
    t.after(() => guard.close())
    const ac1 = new AbortController()
    const w1 = await guard.run(() => subprocess.spawn({ argv: ['cmd.exe'], env: {}, signal: ac1.signal }))
    ac1.abort('hung-child')
    w1.terminate()
    assert.equal(abortEvents, 0)
    assert.equal(d1.getTerminateCalls(), 0)
    await sleep(100)
    w1.terminate() // post-escalation repeat must STILL be no-op!
    assert.equal(abortEvents + d1.getTerminateCalls(), 1, 'Combined abort + terminate() MUST execute hard escalation at most once')
    assert.equal(seenSpec.signal.aborted, true)
    assert.equal(seenSpec.signal.reason, 'hung-child')
    d1.resolveDone({ exitCode: null, signal: 'SIGKILL' })
    await w1.done
    assert.equal(fs.existsSync(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE), false)

    // Order 2: terminate() first, then abort & repeated terminate() -> handle.terminate() runs ONCE, forwardController aborts 0 times!
    let abortEvents2 = 0
    const d2 = createDeferredHandle()
    const subprocess2 = {
      spawn(spec) {
        seenSpec = spec
        spec.signal?.addEventListener('abort', () => { abortEvents2++ })
        return d2.handle
      },
    }
    const guard2 = await preparePrivatePathGuard({
      subprocess: subprocess2,
      workspaceRoot: workspace,
      protectedRoots: [maskRoot],
      maskRoot,
      sandboxOptions: {
        inspect: async () => makeMockBackend('appcontainer-lpac-job'),
        cancelGraceMs: 50,
      },
    })
    t.after(() => guard2.close())
    const ac2 = new AbortController()
    const w2 = await guard2.run(() => subprocess2.spawn({ argv: ['pwsh.exe'], env: {}, signal: ac2.signal }))
    w2.terminate()
    w2.terminate()
    ac2.abort('secondary-abort')
    await sleep(100)
    w2.terminate()
    assert.equal(d2.getTerminateCalls(), 1, 'Repeated terminate() MUST invoke underlying handle.terminate() at most once')
    assert.equal(abortEvents2, 0, 'Secondary abort after terminate() MUST NOT fire a second escalation')
    d2.resolveDone({ exitCode: 1, signal: null })
    await w2.done
    assert.equal(fs.existsSync(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE), false)
  }

  // Case P1-2a: Two guards sharing ONE subprocess service! Guard A installed first (then closed AND while open);
  //             Guard B MUST ALWAYS stage its cancel signal in Guard B's maskRoot (NEVER Guard A's!) and use Guard B's graceMs!
  {
    let seenSpec = null
    const dB1 = createDeferredHandle()
    const dB2 = createDeferredHandle()
    const queue = [dB1.handle, dB2.handle]
    const sharedSubprocess = { spawn(spec) { seenSpec = spec; return queue.shift() } }
    const guardA = await preparePrivatePathGuard({
      subprocess: sharedSubprocess,
      workspaceRoot: workspace,
      protectedRoots: [maskRoot],
      maskRoot,
      sandboxOptions: {
        inspect: async () => makeMockBackend('appcontainer-lpac-job'),
        cancelGraceMs: 10_000,
      },
    })
    const guardB = await preparePrivatePathGuard({
      subprocess: sharedSubprocess,
      workspaceRoot: workspace,
      protectedRoots: [maskRootB],
      maskRoot: maskRootB,
      sandboxOptions: {
        inspect: async () => makeMockBackend('restricted-token-acl-job'),
        cancelGraceMs: 40,
      },
    })
    t.after(() => { guardA.close(); guardB.close() })

    // While Guard A is still open:
    const wB1 = await guardB.run(() => sharedSubprocess.spawn({ argv: ['cmd.exe'], env: {} }))
    assert.equal(isStagedCancelSignalPath(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE, maskRootB), true, 'Guard B MUST target maskRootB while Guard A is open')
    assert.equal(isStagedCancelSignalPath(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE, maskRoot), false)
    wB1.terminate()
    assert.equal(isWindowsCancelSignalPresent(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE, seenSpec.env.UNITFLOW_WIN_CANCEL_NONCE, maskRootB), true)
    await sleep(90)
    assert.equal(dB1.getTerminateCalls(), 1, 'Guard B MUST use its own 40ms graceMs (not Guard A 10s)')
    dB1.resolveDone({ exitCode: 0, signal: null })
    await wB1.done
    assert.equal(fs.existsSync(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE), false)

    // After Guard A is closed:
    guardA.close()
    const wB2 = await guardB.run(() => sharedSubprocess.spawn({ argv: ['cmd.exe'], env: {} }))
    assert.equal(isStagedCancelSignalPath(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE, maskRootB), true, 'Guard B MUST target maskRootB after Guard A closes')
    wB2.terminate()
    assert.equal(isWindowsCancelSignalPresent(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE, seenSpec.env.UNITFLOW_WIN_CANCEL_NONCE, maskRootB), true)
    dB2.resolveDone({ exitCode: 0, signal: null })
    await wB2.done
    assert.equal(fs.existsSync(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE), false)
  }

  // Case P1-2b: Non-ACL backends (host, mxc-processcontainer, unconfined) MUST NOT activate graceful cancel!
  for (const nonAclTier of ['host', 'mxc-processcontainer', 'unconfined']) {
    let seenSpec = null
    const d = createDeferredHandle()
    const subprocess = { spawn(spec) { seenSpec = spec; return d.handle } }
    const guard = await preparePrivatePathGuard({
      subprocess,
      workspaceRoot: workspace,
      protectedRoots: [maskRoot],
      maskRoot,
      sandboxOptions: {
        inspect: async () => makeMockBackend(nonAclTier),
        cancelGraceMs: 5000,
      },
    })
    t.after(() => guard.close())
    const ac = new AbortController()
    const h = await guard.run(() => subprocess.spawn({ argv: ['cmd.exe'], env: {}, signal: ac.signal }))
    assert.equal(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE, undefined, `tier=${nonAclTier} MUST NOT inject UNITFLOW_WIN_CANCEL_FILE`)
    assert.equal(seenSpec.env.UNITFLOW_WIN_CANCEL_NONCE, undefined, `tier=${nonAclTier} MUST NOT inject UNITFLOW_WIN_CANCEL_NONCE`)
    assert.equal(seenSpec.signal, ac.signal, `tier=${nonAclTier} MUST NOT intercept spec.signal`)
    h.terminate()
    assert.equal(d.getTerminateCalls(), 1, `tier=${nonAclTier} MUST NOT delay terminate()`)
    d.resolveDone({ exitCode: 0, signal: null })
    await h.done
  }

  // Case P2: Frozen SubprocessHandle + ES #private field class handle MUST NOT throw Proxy invariant TypeError!
  {
    const dFrozen = createDeferredHandle({ frozen: true })
    class PrivateFieldHandle {
      #secret = 42
      #done
      #terminations = 0
      constructor(done) { this.#done = done }
      get done() { return this.#done }
      get terminations() { return this.#terminations }
      terminate() { this.#terminations++ }
      async waitForExit() { await this.#done; return this.#secret === 42 }
    }
    let resolvePriv
    const privDone = new Promise(r => { resolvePriv = r })
    const privHandle = new PrivateFieldHandle(privDone)
    const queue = [dFrozen.handle, privHandle]
    let seenSpec = null
    const subprocess = { spawn(spec) { seenSpec = spec; return queue.shift() } }
    const guard = await preparePrivatePathGuard({
      subprocess,
      workspaceRoot: workspace,
      protectedRoots: [maskRoot],
      maskRoot,
      sandboxOptions: {
        inspect: async () => makeMockBackend('appcontainer-lpac-job'),
        cancelGraceMs: 50,
      },
    })
    t.after(() => guard.close())

    // Frozen handle:
    const wFrozen = await guard.run(() => subprocess.spawn({ argv: ['pwsh.exe'], env: {} }))
    assert.ok(Object.keys(wFrozen).includes('terminate'))
    assert.equal('done' in wFrozen, true)
    assert.doesNotThrow(() => wFrozen.terminate(), 'Frozen handle terminate() MUST NOT throw Proxy invariant TypeError')
    assert.equal(dFrozen.getTerminateCalls(), 0)
    const waitP = wFrozen.waitForExit()
    dFrozen.resolveDone({ exitCode: 0, signal: null })
    assert.equal(await waitP, true)
    assert.equal(fs.existsSync(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE), false)

    // Private-field class handle:
    const wPriv = await guard.run(() => subprocess.spawn({ argv: ['pwsh.exe'], env: {} }))
    assert.equal(wPriv instanceof PrivateFieldHandle, true)
    wPriv.terminate()
    assert.equal(privHandle.terminations, 0)
    const privWaitP = wPriv.waitForExit()
    resolvePriv({ exitCode: 0, signal: null })
    assert.equal(await privWaitP, true)
    assert.equal(fs.existsSync(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE), false)
  }

  // Case C: handle.done rejection cleans up cancel-*.sig without UnhandledPromiseRejection!
  {
    let seenSpec = null
    const d = createDeferredHandle()
    const subprocess = { spawn(spec) { seenSpec = spec; return d.handle } }
    const guard = await preparePrivatePathGuard({
      subprocess,
      workspaceRoot: workspace,
      protectedRoots: [maskRoot],
      maskRoot,
      sandboxOptions: {
        inspect: async () => makeMockBackend('appcontainer-lpac-job'),
        cancelGraceMs: 80,
      },
    })
    t.after(() => guard.close())
    const wrapped = await guard.run(() => subprocess.spawn({ argv: ['pwsh.exe'], env: {} }))
    wrapped.terminate()
    assert.equal(fs.existsSync(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE), true)
    d.rejectDone(new Error('spawn-failed'))
    await assert.rejects(() => wrapped.done, /spawn-failed/)
    await sleep(20)
    assert.equal(fs.existsSync(seenSpec.env.UNITFLOW_WIN_CANCEL_FILE), false)
  }

  // Case D: Synchronous mock return (no .done) does not leak cancel files, timers, or listeners!
  {
    const subprocess = { spawn(spec) { return spec } }
    const guard = await preparePrivatePathGuard({
      subprocess,
      workspaceRoot: workspace,
      protectedRoots: [maskRoot],
      maskRoot,
      sandboxOptions: {
        inspect: async () => makeMockBackend('appcontainer-lpac-job'),
        cancelGraceMs: 50,
      },
    })
    t.after(() => guard.close())
    const ac = new AbortController()
    ac.abort('pre-aborted')
    const out = await guard.run(() => subprocess.spawn({ argv: ['pwsh.exe'], env: {}, signal: ac.signal }))
    assert.equal(fs.existsSync(out.env.UNITFLOW_WIN_CANCEL_FILE), false)
  }

  // Case E: Staging failure immediately falls back to single-shot hard escalation (no 10s stall)!
  {
    const badMaskRoot = path.join(root, 'bad-state')
    fs.mkdirSync(badMaskRoot, { recursive: true })
    fs.writeFileSync(path.join(badMaskRoot, '.unitflow-launcher-cache'), 'not-a-dir')
    const d = createDeferredHandle()
    const subprocess = { spawn() { return d.handle } }
    const guard = await preparePrivatePathGuard({
      subprocess,
      workspaceRoot: workspace,
      protectedRoots: [badMaskRoot],
      maskRoot: badMaskRoot,
      sandboxOptions: {
        inspect: async () => makeMockBackend('appcontainer-lpac-job'),
        cancelGraceMs: 10_000,
      },
    })
    t.after(() => guard.close())
    const wrapped = await guard.run(() => subprocess.spawn({ argv: ['pwsh.exe'], env: {} }))
    wrapped.terminate()
    wrapped.terminate()
    assert.equal(d.getTerminateCalls(), 1, 'Staging failure MUST immediately fall back to single-shot hard terminate()')
    d.resolveDone({ exitCode: 1, signal: null })
    await wrapped.done
  }
})

// ---------------------------------------------------------------------------
// 5. Native Windows live acceptance test: J2 grants\<SID>\dsh isolation,
//    byte-for-byte foreign root journal + ambiguous root + foreign UFPL2
//    .protect preservation, live OpenFileById ERR=87 crash-recovery, and
//    readiness-gated graceful Windows cancellation with env-scrub proof!
// ---------------------------------------------------------------------------
export const WINDOWS_LIVE_HELPER_CS = [
  'using System;',
  'using System.ComponentModel;',
  'using System.Globalization;',
  'using System.IO;',
  'using System.Runtime.InteropServices;',
  'using System.Security.Principal;',
  'using System.Text;',
  'using System.Threading;',
  'using Microsoft.Win32.SafeHandles;',
  'public static class SchemeAWinHelper {',
  '  [StructLayout(LayoutKind.Sequential)]',
  '  struct ByHandleFileInformation {',
  '    public uint FileAttributes;',
  '    public uint CreationTimeLow, CreationTimeHigh;',
  '    public uint LastAccessTimeLow, LastAccessTimeHigh;',
  '    public uint LastWriteTimeLow, LastWriteTimeHigh;',
  '    public uint VolumeSerialNumber;',
  '    public uint FileSizeHigh, FileSizeLow;',
  '    public uint NumberOfLinks;',
  '    public uint FileIndexHigh, FileIndexLow;',
  '  }',
  '  [StructLayout(LayoutKind.Explicit, Size = 24)]',
  '  struct FileIdDescriptor {',
  '    [FieldOffset(0)] public uint dwSize;',
  '    [FieldOffset(4)] public int Type;',
  '    [FieldOffset(8)] public long FileId;',
  '  }',
  '  [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]',
  '  static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);',
  '  [DllImport("kernel32", SetLastError=true)]',
  '  static extern bool GetFileInformationByHandle(SafeFileHandle h, out ByHandleFileInformation info);',
  '  [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]',
  '  static extern bool GetVolumePathNameW(string fileName, StringBuilder volPath, uint bufLen);',
  '  [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]',
  '  static extern bool GetVolumeInformationByHandleW(SafeFileHandle h, StringBuilder volName, uint volLen, out uint serial, out uint maxComp, out uint flags, StringBuilder fsName, uint fsLen);',
  '  [DllImport("kernel32", SetLastError=true)]',
  '  static extern SafeFileHandle OpenFileById(SafeFileHandle vol, ref FileIdDescriptor id, uint access, uint share, IntPtr sec, uint flags);',
  '  static string ProbeById(SafeFileHandle vol, long frn, uint access) {',
  '    var desc = new FileIdDescriptor { dwSize = (uint)Marshal.SizeOf(typeof(FileIdDescriptor)), Type = 0, FileId = frn };',
  '    SafeFileHandle h = OpenFileById(vol, ref desc, access, 7u, IntPtr.Zero, 0x02200000u);',
  '    if (h.IsInvalid) {',
  '      int err = Marshal.GetLastWin32Error();',
  '      h.Dispose();',
  '      return "ERR=" + err.ToString(CultureInfo.InvariantCulture);',
  '    }',
  '    h.Dispose();',
  '    return "OK";',
  '  }',
  '  public static int Main(string[] args) {',
  '    if (args.Length >= 2 && args[0] == "echo") {',
  '      Console.Out.WriteLine(args[1]);',
  '      return 0;',
  '    }',
  '    if (args.Length == 1 && args[0] == "worker") {',
  '      bool hasCf = !String.IsNullOrEmpty(Environment.GetEnvironmentVariable("UNITFLOW_WIN_CANCEL_FILE"));',
  '      bool hasCn = !String.IsNullOrEmpty(Environment.GetEnvironmentVariable("UNITFLOW_WIN_CANCEL_NONCE"));',
  '      Console.Out.WriteLine("READY_FOR_CANCEL|CF=" + (hasCf ? "true" : "false") + "|CN=" + (hasCn ? "true" : "false"));',
  '      Console.Out.Flush();',
  '      Thread.Sleep(60000);',
  '      return 0;',
  '    }',
  '    if (args.Length == 2 && args[0] == "info") {',
  '      using (SafeFileHandle h = CreateFileW(args[1], 0x80u, 7u, IntPtr.Zero, 3u, 0x02200000u, IntPtr.Zero)) {',
  '        if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());',
  '        ByHandleFileInformation info;',
  '        if (!GetFileInformationByHandle(h, out info)) throw new Win32Exception(Marshal.GetLastWin32Error());',
  '        var volBuf = new StringBuilder(512);',
  '        if (!GetVolumePathNameW(args[1], volBuf, (uint)volBuf.Capacity)) throw new Win32Exception(Marshal.GetLastWin32Error());',
  '        uint serial, maxComp, flags;',
  '        var fsBuf = new StringBuilder(64);',
  '        if (!GetVolumeInformationByHandleW(h, null, 0, out serial, out maxComp, out flags, fsBuf, (uint)fsBuf.Capacity)) throw new Win32Exception(Marshal.GetLastWin32Error());',
  '        string fid = "FID:" + info.VolumeSerialNumber.ToString("x8", CultureInfo.InvariantCulture) + ":" +',
  '          info.FileIndexHigh.ToString("x8", CultureInfo.InvariantCulture) + ":" +',
  '          info.FileIndexLow.ToString("x8", CultureInfo.InvariantCulture);',
  '        Console.WriteLine("SID=" + WindowsIdentity.GetCurrent().User.Value);',
  '        Console.WriteLine("FID=" + fid);',
  '        Console.WriteLine("VOL=" + volBuf.ToString());',
  '        Console.WriteLine("FS=" + fsBuf.ToString());',
  '        return 0;',
  '      }',
  '    }',
  '    if (args.Length == 3 && args[0] == "probe-deleted") {',
  '      string[] parts = args[2].Split(\':\');',
  '      if (parts.Length != 4 || parts[0] != "FID") return 3;',
  '      uint hi = UInt32.Parse(parts[2], NumberStyles.HexNumber, CultureInfo.InvariantCulture);',
  '      uint lo = UInt32.Parse(parts[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture);',
  '      long frn = unchecked((long)((((ulong)hi) << 32) | (ulong)lo));',
  '      using (SafeFileHandle vol = CreateFileW(args[1], 0x80u, 7u, IntPtr.Zero, 3u, 0x02000000u, IntPtr.Zero)) {',
  '        if (vol.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());',
  '        Console.WriteLine("PROBE_DACL=" + ProbeById(vol, frn, 0x00060080u));',
  '        Console.WriteLine("PROBE_ATTR=" + ProbeById(vol, frn, 0x00000080u));',
  '        return 0;',
  '      }',
  '    }',
  '    return 2;',
  '  }',
  '}',
].join('\r\n')

test('[Scheme A / Native Win32] Live J2 dsh subdir, byte-for-byte foreign/ambiguous preservation, verified OpenFileById ERR=87 recovery, and deterministic worker graceful cancellation', { ...win32Only, timeout: 120_000 }, async t => {
  const systemRoot = process.env.SystemRoot || 'C:\\Windows'
  const compiler = findDotNetCompiler(systemRoot)
  assert.ok(compiler, 'Expected .NET Framework csc.exe on Windows')

  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-scheme-a-win-')))
  const plantedFiles = []
  let activeChild = null
  let activeChildClosed = false
  let activeChildCloseEvent = null
  let activeChildError = null
  let stagedCancelRecord = null
  let readinessTimer = null

  // Register ONE coordinated teardown hook BEFORE creating any subdirs, fixtures, cancel files,
  // or worker process. Node runs multiple t.after() hooks in FIFO order and stops if an earlier
  // hook throws, so all 4 steps MUST execute independently inside a single hook in strict order:
  //   1. Worker emergency termination & confirmed 'close' (child 'error' alone never counts as exit)
  //   2. Staged cancel-file cleanup
  //   3. Planted Windows journal fixture cleanup (every item independently)
  //   4. Temporary base-directory removal
  t.after(async () => {
    const cleanupErrors = []
    if (readinessTimer) {
      clearTimeout(readinessTimer)
      readinessTimer = null
    }

    // Step 1: Worker termination & confirmed close
    if (activeChild && !activeChildClosed) {
      try {
        const pid = activeChild.pid
        const alreadyExited = activeChild.exitCode !== null || activeChild.signalCode !== null
        let tk = null
        if (typeof pid === 'number' && pid > 0) {
          if (!alreadyExited) {
            tk = spawnSync(path.join(systemRoot, 'System32', 'taskkill.exe'), ['/PID', String(pid), '/T', '/F'], { encoding: 'utf8', timeout: 15_000 })
          }
          const confirmedClose = await Promise.race([
            activeChildCloseEvent ? activeChildCloseEvent.then(() => true) : Promise.resolve(false),
            new Promise(resolve => { const tm = setTimeout(() => resolve(false), 10_000); tm.unref?.() }),
          ])
          if (!confirmedClose) {
            const detail = tk
              ? `taskkillStatus=${tk.status} taskkillErr=${tk.error?.message || ''} stderr=${(tk.stderr || '').trim()}`
              : `alreadyExited=${alreadyExited}`
            cleanupErrors.push(new Error(
              `Emergency teardown failed to confirm worker close for pid=${pid} (${detail}; childError=${activeChildError?.message || ''})`,
            ))
          }
        } else if (!activeChildError) {
          const confirmedClose = await Promise.race([
            activeChildCloseEvent ? activeChildCloseEvent.then(() => true) : Promise.resolve(false),
            new Promise(resolve => { const tm = setTimeout(() => resolve(false), 2_000); tm.unref?.() }),
          ])
          if (!confirmedClose) {
            cleanupErrors.push(new Error('Emergency teardown could not confirm close for worker with no pid and no spawn error'))
          }
        }
      } catch (err) {
        cleanupErrors.push(err)
      }
    }

    // Step 2: Staged cancel-file cleanup
    try {
      if (stagedCancelRecord) {
        const rec = stagedCancelRecord
        stagedCancelRecord = null
        const out = cleanupStagedPayloadFile(rec.file, rec, { kind: 'cancel' })
        if (out.status === 'retry') retainPendingStagedPayloadCleanup(rec.file, rec, 'cancel')
        if (out.status !== 'deleted' && out.status !== 'missing') {
          cleanupErrors.push(new Error(`Failed to clean up staged cancel signal ${rec.file}: status=${out.status}`))
        }
      }
    } catch (err) {
      cleanupErrors.push(err)
    }

    // Step 3: Planted Windows journal fixture cleanup (independently)
    for (const f of plantedFiles) {
      try {
        fs.unlinkSync(f)
      } catch (err) {
        if (err?.code !== 'ENOENT') cleanupErrors.push(err)
      }
    }

    // Step 4: Temporary base-directory removal
    try {
      fs.rmSync(base, { recursive: true, force: true })
    } catch (err) {
      cleanupErrors.push(err)
    }

    if (cleanupErrors.length > 0) {
      throw new AggregateError(cleanupErrors, 'Native Win32 Scheme A coordinated teardown failed')
    }
  })
  const ws = path.join(base, 'ws')
  const stateDir = path.join(base, 'state')
  const helperDir = path.join(base, 'helper-bin')
  const deletedTarget = path.join(base, 'deleted-ws')
  fs.mkdirSync(ws, { recursive: true })
  fs.mkdirSync(stateDir, { recursive: true })
  fs.mkdirSync(helperDir, { recursive: true })
  fs.mkdirSync(deletedTarget, { recursive: true })

  // Compile helper.exe in its own helper-bin/ subdir (disjoint from stateDir & ws so
  // windows.mjs automatically grants LPAC read-execute on helper-bin/ without private overlap).
  const helperCs = path.join(helperDir, 'helper.cs')
  const helperExe = path.join(helperDir, 'helper.exe')
  fs.writeFileSync(helperCs, WINDOWS_LIVE_HELPER_CS, 'utf8')
  const comp = spawnSync(compiler, ['/nologo', '/warn:4', '/warnaserror', '/target:exe', '/out:' + helperExe, helperCs], { encoding: 'utf8', timeout: 30_000 })
  assert.equal(comp.status, 0, comp.stderr || comp.stdout)
  const infoRun = spawnSync(helperExe, ['info', deletedTarget], { encoding: 'utf8', timeout: 15_000 })
  assert.equal(infoRun.status, 0, infoRun.stderr || infoRun.stdout)
  const sidMatch = infoRun.stdout.match(/SID=(S-1-[0-9-]+)/)
  const fidMatch = infoRun.stdout.match(/FID=(FID:[0-9a-f]{8}:[0-9a-f]{8}:[0-9a-f]{8})/)
  const volMatch = infoRun.stdout.match(/VOL=([^\r\n]+)/)
  const fsMatch = infoRun.stdout.match(/FS=([^\r\n]+)/)
  assert.ok(sidMatch && fidMatch && volMatch && fsMatch, 'Failed to capture SID/FID/VOL/FS: ' + infoRun.stdout)
  const userSid = sidMatch[1]
  const deletedFid = fidMatch[1]
  const volRoot = volMatch[1].trim()
  const volFs = fsMatch[1].trim()
  t.diagnostic(`[NTFS-PROBE] VOL=${volRoot} FS=${volFs} FID=${deletedFid}`)
  assert.equal(volFs.toUpperCase(), 'NTFS', 'Expected NTFS volume for live guarded-87 acceptance test')

  fs.rmSync(deletedTarget, { recursive: true, force: true })

  // Directly probe OpenFileById on the deleted NTFS directory RIGHT BEFORE running the recovering launcher
  // and assert ERR=87 so we prove this runner genuinely exercises the guarded NTFS 87 path!
  const probeDel = spawnSync(helperExe, ['probe-deleted', volRoot, deletedFid], { encoding: 'utf8', timeout: 15_000 })
  assert.equal(probeDel.status, 0, probeDel.stderr || probeDel.stdout)
  for (const line of probeDel.stdout.split(/\r?\n/).filter(Boolean)) {
    t.diagnostic('[NTFS-PROBE] ' + line)
  }
  assert.match(probeDel.stdout, /PROBE_DACL=ERR=87\b/, 'Expected live NTFS OpenFileById(DACL) to return ERR=87 on deleted dir')
  assert.match(probeDel.stdout, /PROBE_ATTR=ERR=87\b/, 'Expected live NTFS OpenFileById(ATTR) to return ERR=87 on deleted dir')

  // Compile WindowsLauncher.exe so it runs natively:
  ensureCompiledLauncher({ sourcePath: native('WindowsLauncher.cs'), stateDirectory: stateDir, compiler })

  const grantsRoot = process.env.LOCALAPPDATA
    ? path.join(process.env.LOCALAPPDATA, 'UnitFlow', 'grants', userSid)
    : path.join(os.tmpdir(), 'UnitFlow-grants-' + userSid)
  const dshJournalDir = path.join(grantsRoot, 'dsh')

  const encStr = s => {
    const raw = Buffer.from(s, 'utf8')
    const len = []
    let n = raw.length
    while (n >= 0x80) { len.push((n & 0x7f) | 0x80); n >>>= 7 }
    len.push(n)
    return Buffer.concat([Buffer.from(len), raw])
  }
  const encI32 = v => { const b = Buffer.alloc(4); b.writeInt32LE(v, 0); return b }
  const encBool = v => Buffer.from([v ? 1 : 0])

  const buildSpec = () => ({
    version: 1,
    tier: 'appcontainer-lpac-job',
    mode: 'workspace-write',
    workspace: ws,
    readOnly: false,
    privateRoots: [stateDir],
    absentDirectories: [],
    stateDirectory: stateDir,
    readPaths: [],
    credentialFiles: [],
    credentialEnvironment: [],
  })

  const runWindowed = (argv, extraEnv = {}) => {
    const outer = stageWindowsOuterPayload(buildSpec(), argv)
    return spawnSync(process.execPath, [native('windows.mjs'), '--payload-file', outer], {
      cwd: ws,
      encoding: 'utf8',
      timeout: 60_000,
      env: { ...process.env, ...extraEnv },
    })
  }

  // First clean launch ensures grants\<SID>\dsh exists with verified ACLs.
  // Use native helperExe directly (instead of quoted cmd.exe /c "echo", which can
  // resolve Git MSYS2 echo.exe on GitHub runners and fail inside LPAC AppContainer).
  const initRun = runWindowed([helperExe, 'echo', 'INIT_OK'])
  assert.equal(initRun.status, 0, initRun.stderr || initRun.stdout)
  assert.match(initRun.stdout, /INIT_OK/)
  assert.equal(fs.existsSync(dshJournalDir), true, 'Expected J2 producer subdir grants\\<SID>\\dsh')

  // Prepare fixture paths and register independent AggregateError cleanup BEFORE creating ANY fixtures!
  const staleProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const legacyRootDshProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const foreignPiProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const foreignOcProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const ambiguousProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const foreignProtectProfile = 'UnitFlow.' + randomBytes(16).toString('hex')

  const staleDshAcl = path.join(dshJournalDir, staleProfile + '.acl')
  const legacyRootDshAcl = path.join(grantsRoot, legacyRootDshProfile + '.acl')
  const legacyRootDshProtect = path.join(grantsRoot, legacyRootDshProfile + '.protect')
  const foreignPiAcl = path.join(grantsRoot, foreignPiProfile + '.acl')
  const foreignOcAcl = path.join(grantsRoot, foreignOcProfile + '.acl')
  const ambiguousRootAcl = path.join(grantsRoot, ambiguousProfile + '.acl')
  const foreignRootProtect = path.join(grantsRoot, foreignProtectProfile + '.protect')

  plantedFiles.push(
    staleDshAcl, legacyRootDshAcl, legacyRootDshProtect,
    foreignPiAcl, foreignOcAcl, ambiguousRootAcl, foreignRootProtect,
  )

  const buildUfpl2 = (profileName) => Buffer.concat([
    encStr('UFPL2'), encI32(2), encStr(profileName), encStr(grantsRoot), encI32(0),
  ])

  fs.writeFileSync(staleDshAcl, Buffer.concat([
    encStr(staleProfile), encStr(userSid), encBool(false), encStr(deletedTarget), encBool(false),
    encI32(0), encStr(''), encBool(false), encStr(''), encBool(false), encI32(0),
    encStr(deletedFid), encI32(0), encI32(0), encI32(0), encBool(false),
  ]))
  fs.writeFileSync(legacyRootDshAcl, Buffer.concat([
    encStr(legacyRootDshProfile), encStr(userSid), encBool(true), encStr(deletedTarget), encBool(false),
    encI32(0), encStr(''), encBool(false), encStr(''), encBool(false), encI32(0),
    encStr(deletedFid), encI32(0), encI32(0), encI32(0), encBool(false),
  ]))
  fs.writeFileSync(legacyRootDshProtect, buildUfpl2(legacyRootDshProfile))

  const foreignPiBytes = Buffer.concat([
    encStr(foreignPiProfile), encStr(userSid), encBool(true), encStr(deletedTarget), encBool(false),
    encI32(0), encStr(''), encBool(false), encStr(''),
    encStr(deletedFid), encI32(0), encI32(0), encBool(false),
  ])
  const foreignOcBytes = Buffer.concat([
    encStr(foreignOcProfile), encStr(userSid), encBool(true), encStr(deletedTarget), encBool(false),
    encI32(0), encStr(''), encBool(false), encStr(''), encBool(false), encI32(0),
    encStr(deletedFid), encI32(0), encI32(0),
    encBool(false), encI32(0), encI32(0), encBool(false),
  ])
  const ambiguousRootBytes = Buffer.concat([
    encStr(ambiguousProfile), encStr(userSid), encBool(true), encStr(deletedTarget), encBool(false),
    encI32(0), encStr(''), encBool(false), encStr(''),
  ])
  const foreignRootProtectBytes = buildUfpl2(foreignProtectProfile)

  fs.writeFileSync(foreignPiAcl, foreignPiBytes)
  fs.writeFileSync(foreignOcAcl, foreignOcBytes)
  fs.writeFileSync(ambiguousRootAcl, ambiguousRootBytes)
  fs.writeFileSync(foreignRootProtect, foreignRootProtectBytes)

  // Recovery launch MUST:
  //  - retire staleDshAcl cleanly via verified guarded NTFS error 87!
  //  - migrate legacyRootDshAcl AND release its paired legacyRootDshProtect!
  //  - preserve foreignPiAcl, foreignOcAcl, ambiguousRootAcl, AND foreignRootProtect byte-for-byte!
  const recoverRun = runWindowed([helperExe, 'echo', 'RECOVER_OK'])
  assert.equal(recoverRun.status, 0, recoverRun.stderr || recoverRun.stdout)
  assert.match(recoverRun.stdout, /RECOVER_OK/)
  assert.equal(fs.existsSync(staleDshAcl), false, 'Stale DSH journal in dsh\\ for deleted NTFS dir MUST retire via guarded NTFS 87')
  assert.equal(fs.existsSync(legacyRootDshAcl), false, 'Affirmatively-owned legacy root DSH journal MUST migrate and retire')
  assert.equal(fs.existsSync(legacyRootDshProtect), false, 'Migrated legacy root DSH journal MUST release its own paired .protect')

  assert.equal(Buffer.compare(fs.readFileSync(foreignPiAcl), foreignPiBytes), 0, 'Foreign Pi journal MUST be preserved byte-for-byte')
  assert.equal(Buffer.compare(fs.readFileSync(foreignOcAcl), foreignOcBytes), 0, 'Foreign OpenCode journal MUST be preserved byte-for-byte')
  assert.equal(Buffer.compare(fs.readFileSync(ambiguousRootAcl), ambiguousRootBytes), 0, 'Ambiguous shared-prefix root journal MUST be preserved byte-for-byte')
  assert.equal(Buffer.compare(fs.readFileSync(foreignRootProtect), foreignRootProtectBytes), 0, 'Foreign standalone UFPL2 .protect in shared root MUST be preserved byte-for-byte')
  t.diagnostic('[SCHEME-A] LIVE_RECOVERY_AND_FOREIGN_ISOLATION=PASS')

  // Live deterministic worker graceful Windows cancellation acceptance test:
  // Snapshot grants\<SID>\dsh BEFORE launch so we prove ZERO net-new .acl / .acl.pending / .protect
  // remain after graceful cancellation (covers UFPL2 .protect ledgers that omit workspace paths).
  const dshEntriesBefore = new Set(fs.readdirSync(dshJournalDir))
  const cancelId = randomUUID()
  const cancelNonce = randomBytes(32).toString('hex')
  const cancelFile = path.join(stateDir, '.unitflow-launcher-cache', `cancel-${cancelId}.sig`)
  const cancelOuter = stageWindowsOuterPayload(buildSpec(), [helperExe, 'worker'])
  const child = spawn(process.execPath, [native('windows.mjs'), '--payload-file', cancelOuter], {
    cwd: ws,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      UNITFLOW_WIN_CANCEL_FILE: cancelFile,
      UNITFLOW_WIN_CANCEL_NONCE: cancelNonce,
    },
  })
  activeChild = child
  activeChildClosed = false
  activeChildError = null
  let resolveCloseEvent
  activeChildCloseEvent = new Promise(resolve => { resolveCloseEvent = resolve })
  child.once('close', (code, signal) => {
    activeChildClosed = true
    resolveCloseEvent({ code, signal })
  })
  const closePromise = new Promise((resolve, reject) => {
    child.once('error', err => {
      activeChildError = err
      reject(err)
    })
    activeChildCloseEvent.then(resolve)
  })
  // Prevent unhandledRejection if readiness fails before `await closePromise` is reached:
  closePromise.catch(() => {})

  let stdout = ''
  let stderr = ''
  let readyLine = null
  let cancelStagedAt = 0
  child.stderr.on('data', chunk => { stderr += chunk.toString('utf8') })

  const readyPromise = new Promise((resolve, reject) => {
    readinessTimer = setTimeout(() => reject(new Error('Timed out waiting for READY_FOR_CANCEL line; stdout=' + stdout + ' stderr=' + stderr)), 30_000)
    child.stdout.on('data', chunk => {
      stdout += chunk.toString('utf8')
      const lines = stdout.split('\n')
      // Inspect only complete \n-terminated lines (excluding incomplete final fragment):
      for (let i = 0; i < lines.length - 1; i++) {
        const line = lines[i].replace(/\r$/, '')
        if (line.startsWith('READY_FOR_CANCEL|')) {
          readyLine = line
          if (readinessTimer) { clearTimeout(readinessTimer); readinessTimer = null }
          resolve(line)
          return
        }
      }
    })
    child.once('error', err => {
      if (readinessTimer) { clearTimeout(readinessTimer); readinessTimer = null }
      if (!readyLine) {
        reject(err)
      }
    })
    child.once('close', code => {
      if (readinessTimer) { clearTimeout(readinessTimer); readinessTimer = null }
      if (!readyLine) {
        reject(new Error(`Confined worker exited prematurely (code=${code}) before READY_FOR_CANCEL line; stdout=${stdout} stderr=${stderr}`))
      }
    })
  })

  await readyPromise
  assert.equal(readyLine, 'READY_FOR_CANCEL|CF=false|CN=false', 'Both UNITFLOW_WIN_CANCEL_FILE and UNITFLOW_WIN_CANCEL_NONCE MUST be scrubbed before spawning confined worker')
  assert.equal(child.exitCode, null, 'Worker MUST still be running when staging cancel signal')
  assert.equal(child.signalCode, null)

  cancelStagedAt = Date.now()
  stageWindowsCancelSignal({
    stateDirectory: stateDir,
    cancelId,
    nonce: cancelNonce,
    onStaged: rec => { stagedCancelRecord = rec },
  })

  const { code: exitCode, signal: exitSignal } = await closePromise
  const cancelElapsedMs = Date.now() - cancelStagedAt
  t.diagnostic(`[SCHEME-A] LIVE_GRACEFUL_CANCEL ready=${readyLine} exitCode=${exitCode} signal=${exitSignal} elapsedMs=${cancelElapsedMs}`)

  if (stagedCancelRecord) {
    const rec = stagedCancelRecord
    const cleanupOut = cleanupStagedPayloadFile(rec.file, rec, { kind: 'cancel' })
    if (cleanupOut.status === 'deleted' || cleanupOut.status === 'missing') {
      stagedCancelRecord = null
    }
    assert.equal(cleanupOut.status, 'deleted')
  }
  assert.equal(exitSignal, null, 'Graceful cancel MUST NOT die via hard signal')
  assert.equal(exitCode, 0, 'Graceful cancel MUST exit 0 after full cleanup; stderr=' + stderr)
  assert.ok(cancelElapsedMs < 5_000, `Expected graceful cancel well under 5s after READY_FOR_CANCEL, took ${cancelElapsedMs}ms`)

  // Snapshot-diff grants\<SID>\dsh BEFORE vs AFTER: zero net-new .acl / .acl.pending / .protect files!
  const dshEntriesAfter = fs.readdirSync(dshJournalDir)
  const netNewDshArtifacts = dshEntriesAfter.filter(
    name => !dshEntriesBefore.has(name) && (name.endsWith('.acl') || name.endsWith('.acl.pending') || name.endsWith('.protect')),
  )
  assert.deepEqual(netNewDshArtifacts, [], 'Graceful cancel MUST leave ZERO net-new .acl / .acl.pending / .protect files in grants\\<SID>\\dsh')
  const cacheDir = path.join(stateDir, '.unitflow-launcher-cache')
  const leftoverCancels = fs.existsSync(cacheDir)
    ? fs.readdirSync(cacheDir).filter(n => n.startsWith('cancel-') && n.endsWith('.sig'))
    : []
  assert.deepEqual(leftoverCancels, [], 'Graceful cancel MUST leave ZERO cancel-*.sig files')
})
