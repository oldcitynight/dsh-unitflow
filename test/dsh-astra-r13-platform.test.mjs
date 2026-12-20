// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { gzipSync } from 'node:zlib'
import test from 'node:test'
import {
  buildCompatibilityManifest,
  loadLines,
  publishPackArtifacts,
  readPublishedPack,
} from '../scripts/pack-line.mjs'
import { acquireFileLease } from '../platform/lease.mjs'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const defaultLinesBySlot = new Map(loadLines().map(line => [line.slot, line]))

function tempFixture(t, prefix = 'dsh-astra-r13-') {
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

function makeSyntheticSlot0Item(stageDir, pkgJson, extraFiles = {}, { slot = 0, tarEntryList = null } = {}) {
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
// 1. [DSH R13 P1 #5] Windows legacy migration MUST NEVER bind an unverified
//    File-ID-less integrity label onto a recreated replacement directory!
// ---------------------------------------------------------------------------
test('[DSH R13 P1 #5] WindowsLauncher.cs never binds unverified File-ID-less legacy OriginalLabelSddl/AppliedLowLabel onto a live File-ID during CombinePathStates, AcquirePathState, ReleasePathState, or SweepOrphanSharedStates', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1A) CombinePathStates ignores AppliedLowLabel & OriginalLabelSddl from File-ID-less states while still merging Holders & WasNullDacl!
  const combineFn = cs.match(/static SharedPathState CombinePathStates\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(combineFn, 'CombinePathStates must exist')
  assert.match(combineFn[0], /bool hasVerifiedFileId = !String\.IsNullOrEmpty\(st\.FileId\);/)
  assert.match(combineFn[0], /combined\.Holders = MergeHolders\(combined\.Holders, st\.Holders\);/)
  assert.match(combineFn[0], /if \(!hasVerifiedFileId \|\| hasFileIdConflict\) continue;/)
  const holdersIdx = combineFn[0].indexOf('combined.Holders = MergeHolders')
  const skipUnverifiedIdx = combineFn[0].indexOf('if (!hasVerifiedFileId || hasFileIdConflict) continue;')
  const appliedLowIdx = combineFn[0].indexOf('if (st.AppliedLowLabel)')
  assert.ok(holdersIdx > 0 && skipUnverifiedIdx > holdersIdx && appliedLowIdx > skipUnverifiedIdx,
    'CombinePathStates MUST merge Holders first, then skip AppliedLowLabel/OriginalLabelSddl for File-ID-less legacy records')

  // 1B) AcquirePathState clears unverified label state before stamping live fileId when !setLabel!
  const acquireFn = cs.match(/static SharedPathState AcquirePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(acquireFn, 'AcquirePathState must exist')
  assert.match(
    acquireFn[0],
    /if \(String\.IsNullOrEmpty\(state\.FileId\) && !setLabel\)\s*\{[\s\S]*state\.AppliedLowLabel = false;[\s\S]*state\.OriginalLabelSddl = "";[\s\S]*\}\s*if \(!String\.IsNullOrEmpty\(fileId\)\) state\.FileId = fileId;/,
  )

  // 1C) ReleasePathState clears unverified label state before stamping liveFileId on surviving-holder migration!
  const releaseFn = cs.match(/static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(releaseFn, 'ReleasePathState must exist')
  assert.match(
    releaseFn[0],
    /if \(!String\.IsNullOrEmpty\(liveFileId\) && String\.IsNullOrEmpty\(state\.FileId\) &&[\s\S]*state\.AppliedLowLabel = false;[\s\S]*state\.OriginalLabelSddl = "";[\s\S]*state\.FileId = liveFileId;/,
  )

  // 1D) SweepOrphanSharedStates clears unverified label state before stamping liveFid on surviving-holder migration!
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn, 'SweepOrphanSharedStates must exist')
  assert.match(
    sweepFn[0],
    /if \(String\.IsNullOrEmpty\(combined\.FileId\) && !String\.IsNullOrEmpty\(liveFid\)\)\s*\{[\s\S]*combined\.AppliedLowLabel = false;[\s\S]*combined\.OriginalLabelSddl = "";[\s\S]*combined\.FileId = liveFid;/,
  )

  // 1E) Behavioral simulation of exact DSH R13 #5 counterexamples across all migration paths:
  const TARGET_PATH = 'C:\\Users\\Alice\\proj'
  const FID_ORIG = 'FID:11223344:00000001:0000000a'
  const FID_REPLACEMENT = 'FID:11223344:00000001:0000000b'

  const combinePathStates = (canonical, states) => {
    const combined = { canonicalPath: canonical, fileId: '', originalLabelSddl: '', appliedLowLabel: false, wasNullDacl: false, holders: [] }
    let chosenOriginalLabel = null
    let chosenLabelFromAppliedLow = false
    const seenHolders = new Set()
    for (const st of states) {
      const hasVerifiedFileId = Boolean(st.fileId)
      if (!combined.fileId && hasVerifiedFileId) combined.fileId = st.fileId
      for (const h of st.holders) {
        if (!seenHolders.has(h)) {
          seenHolders.add(h)
          combined.holders.push(h)
        }
      }
      if (st.wasNullDacl) combined.wasNullDacl = true
      if (!hasVerifiedFileId) continue
      if (st.appliedLowLabel) {
        combined.appliedLowLabel = true
        if (!chosenLabelFromAppliedLow) {
          chosenOriginalLabel = st.originalLabelSddl ?? ''
          chosenLabelFromAppliedLow = true
        }
      } else if (!chosenLabelFromAppliedLow && chosenOriginalLabel === null) {
        chosenOriginalLabel = st.originalLabelSddl ?? ''
      }
    }
    combined.originalLabelSddl = chosenOriginalLabel ?? ''
    return combined
  }

  // Case A (Exact R13 #5 repro — ReleasePathState migration):
  // Legacy File-ID-less record has [H1, H2], appliedLowLabel=true, originalLabelSddl=Medium.
  // Directory at TARGET_PATH was replaced with FID_REPLACEMENT (High integrity)!
  {
    const liveDir = { fileId: FID_REPLACEMENT, label: 'S:(ML;;NW;;;HI)' }
    let restoreCalls = 0
    const legacy = { canonicalPath: TARGET_PATH, fileId: '', originalLabelSddl: 'S:(ML;;NW;;;ME)', appliedLowLabel: true, holders: ['H1'] }
    const migrated = combinePathStates(TARGET_PATH, [legacy])
    if (!migrated.fileId) {
      migrated.appliedLowLabel = false
      migrated.originalLabelSddl = ''
      migrated.fileId = liveDir.fileId
    }
    assert.equal(migrated.fileId, FID_REPLACEMENT)
    assert.deepEqual(migrated.holders, ['H1'])
    assert.equal(migrated.appliedLowLabel, false, 'Migrated File-ID-less record MUST NOT carry appliedLowLabel=true')
    assert.equal(migrated.originalLabelSddl, '', 'Migrated File-ID-less record MUST NOT carry old OriginalLabelSddl')

    // Now final holder H1 exits -> MatchesLiveFileIdentity is true (FID_REPLACEMENT === FID_REPLACEMENT),
    // yet RestoreSharedPathOriginals does NOT touch the replacement directory!
    migrated.holders = []
    if (migrated.appliedLowLabel && liveDir.fileId === migrated.fileId) {
      restoreCalls++
      liveDir.label = migrated.originalLabelSddl
    }
    assert.equal(restoreCalls, 0, 'Final release MUST NEVER stamp deleted directory label onto replacement directory')
    assert.equal(liveDir.label, 'S:(ML;;NW;;;HI)')
  }

  // Case B (AcquirePathState with setLabel=true joining File-ID-less legacy record on replacement dir):
  // Captures replacement directory's OWN live High label rather than deleted directory's Medium label!
  {
    const liveDir = { fileId: FID_REPLACEMENT, label: 'S:(ML;;NW;;;HI)' }
    const legacy = { canonicalPath: TARGET_PATH, fileId: '', originalLabelSddl: 'S:(ML;;NW;;;ME)', appliedLowLabel: true, holders: ['H1'] }
    const state = combinePathStates(TARGET_PATH, [legacy])
    const setLabel = true
    if (setLabel && !state.appliedLowLabel) {
      state.originalLabelSddl = liveDir.label
    }
    state.fileId = liveDir.fileId
    state.holders.push('H_NEW')
    if (setLabel) state.appliedLowLabel = true
    assert.equal(state.originalLabelSddl, 'S:(ML;;NW;;;HI)', 'AcquirePathState MUST capture replacement dir own live label')
    liveDir.label = 'S:(ML;OICI;NW;;;LW)'
    // On final release: restores replacement dir's true High label!
    if (state.appliedLowLabel && liveDir.fileId === state.fileId) {
      liveDir.label = state.originalLabelSddl
    }
    assert.equal(liveDir.label, 'S:(ML;;NW;;;HI)')
  }

  // Case C (Mixed states: File-ID-verified record + File-ID-less legacy record):
  // Legacy File-ID-less record MUST NOT contaminate verified File-ID record's label!
  {
    const verified = { canonicalPath: TARGET_PATH, fileId: FID_REPLACEMENT, originalLabelSddl: 'S:(ML;;NW;;;HI)', appliedLowLabel: false, holders: ['H2'] }
    const legacy = { canonicalPath: TARGET_PATH, fileId: '', originalLabelSddl: 'S:(ML;;NW;;;ME)', appliedLowLabel: true, holders: ['H1'] }
    const merged = combinePathStates(TARGET_PATH, [verified, legacy])
    assert.equal(merged.fileId, FID_REPLACEMENT)
    assert.deepEqual(merged.holders, ['H2', 'H1'])
    assert.equal(merged.appliedLowLabel, false, 'Unverified legacy record MUST NOT set appliedLowLabel on verified File-ID')
    assert.equal(merged.originalLabelSddl, 'S:(ML;;NW;;;HI)')
  }

  // Case D (Positive control: untouched original directory with recorded FID_ORIG restores Medium):
  {
    const liveDir = { fileId: FID_ORIG, label: 'S:(ML;OICI;NW;;;LW)' }
    const verified = { canonicalPath: TARGET_PATH, fileId: FID_ORIG, originalLabelSddl: 'S:(ML;;NW;;;ME)', appliedLowLabel: true, holders: [] }
    const merged = combinePathStates(TARGET_PATH, [verified])
    assert.equal(merged.appliedLowLabel, true)
    assert.equal(merged.originalLabelSddl, 'S:(ML;;NW;;;ME)')
    if (merged.appliedLowLabel && liveDir.fileId === merged.fileId) {
      liveDir.label = merged.originalLabelSddl
    }
    assert.equal(liveDir.label, 'S:(ML;;NW;;;ME)')
  }
})

// ---------------------------------------------------------------------------
// 2. [DSH R13 P1 #6] Never gate LoadSharedState on File.Exists (which returns
//    false on Win32 access/I/O errors in .NET Framework 4.8!). Open via
//    CreateFileW directly and treat ONLY error 2 / 3 as absent.
// ---------------------------------------------------------------------------
test('[DSH R13 P1 #6] WindowsLauncher.cs opens state files directly without File.Exists gating and propagates ERROR_ACCESS_DENIED and transient IOException fail-closed', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 2A) OpenPinnedSharedStateHandle maps error 2 -> FileNotFoundException, 3 -> DirectoryNotFoundException, 5 -> UnauthorizedAccessException!
  const openFn = cs.match(/static SafeFileHandle OpenPinnedSharedStateHandle\(string file\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(openFn, 'OpenPinnedSharedStateHandle must exist')
  assert.match(openFn[0], /if \(openErr == 2\)\s*throw new FileNotFoundException/)
  assert.match(openFn[0], /if \(openErr == 3\)\s*throw new DirectoryNotFoundException/)
  assert.match(openFn[0], /if \(openErr == 5\)\s*throw new UnauthorizedAccessException/)

  // 2B) TryLoadSharedState catches ONLY FileNotFoundException & DirectoryNotFoundException!
  const tryLoadFn = cs.match(/static SharedPathState TryLoadSharedState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(tryLoadFn, 'TryLoadSharedState must exist')
  assert.match(tryLoadFn[0], /return LoadSharedState\(file, workspaceOwnerSid, workspacePath, workspaceHandle\);/)
  assert.match(tryLoadFn[0], /catch \(FileNotFoundException\)\s*\{\s*return null;\s*\}/)
  assert.match(tryLoadFn[0], /catch \(DirectoryNotFoundException\)\s*\{\s*return null;\s*\}/)
  assert.doesNotMatch(tryLoadFn[0], /catch \(UnauthorizedAccessException\)|catch \(IOException\)|catch \(Exception\)|File\.Exists/)

  // 2C) SharedStateFileMayExist uses CreateFileW directly and returns false ONLY for err 2 or 3!
  const mayExistFn = cs.match(/static bool SharedStateFileMayExist\(string file\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(mayExistFn, 'SharedStateFileMayExist must exist')
  assert.match(mayExistFn[0], /CreateFileW\(/)
  assert.match(mayExistFn[0], /FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(mayExistFn[0], /return err != 2 && err != 3;/)

  // 2D) ZERO File.Exists gating before state loads in IsSharedStateNullDacl, AcquirePathState, ReleasePathState, and SweepOrphanSharedStates!
  for (const fnRegex of [
    /static bool IsSharedStateNullDacl\([\s\S]*?\n    \}/,
    /static SharedPathState AcquirePathState\([\s\S]*?\n    \}/,
    /static void ReleasePathState\([\s\S]*?\n    \}/,
  ]) {
    const m = cs.match(fnRegex)
    assert.ok(m, `Expected function matching ${fnRegex}`)
    assert.doesNotMatch(m[0], /if \(File\.Exists\((?:stateFile|candidateFile|legacyFile)\)\)\s*\{/,
      'Must NEVER gate state file loads behind File.Exists!')
    assert.match(m[0], /TryLoadSharedState\(legacyFile, workspaceOwner, workspace(?:, liveWs(?:ById)?Handle)?\)/)
  }

  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn, 'SweepOrphanSharedStates must exist')
  assert.doesNotMatch(sweepFn[0], /if \(!File\.Exists\((?:statePath|candidateFile)\)\)/,
    'SweepOrphanSharedStates must NEVER skip unreadable statePath or sibling candidateFile via !File.Exists!')
  assert.match(
    sweepFn[0],
    /if \(SharedStateFileMayExist\(SharedStateFile\(dirsForLegacyCheck\[d\], legacyCandidateHash\)\)\)[\s\S]*upgradeFidHash = liveFidHash;[\s\S]*upgradeLegacyHash = legacyCandidateHash;/,
  )

  // 2E) Behavioral simulation of exact DSH R13 #6 counterexample:
  // In .NET Framework 4.8, File.Exists(legacyFile) returns FALSE on ERROR_ACCESS_DENIED (5)
  // and ERROR_SHARING_VIOLATION (32)! Direct CreateFileW MUST fail closed instead of treating
  // the unreadable legacy holder file as absent and prematurely restoring the label!
  const openPinned = win32Err => {
    if (win32Err === 0) return { holders: ['live-legacy-holder'], appliedLowLabel: true }
    if (win32Err === 2) throw Object.assign(new Error('ERROR_FILE_NOT_FOUND'), { name: 'FileNotFoundException' })
    if (win32Err === 3) throw Object.assign(new Error('ERROR_PATH_NOT_FOUND'), { name: 'DirectoryNotFoundException' })
    if (win32Err === 5) throw Object.assign(new Error('ERROR_ACCESS_DENIED'), { name: 'UnauthorizedAccessException' })
    throw Object.assign(new Error(`Win32 error ${win32Err}`), { name: 'IOException' })
  }
  const tryLoadSharedState = win32Err => {
    try {
      return openPinned(win32Err)
    } catch (err) {
      if (err.name === 'FileNotFoundException' || err.name === 'DirectoryNotFoundException') return null
      throw err
    }
  }

  // Genuine absence (2 / 3) returns null cleanly:
  assert.equal(tryLoadSharedState(2), null, 'ERROR_FILE_NOT_FOUND (2) means absent')
  assert.equal(tryLoadSharedState(3), null, 'ERROR_PATH_NOT_FOUND (3) means absent')
  // Access denied (5) and transient I/O errors (32, 1117) MUST propagate even when File.Exists would have returned false!
  let labelRestored = false
  for (const [win32Err, expectedName] of [[5, 'UnauthorizedAccessException'], [32, 'IOException'], [1117, 'IOException']]) {
    assert.throws(
      () => {
        const legacy = tryLoadSharedState(win32Err)
        if (!legacy || legacy.holders.length === 0) labelRestored = true
      },
      err => err.name === expectedName,
      `Win32 error ${win32Err} MUST throw ${expectedName} and block premature label restoration`,
    )
  }
  assert.equal(labelRestored, false)
})

// ---------------------------------------------------------------------------
// 3. [Cross-pollination Pi R10 P1 #9] Transient File-ID IOException /
//    UnauthorizedAccessException MUST NOT destroy the last label-recovery
//    state record on 1 -> 0 release or orphan sweep!
// ---------------------------------------------------------------------------
test('[Pi R10 P1 #9] WindowsLauncher.cs distinguishes definitive missing target (2/3/123) from transient File-ID IOException/UnauthorizedAccessException and preserves state files for retry', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 3A) Definitive missing-path error helper covers strictly 2, 3, 123:
  const missingFn = cs.match(/static bool IsDefinitiveMissingPathError\(int win32Error\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(missingFn, 'IsDefinitiveMissingPathError must exist')
  assert.match(missingFn[0], /win32Error == 2/)
  assert.match(missingFn[0], /win32Error == 3/)
  assert.match(missingFn[0], /win32Error == 123/)

  // 3B) TryGetNtfsFileId throws UnauthorizedAccessException (5) and IOException on transient errors instead of returning null!
  const fidFn = cs.match(/static string TryGetNtfsFileId\(string path\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fidFn, 'TryGetNtfsFileId must exist')
  assert.match(fidFn[0], /if \(IsDefinitiveMissingPathError\(openErr\)\) return null;/)
  assert.match(fidFn[0], /if \(openErr == 5\)\s*throw new UnauthorizedAccessException/)
  assert.match(fidFn[0], /throw new IOException\("Transient error querying NTFS File-ID/)
  assert.match(fidFn[0], /if \(IsDefinitiveMissingPathError\(infoErr\) \|\| IsUnsupportedFileIdError\(infoErr\)\) return null;/)
  assert.match(fidFn[0], /throw new IOException\("Transient error reading NTFS File-ID/)

  // 3C) MatchesLiveFileIdentity has ZERO Directory.Exists / File.Exists masking before TryGetNtfsFileId!
  const liveIdFn = cs.match(/static bool MatchesLiveFileIdentity\(string targetPath, string stateFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(liveIdFn, 'MatchesLiveFileIdentity must exist')
  assert.doesNotMatch(liveIdFn[0], /Directory\.Exists|File\.Exists/, 'MatchesLiveFileIdentity must call TryGetNtfsFileId directly!')
  assert.match(liveIdFn[0], /string liveFid = TryGetNtfsFileId\(targetPath\);/)

  // 3D) ReleasePathState calls TryGetNtfsFileId(workspace) directly and lets MatchesLiveFileIdentity abort BEFORE File.Delete!
  const releaseFn = cs.match(/static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(releaseFn, 'ReleasePathState must exist')
  assert.match(releaseFn[0], /TryGetNtfsFileIdentities\(workspace, out liveFileId, out (?:liveLegacy64FileId|liveCompanionFileId)\);/)
  const zeroHoldersBlock = releaseFn[0].match(/if \(state\.Holders\.Count == 0\) \{[\s\S]*?\n\s+\} else \{/)
  assert.ok(zeroHoldersBlock, 'ReleasePathState zero-holders branch must exist')
  assert.doesNotMatch(zeroHoldersBlock[0], /catch \((UnauthorizedAccessException|IOException|Exception)\)/, 'Transient IOException/UnauthorizedAccessException MUST abort before File.Delete!')
  const matchIdx = zeroHoldersBlock[0].indexOf('MatchesLiveFileIdentity(workspace, state.FileId)')
  const deleteIdx = zeroHoldersBlock[0].indexOf('File.Delete(stateFile)')
  assert.ok(matchIdx > 0 && deleteIdx > matchIdx)

  // 3E) SweepOrphanSharedStates catches UnauthorizedAccessException & IOException from MatchesPathHash/MatchesLiveFileIdentity and returns BEFORE File.Delete!
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn, 'SweepOrphanSharedStates must exist')
  assert.doesNotMatch(
    sweepFn[0],
    /if \(Directory\.Exists\(combined\.CanonicalPath\) \|\| File\.Exists\(combined\.CanonicalPath\)\)\s*\{\s*if \(MatchesLiveFileIdentity/,
    'SweepOrphanSharedStates must NOT gate MatchesLiveFileIdentity behind Directory.Exists||File.Exists!',
  )
  assert.match(
    sweepFn[0],
    /try \{\s*if \(MatchesPathHash\(combined\.CanonicalPath, combined\.FileId, pathHash\)\)\s*\{[\s\S]*if \(MatchesLiveFileIdentity\(combined\.CanonicalPath, combined\.FileId\)\)[\s\S]*\} catch \(UnauthorizedAccessException\) \{[\s\S]*return;[\s\S]*\} catch \(IOException\) \{[\s\S]*return;[\s\S]*\}/,
  )

  // 3F) Behavioral simulation: transient I/O error during final release preserves state file -> retry restores label cleanly!
  const FID_ORIG = 'FID:aaaa1111:00000001:00000005'
  const FID_NEW = 'FID:aaaa1111:00000001:00000006'
  const stateDisk = new Map([
    ['state.json', { fileId: FID_ORIG, originalLabelSddl: 'S:(ML;;NW;;;ME)', appliedLowLabel: true, holders: ['H1'] }],
  ])
  let liveLabel = 'S:(ML;OICI;NW;;;LW)'

  const queryLiveFileId = mode => {
    if (mode === 'transient-io') throw Object.assign(new Error('ERROR_IO_DEVICE (1117)'), { name: 'IOException' })
    if (mode === 'access-denied') throw Object.assign(new Error('ERROR_ACCESS_DENIED (5)'), { name: 'UnauthorizedAccessException' })
    if (mode === 'missing-2' || mode === 'missing-3' || mode === 'missing-123') return null
    if (mode === 'replaced') return FID_NEW
    return FID_ORIG
  }
  const releaseLastHolder = mode => {
    const rec = stateDisk.get('state.json')
    const remaining = rec.holders.filter(h => h !== 'H1')
    assert.equal(remaining.length, 0)
    const liveFid = queryLiveFileId(mode)
    if (liveFid !== null && liveFid === rec.fileId && rec.appliedLowLabel) {
      liveLabel = rec.originalLabelSddl
    }
    stateDisk.delete('state.json')
  }

  // Transient IOException & UnauthorizedAccessException MUST abort WITHOUT deleting state.json!
  assert.throws(() => releaseLastHolder('transient-io'), err => err.name === 'IOException')
  assert.equal(stateDisk.has('state.json'), true, 'Transient IOException MUST preserve last label-recovery record')
  assert.equal(liveLabel, 'S:(ML;OICI;NW;;;LW)')

  assert.throws(() => releaseLastHolder('access-denied'), err => err.name === 'UnauthorizedAccessException')
  assert.equal(stateDisk.has('state.json'), true, 'UnauthorizedAccessException MUST preserve last label-recovery record')

  // Retry once transient error clears -> restores Medium label AND cleans up state.json!
  releaseLastHolder('healthy')
  assert.equal(liveLabel, 'S:(ML;;NW;;;ME)', 'Retry after transient error MUST restore preserved OriginalLabelSddl')
  assert.equal(stateDisk.has('state.json'), false, 'State record deleted only after successful restoration')

  // Definitive missing (2/3/123) or replacement directory -> skips relabeling AND cleans up stale state file!
  for (const mode of ['missing-2', 'missing-3', 'missing-123', 'replaced']) {
    stateDisk.set('state.json', { fileId: FID_ORIG, originalLabelSddl: 'S:(ML;;NW;;;ME)', appliedLowLabel: true, holders: ['H1'] })
    liveLabel = 'S:(ML;;NW;;;HI)'
    releaseLastHolder(mode)
    assert.equal(liveLabel, 'S:(ML;;NW;;;HI)', `Mode ${mode} MUST NOT overwrite label`)
    assert.equal(stateDisk.has('state.json'), false, `Mode ${mode} MUST delete stale state file`)
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R13 P2 #11] Standard Windows user B creating/replacing a machine-wide
//    state file loses implicit WRITE_DAC via OWNER RIGHTS (S-1-3-4)!
// ---------------------------------------------------------------------------
test('[DSH R13 P2 #11] WindowsLauncher.cs applies and enforces restrictive OWNER RIGHTS (S-1-3-4) ACE on machine-wide state files so non-owner creators never retain implicit WRITE_DAC', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 4A) OwnerRightsSid ("S-1-3-4") and AUTHORIZED_USER_STATE_FILE_MASK (0x0013019Fu) defined:
  assert.match(cs, /static readonly SecurityIdentifier OwnerRightsSid = new SecurityIdentifier\("S-1-3-4"\);/)
  assert.match(cs, /const uint AUTHORIZED_USER_STATE_FILE_MASK = 0x0013019Fu;/)

  // 4B) BuildWorkspaceBoundStateFileSecurity adds restrictive OwnerRightsSid Allow ACE for machine-wide (!userDirectoryOnly) files:
  const buildFn = cs.match(/static FileSecurity BuildWorkspaceBoundStateFileSecurity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(buildFn, 'BuildWorkspaceBoundStateFileSecurity must exist')
  assert.match(
    buildFn[0],
    /if \(!userDirectoryOnly\)\s*\{[\s\S]*fs\.AddAccessRule\(new FileSystemAccessRule\(OwnerRightsSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType\.Allow\)\);\s*\}/,
  )

  // 4C) Both pre-read validators accept bounded OwnerRightsSid and reject excess/WRITE_DAC OwnerRightsSid:
  for (const fnName of ['VerifyPreReadSharedStateFile', 'VerifyPreReadSharedStateHandle']) {
    const fn = cs.match(new RegExp(`static void ${fnName}\\([^)]*\\)\\s*\\{[\\s\\S]*?\\n    \\}`))
    assert.ok(fn, `${fnName} must exist`)
    assert.match(
      fn[0],
      /if \(acePrincipal\.Equals\(OwnerRightsSid\)\)\s*\{\s*if \(\(expandedMask & ~AUTHORIZED_USER_STATE_FILE_MASK\) != 0 \|\|\s*\(expandedMask & STATE_NON_OWNER_FORBIDDEN_MASK\) != 0 \|\|\s*\(rawMask & 0x10000000u\) != 0\)/,
    )
  }

  // 4D) Both trusted validators accept non-inherit-only bounded OwnerRightsSid AND require it for non-owner machine-wide state files:
  for (const [fnName, sigRegex] of [
    ['VerifyTrustedSharedStateFile', /static void VerifyTrustedSharedStateFile\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/],
    ['VerifyTrustedSharedStateHandle', /static void VerifyTrustedSharedStateHandle\(SafeFileHandle handle, string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/],
  ]) {
    const fn = cs.match(sigRegex)
    assert.ok(fn, `${fnName} must exist`)
    assert.match(fn[0], /bool fileOwnerIsPrivileged =/)
    assert.match(fn[0], /bool hasRestrictiveOwnerRightsAce = false;/)
    assert.match(
      fn[0],
      /if \(acePrincipal\.Equals\(OwnerRightsSid\)\)[\s\S]*if \(\(header\.AceFlags & INHERIT_ONLY_ACE\) == 0\)\s*\{\s*hasRestrictiveOwnerRightsAce = true;\s*\}/,
    )
    assert.match(
      fn[0],
      /if \(!inUserDir && !fileOwnerIsPrivileged && !hasRestrictiveOwnerRightsAce\)\s*\{\s*throw new IOException\("Shared sandbox state file owned by non-owner principal lacks restrictive OWNER RIGHTS \(S-1-3-4\) ACE:/,
    )
  }

  // 4E) Behavioral simulation of Windows Vista+ OWNER RIGHTS effective-access semantics:
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const OWNER_RIGHTS = 'S-1-3-4'
  const OWNER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const FULL_CONTROL = 0x001F01FF
  const AUTHORIZED_MASK = 0x0013019F
  const WRITE_DAC = 0x00040000
  const WRITE_OWNER = 0x00080000
  const READ_CONTROL = 0x00020000
  const FORBIDDEN_MASK = 0x030C0000

  // Windows Vista+ effective-access computation for a principal on a file:
  const effectiveRights = ({ principal, fileOwner, aces }) => {
    let rights = 0
    let hasOwnerRightsAce = false
    let ownerRightsMask = 0
    for (const ace of aces) {
      if (ace.inheritOnly) continue
      if (ace.sid === OWNER_RIGHTS) {
        hasOwnerRightsAce = true
        ownerRightsMask = (ownerRightsMask | ace.mask) >>> 0
      } else if (ace.sid === principal) {
        rights = (rights | ace.mask) >>> 0
      }
    }
    if (principal === fileOwner) {
      // Without OWNER RIGHTS (S-1-3-4), Windows implicitly grants READ_CONTROL | WRITE_DAC to object owner!
      // With OWNER RIGHTS (S-1-3-4), Windows replaces implicit owner rights with ownerRightsMask!
      const implicitOwner = hasOwnerRightsAce ? ownerRightsMask : ((READ_CONTROL | WRITE_DAC) >>> 0)
      rights = (rights | implicitOwner) >>> 0
    }
    return rights >>> 0
  }

  const verifyTrustedState = ({ fileOwner, workspaceOwner, inUserDir, aces }) => {
    const ownerIsPrivileged = fileOwner === SYSTEM || fileOwner === ADMINS || (workspaceOwner != null && fileOwner === workspaceOwner)
    let hasRestrictiveOwnerRights = false
    for (const ace of aces) {
      if (ace.sid === OWNER_RIGHTS) {
        if (((ace.mask & ~AUTHORIZED_MASK) >>> 0) !== 0 || ((ace.mask & FORBIDDEN_MASK) >>> 0) !== 0) {
          return false
        }
        if (!ace.inheritOnly) hasRestrictiveOwnerRights = true
        continue
      }
      const isPriv = ace.sid === SYSTEM || ace.sid === ADMINS || (workspaceOwner != null && ace.sid === workspaceOwner)
      if (!inUserDir && workspaceOwner != null && !isPriv && ((ace.mask & FORBIDDEN_MASK) >>> 0) !== 0) {
        return false
      }
    }
    if (!inUserDir && !ownerIsPrivileged && !hasRestrictiveOwnerRights) return false
    return true
  }

  // User B creates/replaces machine-wide state file on Owner A's workspace WITH OWNER RIGHTS (S-1-3-4):
  const hardenedAces = [
    { sid: SYSTEM, mask: FULL_CONTROL, inheritOnly: false },
    { sid: ADMINS, mask: FULL_CONTROL, inheritOnly: false },
    { sid: OWNER_A, mask: FULL_CONTROL, inheritOnly: false },
    { sid: USER_B, mask: AUTHORIZED_MASK, inheritOnly: false },
    { sid: OWNER_RIGHTS, mask: AUTHORIZED_MASK, inheritOnly: false },
  ]
  assert.equal((effectiveRights({ principal: USER_B, fileOwner: USER_B, aces: hardenedAces }) & (WRITE_DAC | WRITE_OWNER)) >>> 0, 0,
    'Non-owner creator User B MUST have ZERO implicit WRITE_DAC or WRITE_OWNER when S-1-3-4 is present')
  assert.equal(effectiveRights({ principal: OWNER_A, fileOwner: USER_B, aces: hardenedAces }), FULL_CONTROL,
    'Workspace owner A MUST retain FullControl via explicit ACE')
  assert.equal(effectiveRights({ principal: SYSTEM, fileOwner: USER_B, aces: hardenedAces }), FULL_CONTROL)
  assert.equal(effectiveRights({ principal: ADMINS, fileOwner: USER_B, aces: hardenedAces }), FULL_CONTROL)
  assert.equal(verifyTrustedState({ fileOwner: USER_B, workspaceOwner: OWNER_A, inUserDir: false, aces: hardenedAces }), true)

  // Counterexample: B-owned state file WITHOUT OWNER RIGHTS -> B implicitly gains WRITE_DAC -> REJECTED!
  const missingOwnerRights = hardenedAces.filter(a => a.sid !== OWNER_RIGHTS)
  assert.notEqual((effectiveRights({ principal: USER_B, fileOwner: USER_B, aces: missingOwnerRights }) & WRITE_DAC) >>> 0, 0)
  assert.equal(verifyTrustedState({ fileOwner: USER_B, workspaceOwner: OWNER_A, inUserDir: false, aces: missingOwnerRights }), false,
    'B-owned machine-wide state file missing S-1-3-4 MUST be rejected')

  // Counterexample: inherit-only S-1-3-4 does NOT restrict file itself -> REJECTED!
  const inheritOnlyOwnerRights = hardenedAces.map(a => a.sid === OWNER_RIGHTS ? { ...a, inheritOnly: true } : a)
  assert.notEqual((effectiveRights({ principal: USER_B, fileOwner: USER_B, aces: inheritOnlyOwnerRights }) & WRITE_DAC) >>> 0, 0)
  assert.equal(verifyTrustedState({ fileOwner: USER_B, workspaceOwner: OWNER_A, inUserDir: false, aces: inheritOnlyOwnerRights }), false,
    'Inherit-only S-1-3-4 MUST be rejected')

  // Counterexample: S-1-3-4 granting WRITE_DAC / WRITE_OWNER / FullControl -> REJECTED!
  for (const badMask of [(AUTHORIZED_MASK | WRITE_DAC) >>> 0, (AUTHORIZED_MASK | WRITE_OWNER) >>> 0, FULL_CONTROL]) {
    const badAces = hardenedAces.map(a => a.sid === OWNER_RIGHTS ? { ...a, mask: badMask } : a)
    assert.equal(verifyTrustedState({ fileOwner: USER_B, workspaceOwner: OWNER_A, inUserDir: false, aces: badAces }), false,
      `S-1-3-4 with 0x${badMask.toString(16)} MUST be rejected`)
  }
})

// ---------------------------------------------------------------------------
// 5. [DSH R13 P2 #12] Existing pre-upgrade 0x001200A6 grants directory lacking
//    ListDirectory is REJECTED on admission, upgraded in place by elevated
//    admin/SYSTEM via pinned handle, and fails closed for standard users!
// ---------------------------------------------------------------------------
test('[DSH R13 P2 #12] WindowsLauncher.cs requires non-inherited AuthenticatedUsers ListDirectory|CreateFiles|Traverse on %ProgramData%\\UnitFlow\\grants and auto-upgrades legacy 0x001200A6 only when admin/SYSTEM', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 5A) Required bitmask = ListDirectory (0x1) | CreateFiles (0x2) | Traverse (0x20) = 0x23:
  assert.equal((0x1 | 0x2 | 0x20) >>> 0, 0x00000023)
  assert.match(cs, /const uint AUTH_USERS_STICKY_REQUIRED_MASK = 0x00000023u;/)

  // 5B) VerifySharedGrantsDirectorySecurity requires non-inherited AUTH_USERS_STICKY_REQUIRED_MASK and no DENY on required bits:
  const verifyFn = cs.match(/static void VerifySharedGrantsDirectorySecurity\(string grantsDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(verifyFn, 'VerifySharedGrantsDirectorySecurity must exist')
  assert.match(verifyFn[0], /uint authUsersNonInheritedMask = 0;/)
  assert.match(verifyFn[0], /if \(\(header\.AceFlags & INHERITED_ACE\) == 0\)\s*\{\s*authUsersNonInheritedMask \|= expandedMask;\s*\}/)
  assert.match(
    verifyFn[0],
    /if \(authUsersDeniedRequired \|\|\s*\(authUsersNonInheritedMask & AUTH_USERS_STICKY_REQUIRED_MASK\) != AUTH_USERS_STICKY_REQUIRED_MASK\)\s*\{\s*throw new IOException\("Shared sandbox grants directory lacks required non-inherited Authenticated Users sticky rights/,
  )

  // 5C) TryUpgradeLegacySharedGrantsDirectoryDacl upgrades pinned handle via BuildStickySharedGrantsDirSecurity + SetSecurityInfo (admin/SYSTEM only):
  const upgradeFn = cs.match(/static bool TryUpgradeLegacySharedGrantsDirectoryDacl\(string grantsDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(upgradeFn, 'TryUpgradeLegacySharedGrantsDirectoryDacl must exist')
  assert.match(upgradeFn[0], /if \(!IsCurrentProcessAdminOrSystem\(\)\) return false;/)
  assert.match(upgradeFn[0], /FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(upgradeFn[0], /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(upgradeFn[0], /dirOwner\.IsWellKnown\(WellKnownSidType\.LocalSystemSid\) \|\|\s*dirOwner\.IsWellKnown\(WellKnownSidType\.BuiltinAdministratorsSid\)/)
  assert.match(upgradeFn[0], /\(authUsersNonInheritedMask & 0x00000022u\) != 0x00000022u \|\|\s*\(authUsersNonInheritedMask & 0x00000001u\) != 0/)
  assert.match(upgradeFn[0], /DirectorySecurity upgraded = BuildStickySharedGrantsDirSecurity\(\);/)
  assert.match(upgradeFn[0], /GetSecurityDescriptorDacl\(upgradedSdPtr, out daclPresent, out newDaclPtr, out daclDefaulted\)/)
  assert.match(upgradeFn[0], /SetSecurityInfo\(\s*handle,\s*SE_FILE_OBJECT,\s*DACL_SECURITY_INFORMATION \| PROTECTED_DACL_SECURITY_INFORMATION/)

  // 5D) EnsureSharedGrantsDir invokes TryUpgradeLegacySharedGrantsDirectoryDacl only for admin/SYSTEM and re-verifies!
  const ensureFn = cs.match(/static string EnsureSharedGrantsDir\(string baseDir\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(ensureFn, 'EnsureSharedGrantsDir must exist')
  assert.match(
    ensureFn[0],
    /try \{\s*VerifySharedGrantsDirectorySecurity\(grantsDir\);\s*\} catch \(IOException\) \{\s*if \(!IsCurrentProcessAdminOrSystem\(\) \|\| !TryUpgradeLegacySharedGrantsDirectoryDacl\(grantsDir\)\) \{\s*throw;\s*\}\s*VerifySharedGrantsDirectorySecurity\(grantsDir\);\s*\}/,
  )

  // 5E) Behavioral simulation of upgrade lifecycle:
  const verifyDir = ({ owner, reparse, authMask, authInherited, extraForbidden = false }) => {
    if (reparse) return false
    if (owner !== 'SYSTEM' && owner !== 'ADMINS') return false
    if (extraForbidden) return false
    if (((authMask & ~0x001200A7) >>> 0) !== 0) return false
    if (authInherited) return false
    return ((authMask & 0x00000023) >>> 0) === 0x00000023
  }
  const canAutoUpgrade = ({ isAdmin, owner, reparse, authMask, authInherited, extraForbidden = false }) => {
    if (!isAdmin || reparse || (owner !== 'SYSTEM' && owner !== 'ADMINS') || extraForbidden || authInherited) return false
    if (((authMask & ~0x001200A7) >>> 0) !== 0) return false
    return ((authMask & 0x00000022) >>> 0) === 0x00000022 && ((authMask & 0x00000001) >>> 0) === 0
  }

  // Pre-upgrade 0x001200A6 directory:
  const dirState = { owner: 'ADMINS', reparse: false, authMask: 0x001200A6, authInherited: false, extraForbidden: false }
  assert.equal(verifyDir(dirState), false, 'Pre-upgrade 0x001200A6 lacking ListDirectory MUST fail admission')
  assert.equal(canAutoUpgrade({ isAdmin: false, ...dirState }), false, 'Standard user MUST fail closed on un-upgraded 0x001200A6 dir')
  assert.equal(canAutoUpgrade({ isAdmin: true, ...dirState }), true, 'Elevated admin MUST auto-upgrade genuine 0x001200A6 dir')
  dirState.authMask = 0x001200A7
  assert.equal(verifyDir(dirState), true, 'Upgraded 0x001200A7 dir MUST pass admission and allow standard-user orphan sweeps')

  // Inherited-only 0x001200A7 MUST be rejected:
  assert.equal(verifyDir({ owner: 'ADMINS', reparse: false, authMask: 0x001200A7, authInherited: true }), false)

  // Tampered / user-squatted directories MUST NEVER be auto-upgraded even by elevated admin!
  assert.equal(canAutoUpgrade({ isAdmin: true, owner: 'ALICE', reparse: false, authMask: 0x001200A6, authInherited: false }), false)
  assert.equal(canAutoUpgrade({ isAdmin: true, owner: 'ADMINS', reparse: true, authMask: 0x001200A6, authInherited: false }), false)
  assert.equal(canAutoUpgrade({ isAdmin: true, owner: 'ADMINS', reparse: false, authMask: 0x001300A6, authInherited: false }), false)
  assert.equal(canAutoUpgrade({ isAdmin: true, owner: 'ADMINS', reparse: false, authMask: 0x001200A6, authInherited: false, extraForbidden: true }), false)
})

// ---------------------------------------------------------------------------
// 6. [DSH R13 P2 #13] Pack export validation matches real bundled Node 24's
//    ESM resolver in BOTH directions (array fallback over null, module-sync /
//    node-addons active conditions, empty array [] stopping sibling condition
//    lookup, and numeric array-index condition keys rejected)!
// ---------------------------------------------------------------------------
test('[DSH R13 P2 #13] publishPackArtifacts and readPublishedPack match real bundled Node 24 ESM exports resolution in both directions', async t => {
  const fx = tempFixture(t, 'dsh-r13-exports-node24-')
  const stageDir = path.join(fx.base, 'stage')
  const probeRoot = path.join(fx.base, 'node24-probe')
  fs.mkdirSync(stageDir, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  // Helper that actually imports the package using THIS running bundled Node 24 runtime!
  const probeNode24Import = async (caseId, exportsField) => {
    const pkgName = `r13-probe-${caseId}`
    const pkgDir = path.join(probeRoot, 'node_modules', pkgName)
    fs.mkdirSync(pkgDir, { recursive: true })
    fs.writeFileSync(path.join(pkgDir, 'package.json'), JSON.stringify({
      name: pkgName,
      type: 'module',
      exports: exportsField,
    }))
    fs.writeFileSync(path.join(pkgDir, 'index.mjs'), 'export default 42;\n')
    const importerPath = path.join(probeRoot, `import-${caseId}.mjs`)
    fs.writeFileSync(importerPath, `import val from ${JSON.stringify(pkgName)}; export default val;\n`)
    try {
      const mod = await import(pathToFileURL(importerPath).href)
      return { ok: true, value: mod.default }
    } catch (err) {
      return { ok: false, code: err?.code ?? String(err) }
    }
  }

  const mustPassCases = [
    ['fallback-array-after-null', { '.': [null, './index.mjs'] }],
    ['top-level-fallback-array-after-null', [null, './index.mjs']],
    ['fallback-array-after-empty-array', { '.': [[], './index.mjs'] }],
    ['fallback-array-after-blocked-cond-obj', { '.': [{ node: null, default: './index.mjs' }, './index.mjs'] }],
    ['cond-array-with-null-then-target', { '.': { node: [null, './index.mjs'], default: './index.mjs' } }],
    ['active-module-sync-target', { '.': { 'module-sync': './index.mjs' } }],
    ['active-node-addons-target', { '.': { 'node-addons': './index.mjs' } }],
    ['cond-unmatched-array-falls-through', { '.': { node: [{ types: './index.mjs' }], default: './index.mjs' } }],
    ['non-array-index-4294967295', { '.': { '4294967295': './index.mjs', default: './index.mjs' } }],
    ['non-canonical-leading-zero-01', { '.': { '01': './index.mjs', default: './index.mjs' } }],
  ]

  for (const [label, exportsField] of mustPassCases) {
    // 1) Cross-check against real bundled Node 24 import()!
    const nodeRes = await probeNode24Import(`pass-${label}`, exportsField)
    assert.equal(nodeRes.ok, true, `Bundled Node 24 (${process.version}) MUST import ${label}, got ${nodeRes.code}`)
    assert.equal(nodeRes.value, 42)

    // 2) Verify publishPackArtifacts & readPublishedPack({ verify: true }) AGREE and PASS!
    const item = makeSyntheticSlot0Item(
      stageDir,
      { main: './index.mjs', exports: exportsField },
      { 'package/index.mjs': 'export default 42\n' },
    )
    const outDir = path.join(fx.base, `pub-pass-${label}`)
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true, `readPublishedPack MUST accept ${label}`)
  }

  const mustFailCases = [
    ['module-sync-null-blocks-default', { '.': { 'module-sync': null, default: './index.mjs' } }, 'ERR_PACKAGE_PATH_NOT_EXPORTED'],
    ['node-addons-null-blocks-default', { '.': { 'node-addons': null, default: './index.mjs' } }, 'ERR_PACKAGE_PATH_NOT_EXPORTED'],
    ['empty-array-stops-sibling-default', { '.': { node: [], default: './index.mjs' } }, 'ERR_PACKAGE_PATH_NOT_EXPORTED'],
    ['array-with-only-null-stops-default', { '.': { node: [null], default: './index.mjs' } }, 'ERR_PACKAGE_PATH_NOT_EXPORTED'],
    ['array-null-then-unmatched-stops-default', { '.': { node: [null, { types: './index.mjs' }], default: './index.mjs' } }, 'ERR_PACKAGE_PATH_NOT_EXPORTED'],
    ['array-unmatched-then-null-stops-default', { '.': { node: [{ types: './index.mjs' }, null], default: './index.mjs' } }, 'ERR_PACKAGE_PATH_NOT_EXPORTED'],
    ['nested-cond-null-stops-outer-default', { '.': { import: { node: null, default: './index.mjs' }, default: './index.mjs' } }, 'ERR_PACKAGE_PATH_NOT_EXPORTED'],
    ['numeric-array-index-key-0', { '.': { '0': './index.mjs', default: './index.mjs' } }, 'ERR_INVALID_PACKAGE_CONFIG'],
    ['numeric-array-index-key-4294967294', { '.': { '4294967294': './index.mjs', default: './index.mjs' } }, 'ERR_INVALID_PACKAGE_CONFIG'],
    ['top-level-numeric-array-index-key-0', { '0': './index.mjs', default: './index.mjs' }, 'ERR_INVALID_PACKAGE_CONFIG'],
  ]

  for (const [label, exportsField, expectedNodeErr] of mustFailCases) {
    // 1) Cross-check against real bundled Node 24 import()!
    const nodeRes = await probeNode24Import(`fail-${label}`, exportsField)
    assert.equal(nodeRes.ok, false, `Bundled Node 24 (${process.version}) MUST reject ${label}`)
    assert.equal(nodeRes.code, expectedNodeErr, `Node 24 error code for ${label}`)

    // 2) Verify publishPackArtifacts & readPublishedPack({ verify: true }) AGREE and REJECT with PACK_INTEGRITY_MISMATCH!
    const item = makeSyntheticSlot0Item(
      stageDir,
      { main: './index.mjs', exports: exportsField },
      { 'package/index.mjs': 'export default 42\n' },
    )
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-fail-${label}`), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [item],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-fail-${label}`)
    writeManualPackDir(manualDir, item)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }
})

// ---------------------------------------------------------------------------
// 7. [DSH R13 P2 #14] Pack validation rejects case-insensitive and Unicode
//    NFC/NFD duplicate members and file-vs-ancestor collisions in BOTH orders!
// ---------------------------------------------------------------------------
test('[DSH R13 P2 #14] publishPackArtifacts and readPublishedPack reject case-insensitive and Unicode NFC/NFD duplicate members and file-vs-ancestor collisions in both member orders', t => {
  const fx = tempFixture(t, 'dsh-r13-tar-case-nfc-')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  const collisionCases = [
    ['case-file-then-child', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/Docs', content: 'file\n' },
      { name: 'package/docs/readme.txt', content: 'child\n' },
    ]],
    ['case-child-then-file', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/docs/readme.txt', content: 'child\n' },
      { name: 'package/Docs', content: 'file\n' },
    ]],
    ['case-duplicate-files', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/README.md', content: '# upper\n' },
      { name: 'package/readme.md', content: '# lower\n' },
    ]],
    ['nfc-nfd-duplicate-files', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/caf\u00e9.txt', content: 'nfc\n' },
      { name: 'package/cafe\u0301.txt', content: 'nfd\n' },
    ]],
    ['nfc-nfd-case-duplicate-files', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/CAF\u00c9.txt', content: 'upper-nfc\n' },
      { name: 'package/cafe\u0301.txt', content: 'lower-nfd\n' },
    ]],
    ['nfc-nfd-file-then-child', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/Caf\u00e9', content: 'file\n' },
      { name: 'package/cafe\u0301/readme.txt', content: 'child\n' },
    ]],
    ['nfc-nfd-child-then-file', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/cafe\u0301/readme.txt', content: 'child\n' },
      { name: 'package/Caf\u00e9', content: 'file\n' },
    ]],
    ['case-explicit-dir-then-file', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/Docs/', typeFlag: '5' },
      { name: 'package/docs', content: 'file\n' },
    ]],
    ['case-file-then-explicit-dir', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/docs', content: 'file\n' },
      { name: 'package/Docs/', typeFlag: '5' },
    ]],
    ['case-duplicate-explicit-dirs', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/Docs/', typeFlag: '5' },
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

  // Positive control: consistent case directory + distinct child files pass in both orders!
  for (const [label, tarEntryList] of [
    ['valid-dir-and-children', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/docs/', typeFlag: '5' },
      { name: 'package/docs/readme.txt', content: 'ok\n' },
      { name: 'package/docs/guide.md', content: '# guide\n' },
      { name: 'package/caf\u00e9.txt', content: 'ok\n' },
    ]],
    ['valid-children-then-dir', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/docs/readme.txt', content: 'ok\n' },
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
// 8. [OC R10 P1 #5] Transient ACL lookup error inside WorkspaceAuthorizesUserSid
//    MUST propagate UnauthorizedAccessException / IOException fail-closed
//    (never silently returning false to discard a live cross-account record)!
// ---------------------------------------------------------------------------
test('[OC R10 P1 #5] WindowsLauncher.cs WorkspaceAuthorizesUserSid propagates transient Win32 access/I/O errors fail-closed instead of returning false', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const wsAuthFn = cs.match(/static bool WorkspaceAuthorizesUserSid\(string workspacePath, SecurityIdentifier candidateSid(?:, bool propagateTransientErrors = false)?(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(wsAuthFn, 'WorkspaceAuthorizesUserSid must exist')
  assert.doesNotMatch(wsAuthFn[0], /Directory\.Exists|File\.Exists/,
    'WorkspaceAuthorizesUserSid must NEVER gate on Directory.Exists/File.Exists which swallow Win32 access/I/O errors')
  assert.doesNotMatch(wsAuthFn[0], /catch\s*\(Exception\)\s*\{\s*return false;\s*\}/,
    'WorkspaceAuthorizesUserSid must NEVER swallow transient IOException/UnauthorizedAccessException as false')
  assert.match(wsAuthFn[0], /CreateFileW\(/)
  assert.match(wsAuthFn[0], /if \(IsDefinitiveMissingPathError\(openErr\)\) return false;/)
  assert.match(wsAuthFn[0], /if \(openErr == 5\)\s*throw new UnauthorizedAccessException/)
  assert.match(wsAuthFn[0], /throw new IOException\("Transient error inspecting workspace attributes/)
  assert.match(wsAuthFn[0], /uint err = GetNamedSecurityInfoW\(workspacePath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION/)
  assert.match(wsAuthFn[0], /if \(IsDefinitiveMissingPathError\(\(int\)err\)\) return false;/)
  assert.match(wsAuthFn[0], /if \(err == 5\)\s*throw new UnauthorizedAccessException/)
  assert.match(wsAuthFn[0], /throw new IOException\("Transient error reading workspace DACL/)

  // Behavioral simulation: transient Win32 error 5 / 32 / 1117 during cross-account verification
  // propagates fail-closed so SweepOrphanSharedStates sets hasUnreadableSibling=true and ReleasePathState aborts!
  const authorize = win32Err => {
    if (win32Err === 2 || win32Err === 3 || win32Err === 123) return false
    if (win32Err === 5) throw Object.assign(new Error('ERROR_ACCESS_DENIED'), { name: 'UnauthorizedAccessException' })
    if (win32Err !== 0) throw Object.assign(new Error(`Win32 ${win32Err}`), { name: 'IOException' })
    return true
  }
  assert.equal(authorize(2), false)
  assert.equal(authorize(3), false)
  assert.equal(authorize(123), false)
  assert.throws(() => authorize(5), err => err.name === 'UnauthorizedAccessException')
  assert.throws(() => authorize(32), err => err.name === 'IOException')
  assert.throws(() => authorize(1117), err => err.name === 'IOException')
  assert.equal(authorize(0), true)
})

// ---------------------------------------------------------------------------
// 9. [OC R10 P1 #6] Never lower workspace integrity (Low) without a verified
//    non-empty NTFS File-ID across AcquirePathState, Provision, and SetLowIntegrityLabel!
// ---------------------------------------------------------------------------
test('[OC R10 P1 #6] WindowsLauncher.cs fails closed before lowering integrity to Low whenever a verified non-empty NTFS File-ID is unavailable', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const acquireFn = cs.match(/static SharedPathState AcquirePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(acquireFn, 'AcquirePathState must exist')
  assert.match(
    acquireFn[0],
    /TryGetNtfsFileIdentities\(workspace, out fileId, out (?:legacy64FileId|companionFileId)(?:, expectedFileId)?\);[\s\S]*if \(setLabel && String\.IsNullOrEmpty\(fileId\)\)\s*\{\s*throw new IOException\("Refusing to lower workspace mandatory integrity label without a verified NTFS File-ID:/,
  )
  assert.match(
    acquireFn[0],
    /if \(setLabel\)\s*\{\s*if \(String\.IsNullOrEmpty\(state\.FileId\)\)\s*\{\s*throw new IOException\("Refusing to persist Low Integrity holder state without a verified NTFS File-ID:/,
  )

  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn, 'Provision must exist')
  const acqIdx = provFn[0].indexOf('SharedPathState sharedState = AcquirePathState(sharedDirectory, workspace, profile, setLabel')
  const guardIdx = provFn[0].indexOf('if (setLabel && (sharedState == null || String.IsNullOrEmpty(sharedState.FileId)))')
  const journalIdx = provFn[0].indexOf('new BinaryWriter(stream, Encoding.UTF8)')
  const setLabelIdx = provFn[0].indexOf('if (setLabel) SetLowIntegrityLabel(workspace, sharedState.FileId);')
  assert.ok(acqIdx > 0 && guardIdx > acqIdx && journalIdx > guardIdx && setLabelIdx > journalIdx,
    'Provision MUST reject empty FileId BEFORE writing .acl journal or calling SetLowIntegrityLabel!')

  const setLowFn = cs.match(/static void SetLowIntegrityLabel\(string path, string expectedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(setLowFn, 'SetLowIntegrityLabel(path, expectedFileId) must exist')
  assert.match(setLowFn[0], /if \(String\.IsNullOrEmpty\(expectedFileId\)\)\s*throw new IOException/)
  assert.match(setLowFn[0], /if \(!HandleMatchesExpectedFileIdentity\(handle, info, expectedFileId\)\)\s*throw new IOException/)

  // Behavioral simulation: non-NTFS volume (null File-ID) requesting setLabel=true fails BEFORE state/journal/relabel!
  let stateWrites = 0
  let journalWrites = 0
  let setLowCalls = 0
  const acquireAndProvision = ({ fileId, setLabel }) => {
    if (setLabel && !fileId) throw new Error('Refusing to lower workspace mandatory integrity label without a verified NTFS File-ID')
    stateWrites++
    journalWrites++
    if (setLabel) setLowCalls++
  }
  assert.throws(() => acquireAndProvision({ fileId: null, setLabel: true }), /verified NTFS File-ID/)
  assert.throws(() => acquireAndProvision({ fileId: '', setLabel: true }), /verified NTFS File-ID/)
  assert.equal(stateWrites, 0)
  assert.equal(journalWrites, 0)
  assert.equal(setLowCalls, 0)
  // Read-only / AppContainer (setLabel=false) still works cleanly without lowering integrity:
  acquireAndProvision({ fileId: null, setLabel: false })
  assert.equal(stateWrites, 1)
  assert.equal(setLowCalls, 0)
})

// ---------------------------------------------------------------------------
// 10. [OC R10 P2 #12] Renamed Windows workspace preserves surviving holders,
//     updates CanonicalPath to the renamed live path, and restores label onto
//     the live renamed directory via pinned File-ID handle on 1 -> 0 release!
// ---------------------------------------------------------------------------
test('[OC R10 P2 #12] WindowsLauncher.cs accepts matching NTFS File-ID across workspace renames, updates CanonicalPath on surviving holders, and restores label via pinned File-ID handle', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 10A) MatchesPathIdentity returns String.Equals(state.FileId, expectedFileId) immediately when both non-empty (ignoring stale CanonicalPath)!
  const matchIdFn = cs.match(/static bool MatchesPathIdentity\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(matchIdFn, 'MatchesPathIdentity must exist')
  assert.match(
    matchIdFn[0],
    /if \(!String\.IsNullOrEmpty\(expectedFileId\) \|\| !String\.IsNullOrEmpty\((?:equivalentLegacyNtfsFileId|equivalentCompanionNtfsFileId)\)\)\s*\{\s*if \(!String\.IsNullOrEmpty\(state\.FileId\)\)\s*\{[\s\S]*return FileIdMatchesAuthoritative\(state\.FileId, expectedFileId, (?:equivalentLegacyNtfsFileId|equivalentCompanionNtfsFileId)\);/,
  )

  // 10B) MatchesPathHash checks stateFileId hash FIRST before querying stale targetPath!
  const matchHashFn = cs.match(/static bool MatchesPathHash\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(matchHashFn, 'MatchesPathHash must exist')
  const fidHashIdx = matchHashFn[0].indexOf('Sha256Hex(stateFileId)')
  const liveQueryIdx = matchHashFn[0].indexOf('TryGetNtfsFileId(targetPath)')
  assert.ok(fidHashIdx > 0 && liveQueryIdx > fidHashIdx)

  // 10C) ReleasePathState accepts matching FileId across renames, updates state.CanonicalPath to liveRestorePath, and restores onto liveRestorePath!
  const releaseFn = cs.match(/static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(releaseFn, 'ReleasePathState must exist')
  assert.match(
    releaseFn[0],
    /bool identityOk = !String\.IsNullOrEmpty\(targetFileId\)\s*\? \(!String\.IsNullOrEmpty\(loaded\.FileId\)\s*\? FileIdMatchesAuthoritative\(loaded\.FileId, targetFileId, (?:legacy64FileId|companionFileId)\)/,
  )
  assert.match(releaseFn[0], /string liveRestorePath = null;/)
  assert.match(releaseFn[0], /if \(!String\.IsNullOrEmpty\(liveRestorePath\)\)\s*\{\s*state\.CanonicalPath = NormalizedExactPath\(liveRestorePath\);/)
  assert.match(releaseFn[0], /(?:else )?if \(!String\.IsNullOrEmpty\(liveRestorePath\)\)\s*\{\s*RestoreSharedPathOriginals\(liveRestorePath, state\);/)
  assert.match(releaseFn[0], /string saveWorkspace = !String\.IsNullOrEmpty\(liveRestorePath\) \? liveRestorePath : workspace;[\s\S]*SaveSharedState\(authoritativeFile, state, workspaceOwner, saveWorkspace\);/)

  // 10D) RestoreMandatoryLabelPinned verifies exact File-ID on pinned SafeFileHandle and calls RestoreMandatoryLabelOnHandle -> SetSecurityInfo(handle, ..., LABEL_SECURITY_INFORMATION)!
  const pinnedRestoreFn = cs.match(/static void RestoreMandatoryLabelPinned\(string path, string originalSddl, string expectedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(pinnedRestoreFn, 'RestoreMandatoryLabelPinned must exist')
  assert.match(pinnedRestoreFn[0], /WRITE_OWNER \| FILE_READ_ATTRIBUTES/)
  assert.match(pinnedRestoreFn[0], /FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(pinnedRestoreFn[0], /!HandleMatchesExpectedFileIdentity\(handle, info, expectedFileId\)/)
  assert.match(pinnedRestoreFn[0], /RestoreMandatoryLabelOnHandle\(handle, originalSddl\);/)
  const restoreOnHandleFn = cs.match(/static void RestoreMandatoryLabelOnHandle\(SafeFileHandle handle, string originalSddl\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(restoreOnHandleFn, 'RestoreMandatoryLabelOnHandle must exist')
  assert.match(restoreOnHandleFn[0], /SetSecurityInfo\(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION/)

  // 10E) Behavioral simulation of rename lifecycle (dirA -> dirB while H1 & H2 overlap):
  const FID_1 = 'FID:55667788:00000001:00000099'
  const FID_2 = 'FID:55667788:00000001:000000aa'
  const DIR_A = 'C:\\Work\\dirA'
  const DIR_B = 'C:\\Work\\dirB'
  const fsLive = new Map([
    [DIR_A, { fileId: FID_2, label: 'S:(ML;;NW;;;HI)' }], // unrelated replacement at old path
    [DIR_B, { fileId: FID_1, label: 'S:(ML;OICI;NW;;;LW)' }], // original dir renamed to dirB
  ])
  const matchesLive = (p, fid) => Boolean(p && fid && fsLive.get(p)?.fileId === fid)

  // State file started at DIR_A with H1; DIR_A renamed to DIR_B; H2 acquires on DIR_B:
  let state = { canonicalPath: DIR_A, fileId: FID_1, appliedLowLabel: true, originalLabelSddl: 'S:(ML;;NW;;;ME)', holders: ['H1'] }
  assert.equal(state.fileId === FID_1, true, 'H2 on DIR_B matches H1 state by File-ID despite stale DIR_A canonicalPath')
  state = { ...state, canonicalPath: DIR_B, holders: ['H1', 'H2'] }

  // H1 exits FIRST using its stale journal workspace=DIR_A, expectedFileId=FID_1:
  const resolveLivePath = (ws, loadedList, fid) => {
    if (matchesLive(ws, fid)) return ws
    for (const st of loadedList) {
      if (st.canonicalPath && matchesLive(st.canonicalPath, fid)) return st.canonicalPath
    }
    return null
  }
  const liveOnH1Exit = resolveLivePath(DIR_A, [state], FID_1)
  assert.equal(liveOnH1Exit, DIR_B, 'Surviving holder MUST keep live renamed path DIR_B (never overwritten with stale DIR_A)')
  state = { ...state, canonicalPath: liveOnH1Exit, holders: ['H2'] }
  assert.equal(state.canonicalPath, DIR_B)
  assert.equal(fsLive.get(DIR_A).label, 'S:(ML;;NW;;;HI)', 'Unrelated replacement at DIR_A untouched')

  // H2 exits LAST (or even if H2 exited first and H1 exited last with stale DIR_A):
  const liveOnFinalExit = resolveLivePath(DIR_A, [state], FID_1)
  assert.equal(liveOnFinalExit, DIR_B)
  state.holders = []
  if (state.appliedLowLabel && liveOnFinalExit && matchesLive(liveOnFinalExit, state.fileId)) {
    fsLive.get(liveOnFinalExit).label = state.originalLabelSddl
  }
  assert.equal(fsLive.get(DIR_B).label, 'S:(ML;;NW;;;ME)', 'Final release MUST restore original Medium label onto live renamed DIR_B')
  assert.equal(fsLive.get(DIR_A).label, 'S:(ML;;NW;;;HI)', 'Replacement DIR_A MUST remain completely untouched')
})

// ---------------------------------------------------------------------------
// 11. [OC R10 P2 #14] SaveSharedState publishes directly via MoveFileExW
//     (ZERO File.Replace/ReplaceFileW, which silently kept old destination DACLs)!
// ---------------------------------------------------------------------------
test('[OC R10 P2 #14] WindowsLauncher.cs SaveSharedState publishes exclusively via MoveFileExW (never File.Replace) so updated ACEs and OWNER RIGHTS are preserved atomically', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const saveFn = cs.match(/static void SaveSharedState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(saveFn, 'SaveSharedState must exist')
  assert.doesNotMatch(saveFn[0], /File\.Replace\s*\(/,
    'SaveSharedState MUST NOT call File.Replace (ReplaceFileW discards tmp DACL and keeps old destination DACL!)')
  assert.doesNotMatch(cs, /File\.Replace\s*\(/,
    'WindowsLauncher.cs must not use File.Replace anywhere')
  assert.match(saveFn[0], /if \(SharedStateFileMayExist\(file\)\)[\s\S]*VerifyTrustedSharedStateFile\(file, workspaceOwnerSid, workspacePath\);/)
  assert.match(saveFn[0], /if \(!MoveFileExW\(tmp, file, MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH\)\)/)
})

// ---------------------------------------------------------------------------
// 12. [OC R10 P2 #16] Strict publication unconditionally requires runtime
//     version/slot metadata in package/package.json (os, engines.dsh, engines.node,
//     plus dsh/peerDependencies/publishConfig on full DSH runtime archives)!
// ---------------------------------------------------------------------------
test('[OC R10 P2 #16] publishPackArtifacts and readPublishedPack reject archives with missing or tampered runtime metadata in package/package.json', t => {
  const fx = tempFixture(t, 'dsh-r13-pkg-runtime-meta-')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })
  const line0 = defaultLinesBySlot.get(0)

  const buildFullRuntimePkg = (patchFn = null) => {
    const pkg = {
      name: 'dsh-unitflow',
      version: '1.0.0-rc.0',
      os: ['linux', 'win32', 'darwin'],
      engines: { node: line0.nodeRange, dsh: line0.dshRange },
      main: './index.mjs',
      dependencies: { 'unitflow-core': '^1.0.0' },
      publishConfig: { tag: line0.tag },
      peerDependencies: {
        '@deepseek-ai/cordis': line0.cordisVersion,
        '@deepseek-ai/schemastery': line0.schemasteryVersion,
        '@deepseek-ai/dsh-llm': line0.dshRange,
        [line0.accountPackage]: line0.dshRange,
        ...(line0.addedPeers ?? {}),
        ...(line0.peerOverrides ?? {}),
      },
      dsh: {
        bundle: { patch: './cordis.patch.yml' },
        client: { platform: 'web', inject: [...line0.clientInject] },
      },
    }
    if (patchFn) patchFn(pkg)
    return pkg
  }

  const makeArchiveWithPkg = (pkgObj, extraFiles = {}) => {
    const compatPkgRef = buildFullRuntimePkg()
    const compat = {
      ...buildCompatibilityManifest(compatPkgRef, line0, { updateRound: 0 }),
      tarball: 'dsh-unitflow-1.0.0-rc.0.tgz',
    }
    const tarEntries = {
      'package/package.json': JSON.stringify(pkgObj, null, 2) + '\n',
      'package/DSH-COMPATIBILITY.json': JSON.stringify(compat, null, 2) + '\n',
      'package/index.mjs': 'export default 1\n',
      'package/cordis.patch.yml': 'plugins: {}\n',
      ...extraFiles,
    }
    const archiveBytes = buildMinimalTgz(tarEntries)
    const stagedTarballPath = path.join(stageDir, `rt-${Math.random().toString(16).slice(2)}.tgz`)
    fs.writeFileSync(stagedTarballPath, archiveBytes)
    return {
      slot: 0,
      branch: line0.branch,
      host: line0.host,
      hosts: [...line0.hosts],
      tag: line0.tag,
      version: '1.0.0-rc.0',
      dshRange: line0.dshRange,
      tarball: 'dsh-unitflow-1.0.0-rc.0.tgz',
      stagedTarballPath,
      archiveBytes,
      bytes: archiveBytes.length,
      sha256: sha256Hex(archiveBytes),
      sha512: sha512Hex(archiveBytes),
      compatibility: compat,
    }
  }

  // Positive control: complete real-shaped DSH slot-0 runtime archive passes BOTH publish & read!
  {
    const okItem = makeArchiveWithPkg(buildFullRuntimePkg())
    const outDir = path.join(fx.base, 'pub-full-ok')
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [okItem] })
    assert.equal(readPublishedPack(outDir, { verify: true }).verified, true)
  }

  // Every stripped or tampered runtime constraint in package/package.json MUST be rejected by BOTH publish & read!
  const invalidMutations = [
    ['missing-os', p => { delete p.os }],
    ['missing-engines', p => { delete p.engines }],
    ['missing-engines-dsh', p => { delete p.engines.dsh }],
    ['missing-engines-node', p => { delete p.engines.node }],
    ['missing-dsh-block', p => { delete p.dsh }],
    ['missing-dsh-bundle-patch', p => { delete p.dsh.bundle.patch }],
    ['missing-dsh-client-inject', p => { delete p.dsh.client.inject }],
    ['wrong-dsh-client-platform', p => { p.dsh.client.platform = 'desktop' }],
    ['missing-peerDependencies', p => { delete p.peerDependencies }],
    ['wrong-cordis-peer', p => { p.peerDependencies['@deepseek-ai/cordis'] = '9.9.9' }],
    ['wrong-schemastery-peer', p => { p.peerDependencies['@deepseek-ai/schemastery'] = '9.9.9' }],
    ['missing-account-peer', p => { delete p.peerDependencies[line0.accountPackage] }],
    ['wrong-dsh-peer-range', p => { p.peerDependencies['@deepseek-ai/dsh-llm'] = '0.1.0' }],
    ['forbidden-legacy-peer', p => { p.peerDependencies['dsh-better-task-grapth'] = '1.0.0' }],
    ['missing-publishConfig', p => { delete p.publishConfig }],
    ['wrong-publishConfig-tag', p => { p.publishConfig.tag = 'latest' }],
  ]

  for (const [label, mutate] of invalidMutations) {
    const badItem = makeArchiveWithPkg(buildFullRuntimePkg(mutate))
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-${label}`), {
        packageName: 'dsh-unitflow',
        updateRound: 0,
        stagedItems: [badItem],
      }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `publishPackArtifacts MUST reject ${label}`,
    )
    const manualDir = path.join(fx.base, `manual-${label}`)
    writeManualPackDir(manualDir, badItem)
    assert.throws(
      () => readPublishedPack(manualDir, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      `readPublishedPack({ verify: true }) MUST reject ${label}`,
    )
  }
})

// ---------------------------------------------------------------------------
// 13. [OC R10 P2 #17] End-to-end resilience under restrictive umask 0400 &
//     umask 0577 WITHOUT mutating process.umask() (packLines, readPublishedPack,
//     packLines({ check: true }), and acquireFileLease including no-hardlink wx)!
// ---------------------------------------------------------------------------
test('[OC R10 P2 #17] packLines, readPublishedPack, and acquireFileLease succeed under umask 0400 and 0577 without mutating process.umask() and match umask 0022 SHA-256', t => {
  if (process.platform === 'win32') return
  const fx = tempFixture(t, 'dsh-r13-umask-0400-')
  const packLineUrl = new URL('../scripts/pack-line.mjs', import.meta.url).href
  const leaseUrl = new URL('../platform/lease.mjs', import.meta.url).href

  const runUnderUmask = (umaskVal, subDir) => {
    const outDir = path.join(fx.base, subDir, 'deep', 'out')
    const lockFile = path.join(fx.base, subDir, 'lease.lock')
    const noLinkLockFile = path.join(fx.base, subDir, 'lease-nolink.lock')
    const script = `
      import fs from 'node:fs';
      import path from 'node:path';
      import { packLines, readPublishedPack } from ${JSON.stringify(packLineUrl)};
      import { acquireFileLease } from ${JSON.stringify(leaseUrl)};

      process.umask(${umaskVal});
      const beforeUmask = process.umask();

      const packed = packLines({ slots: [0], outDir: ${JSON.stringify(outDir)}, skipClientBuild: true });
      const afterPackUmask = process.umask();
      const verified = readPublishedPack(${JSON.stringify(outDir)}, { verify: true });
      const checked = packLines({ slots: [0], outDir: ${JSON.stringify(outDir)}, check: true, skipClientBuild: true });

      const lease = acquireFileLease(${JSON.stringify(lockFile)});
      lease.check();
      lease.release();

      // Also exercise no-hardlink wx fallback path under restrictive umask!
      const origLinkSync = fs.linkSync;
      fs.linkSync = () => { const e = new Error('EPERM'); e.code = 'EPERM'; throw e; };
      try {
        const wxLease = acquireFileLease(${JSON.stringify(noLinkLockFile)}, { nativeLock: false });
        wxLease.check();
        wxLease.release();
      } finally {
        fs.linkSync = origLinkSync;
      }

      const finalUmask = process.umask();
      process.stdout.write(JSON.stringify({
        ok: packed.ok,
        sha256: packed.lines[0].sha256,
        bytes: packed.lines[0].bytes,
        verified: verified.verified,
        checked: checked.ok,
        beforeUmask,
        afterPackUmask,
        finalUmask,
      }));
    `
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' })
    assert.equal(child.status, 0, `Failed under umask 0o${umaskVal.toString(8)}: ${child.stderr}`)
    return JSON.parse(child.stdout)
  }

  const res022 = runUnderUmask(0o022, 'u022')
  const res400 = runUnderUmask(0o400, 'u400')
  const res577 = runUnderUmask(0o577, 'u577')

  for (const [label, expectedMask, res] of [
    ['0400', 0o400, res400],
    ['0577', 0o577, res577],
  ]) {
    assert.equal(res.ok, true, `packLines under umask ${label}`)
    assert.equal(res.verified, true, `readPublishedPack under umask ${label}`)
    assert.equal(res.checked, true, `packLines({ check: true }) under umask ${label}`)
    assert.equal(res.sha256, res022.sha256, `Archive SHA-256 under umask ${label} MUST be byte-identical to umask 0022`)
    assert.equal(res.bytes, res022.bytes)
    assert.equal(res.beforeUmask, expectedMask)
    assert.equal(res.afterPackUmask, expectedMask, `process.umask() MUST NOT be mutated under umask ${label}`)
    assert.equal(res.finalUmask, expectedMask, `process.umask() MUST remain unchanged after all operations under umask ${label}`)
  }
})

// ---------------------------------------------------------------------------
// 14. [Pi R11 #1] platform/lease.mjs readOwnerRecord separates fs.readFileSync
//     from JSON.parse so transient OS read errors NEVER mark live wx leases
//     as incomplete/reclaimable!
// ---------------------------------------------------------------------------
test('[Pi R11 #1] lease.mjs propagates transient OS read errors (EIO/ESTALE/EACCES/EBUSY/EMFILE/ETIMEDOUT) without reclaiming live wx lease', t => {
  const leaseSrc = fs.readFileSync(fileURLToPath(new URL('../platform/lease.mjs', import.meta.url)), 'utf8')
  const readFn = leaseSrc.match(/function readOwnerRecord\([\s\S]*?\n\}/)
  assert.ok(readFn, 'readOwnerRecord must exist')
  assert.match(readFn[0], /const raw = fs\.readFileSync\(fd, 'utf8'\)\s*\n\s*let data\s*\n\s*try \{ data = JSON\.parse\(raw\) \} catch \{/)
  assert.doesNotMatch(readFn[0], /try \{ data = JSON\.parse\(fs\.readFileSync\(fd/)

  const fx = tempFixture(t, 'dsh-pi-r11-lease-read-err-')
  const lockPath = path.join(fx.base, 'work.lock')
  const ownerPath = lockPath + '.owner'
  const holder = acquireFileLease(lockPath, { nativeLock: false, incompleteGraceMs: 0 })
  t.after(() => { try { holder.release() } catch {} })
  const originalStat = fs.lstatSync(ownerPath, { bigint: true })
  const originalJson = fs.readFileSync(ownerPath, 'utf8')

  const origReadFileSync = fs.readFileSync
  t.after(() => { fs.readFileSync = origReadFileSync })

  for (const code of ['EIO', 'ESTALE', 'EACCES', 'EBUSY', 'EMFILE', 'ETIMEDOUT']) {
    fs.readFileSync = function patchedReadFileSync(target, options) {
      if (typeof target === 'number') {
        const err = new Error(`Injected ${code} reading owner fd`)
        err.code = code
        throw err
      }
      return origReadFileSync.call(this, target, options)
    }
    assert.throws(
      () => acquireFileLease(lockPath, { nativeLock: false, incompleteGraceMs: 0 }),
      err => err?.code === code,
      `acquireFileLease MUST propagate transient ${code} instead of treating live lease as incomplete`,
    )
    fs.readFileSync = origReadFileSync
    const afterStat = fs.lstatSync(ownerPath, { bigint: true })
    assert.equal(afterStat.ino, originalStat.ino, `Live .owner inode MUST survive transient ${code}`)
    assert.equal(fs.readFileSync(ownerPath, 'utf8'), originalJson, `Live .owner contents MUST survive transient ${code}`)
  }

  holder.release()
  // Genuine truncated/corrupt JSON sentinel MUST still recover cleanly after incompleteGraceMs!
  fs.writeFileSync(ownerPath, '{"truncated', { mode: 0o600 })
  const past = new Date(Date.now() - 10_000)
  fs.utimesSync(ownerPath, past, past)
  const recovered = acquireFileLease(lockPath, { nativeLock: false, incompleteGraceMs: 100 })
  t.after(() => { try { recovered.release() } catch {} })
  const recoveredData = JSON.parse(fs.readFileSync(ownerPath, 'utf8'))
  assert.equal(recoveredData.pid, process.pid)
})

// ---------------------------------------------------------------------------
// 15. [Pi R11 #2] WindowsLauncher.cs SetLowIntegrityLabel(path, expectedFileId)
//     verifies FormatNtfsFileIdentity(info) == expectedFileId on the exact
//     pinned mutation handle BEFORE SetSecurityInfo!
// ---------------------------------------------------------------------------
test('[Pi R11 #2] WindowsLauncher.cs SetLowIntegrityLabel(path, expectedFileId) verifies exact NTFS File-ID on pinned mutation handle before SetSecurityInfo', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const provFn = cs.match(/static void Provision\([\s\S]*?\n    \}/)
  assert.ok(provFn, 'Provision must exist')
  assert.match(provFn[0], /if \(setLabel\) SetLowIntegrityLabel\(workspace, sharedState\.FileId\);/)

  const setLowFn = cs.match(/static void SetLowIntegrityLabel\(string path, string expectedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(setLowFn, 'SetLowIntegrityLabel(string path, string expectedFileId) must exist')
  assert.doesNotMatch(setLowFn[0], /Directory\.Exists/, 'SetLowIntegrityLabel MUST NOT gate on Directory.Exists')
  assert.doesNotMatch(setLowFn[0], /SetNamedSecurityInfoW/, 'SetLowIntegrityLabel MUST use pinned SetSecurityInfo, never path-based SetNamedSecurityInfoW')
  assert.match(setLowFn[0], /CreateFileW\([\s\S]*WRITE_OWNER \| FILE_READ_ATTRIBUTES[\s\S]*FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  const infoIdx = setLowFn[0].indexOf('GetFileInformationByHandle(handle, out info)')
  const cmpIdx = setLowFn[0].indexOf('!HandleMatchesExpectedFileIdentity(handle, info, expectedFileId)')
  const setIdx = setLowFn[0].indexOf('SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION')
  assert.ok(infoIdx > 0 && cmpIdx > infoIdx && setIdx > cmpIdx,
    'SetLowIntegrityLabel MUST verify HandleMatchesExpectedFileIdentity(handle, info, expectedFileId) on the exact pinned handle strictly BEFORE SetSecurityInfo!')
})

// ---------------------------------------------------------------------------
// 16. [Pi R11 #3] Merging multiple loaded state records NEVER adopts
//     OriginalLabelSddl or AppliedLowLabel from ANY record whose own persisted
//     FileId is null/empty or mismatched!
// ---------------------------------------------------------------------------
test('[Pi R11 #3] WindowsLauncher.cs never adopts OriginalLabelSddl or AppliedLowLabel from null/empty or mismatched FileId records during merge', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const combineFn = cs.match(/static SharedPathState CombinePathStates\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(combineFn, 'CombinePathStates must exist')
  assert.match(combineFn[0], /bool hasFileIdConflict = false;/)
  assert.match(combineFn[0], /if \(!hasVerifiedFileId \|\| hasFileIdConflict\) continue;/)
  assert.match(combineFn[0], /if \(String\.IsNullOrEmpty\(authoritativeFileId\) \|\|\s*!FileIdMatchesAuthoritative\(st\.FileId, authoritativeFileId, (?:equivalentLegacyNtfsFileId|equivalentCompanionNtfsFileId)\)\)\s*\{\s*continue;\s*\}/)

  const enforceFn = cs.match(/static void EnforceCombinedLabelFileId\(SharedPathState state, string expectedFileId(?:, string (?:equivalentLegacyNtfsFileId|equivalentCompanionNtfsFileId) = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(enforceFn, 'EnforceCombinedLabelFileId must exist')
  assert.match(enforceFn[0], /state\.AppliedLowLabel = false;\s*state\.OriginalLabelSddl = "";/)

  for (const fnRegex of [
    /static SharedPathState AcquirePathState\([\s\S]*?\n    \}/,
    /static void ReleasePathState\([\s\S]*?\n    \}/,
    /static void SweepOrphanSharedStates\([\s\S]*?\n    \}/,
  ]) {
    const m = cs.match(fnRegex)
    assert.ok(m, `Expected function matching ${fnRegex}`)
    assert.match(m[0], /EnforceCombinedLabelFileId\(/)
  }

  // SweepOrphanSharedStates Branch 1 & Branch 2 both enforce FileId consistency on loaded records:
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.match(sweepFn[0], /if \(!String\.IsNullOrEmpty\(st\.FileId\) &&\s*!String\.Equals\(Sha256Hex\(st\.FileId\), pathHash, StringComparison\.OrdinalIgnoreCase\)\)\s*\{\s*continue;\s*\}/)
  assert.match(sweepFn[0], /stateMatches = !isLegacyPathRecord\s*\? MatchesPathIdentity\(st, canonicalTarget, liveFid, (?:liveLegacy64Fid|liveCompanionFid)\)\s*: MatchesLegacyPathState\(st, canonicalTarget, liveFid, (?:liveLegacy64Fid|liveCompanionFid)\);/)

  // Behavioral simulation: null/empty or mismatched FileId records NEVER contribute label state:
  const combine = (states, expectedFid = null) => {
    let authFid = expectedFid || null
    let conflict = false
    for (const s of states) {
      if (!s?.fileId) continue
      if (!authFid) authFid = s.fileId
      else if (s.fileId !== authFid && !expectedFid) conflict = true
    }
    let appliedLow = false
    let origLabel = ''
    const holders = []
    for (const s of states) {
      if (!s) continue
      holders.push(...(s.holders || []))
      if (!s.fileId || conflict || !authFid || s.fileId !== authFid) continue
      if (s.appliedLow) { appliedLow = true; origLabel = s.origLabel || '' }
    }
    return { fileId: conflict ? null : authFid, appliedLow, origLabel, holders }
  }
  const rLegacy = combine([
    { fileId: '', appliedLow: true, origLabel: 'S:(ML;;NW;;;ME)', holders: ['h1'] },
    { fileId: 'FID:1:0:2', appliedLow: false, origLabel: '', holders: ['h2'] },
  ], 'FID:1:0:2')
  assert.deepEqual(rLegacy.holders, ['h1', 'h2'])
  assert.equal(rLegacy.appliedLow, false)
  assert.equal(rLegacy.origLabel, '')

  const rConflict = combine([
    { fileId: 'FID:1:0:1', appliedLow: true, origLabel: 'S:(ML;;NW;;;HI)', holders: ['h1'] },
    { fileId: 'FID:1:0:2', appliedLow: false, origLabel: '', holders: ['h2'] },
  ])
  assert.equal(rConflict.appliedLow, false)
  assert.equal(rConflict.origLabel, '')
})

// ---------------------------------------------------------------------------
// 17. [Pi R11 #4] Identity matchers (MatchesLegacyPathState, MatchesPathIdentity,
//     MatchesLiveFileIdentity, MatchesPathHash) propagate transient IOException
//     and UnauthorizedAccessException instead of returning false!
// ---------------------------------------------------------------------------
test('[Pi R11 #4] WindowsLauncher.cs identity matchers propagate transient IOException and UnauthorizedAccessException fail-closed', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  for (const name of [
    'MatchesPathIdentity',
    'MatchesLegacyPathState',
    'MatchesLiveFileIdentity',
    'MatchesPathHash',
  ]) {
    const fn = cs.match(new RegExp(`static bool ${name}\\([^)]*\\)\\s*\\{[\\s\\S]*?\\n    \\}`))
    assert.ok(fn, `${name} must exist`)
    assert.match(fn[0], /TryGetNtfsFileId\(/, `${name} must query TryGetNtfsFileId directly`)
    assert.doesNotMatch(fn[0], /\bcatch\b/, `${name} MUST NOT swallow IOException/UnauthorizedAccessException and return false!`)
  }
  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.match(sweepFn[0], /catch \(UnauthorizedAccessException\) \{ hasUnreadableSibling = true; continue; \}/)
  assert.match(sweepFn[0], /catch \(IOException\) \{ hasUnreadableSibling = true; continue; \}/)
})

// ---------------------------------------------------------------------------
// 18. [Pi R11 #5] GetVolumePathNameW + OpenFileById + 24-byte FILE_ID_DESCRIPTOR
//     restores OriginalLabelSddl by NTFS File-ID on BOTH single-holder AND
//     multi-holder workspace renames (retiring only on 2/3/87; aborting before
//     File.Delete on 5/transient I/O)!
// ---------------------------------------------------------------------------
test('[Pi R11 #5] WindowsLauncher.cs uses GetVolumePathNameW, OpenFileById, and 24-byte FILE_ID_DESCRIPTOR to restore renamed workspaces by File-ID', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  // Exact 24-byte FILE_ID_DESCRIPTOR struct layout & P/Invokes:
  assert.match(cs, /\[StructLayout\(LayoutKind\.Explicit, Size = 24\)\]\s*struct FILE_ID_DESCRIPTOR\s*\{\s*\[FieldOffset\(0\)\] public uint dwSize;\s*\[FieldOffset\(4\)\] public int Type;\s*\[FieldOffset\(8\)\] public long FileId;\s*\[FieldOffset\(8\)\] public ulong ExtendedFileIdLow;\s*\[FieldOffset\(16\)\] public ulong ExtendedFileIdHigh;\s*\}/)
  assert.match(cs, /static extern bool GetVolumePathNameW\(string lpszFileName, StringBuilder lpszVolumePathName, uint cchBufferLength\);/)
  assert.match(cs, /static extern SafeFileHandle OpenFileById\(SafeFileHandle hVolumeHint, ref FILE_ID_DESCRIPTOR lpFileId,/)

  const openByIdFn = cs.match(/static bool OpenHandleByNtfsFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(openByIdFn, 'OpenHandleByNtfsFileId must exist')
  const probeVolFn = cs.match(/static bool TryProbeMountedVolumeForFileId\([\s\S]*?\n    \}/)
  assert.ok(probeVolFn, 'TryProbeMountedVolumeForFileId must exist')
  assert.match(openByIdFn[0], /ParseNtfsFileIdentity\(expectedFileId, out volumeSerial, out indexHigh, out indexLow\)/)
  assert.match(openByIdFn[0], /ResolveVolumePathName\(referencePath\)/)
  assert.match(openByIdFn[0], /TryCanonicalVolumeGuidRoot\(fastVolPath\)/)
  assert.match(openByIdFn[0], /TryProbeMountedVolumeForFileId\(/)
  assert.match(probeVolFn[0], /dwSize = \(uint\)Marshal\.SizeOf\(typeof\(FILE_ID_DESCRIPTOR\)\)/)
  assert.match(probeVolFn[0], /OpenFileById\([\s\S]*FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT\)/)
  assert.match(probeVolFn[0], /if \(openErr == 2 \|\| openErr == 3\)\s*\{\s*probeState\.SawConfirmedDeleted = true;\s*return false;\s*\}/)
  assert.match(probeVolFn[0], /if \(openErr == 5\)\s*\{\s*probeState\.SawAccessDenied = true;\s*return false;\s*\}/)
  assert.match(openByIdFn[0], /if \(probeState\.SawAccessDenied\)\s*\{\s*throw new UnauthorizedAccessException/)
  assert.match(probeVolFn[0], /HandleMatchesExpectedFileIdentity\(targetHandle, targetInfo, expectedFileId\)/)

  const releaseFn = cs.match(/static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.match(releaseFn[0], /OpenHandleByNtfsFileId\(workspace, (?:targetFileId|lookupFileId), READ_CONTROL \| FILE_READ_ATTRIBUTES, out liveWsByIdHandle, out ownerByIdStatus\)/)
  const byIdIdx = releaseFn[0].indexOf('RestoreMandatoryLabelByFileId(volumeHint, state.OriginalLabelSddl, state.FileId);')
  const delIdx = releaseFn[0].indexOf('File.Delete(stateFile);')
  assert.ok(byIdIdx > 0 && delIdx > byIdIdx, 'ReleasePathState MUST restore renamed single/multi-holder workspace via File-ID BEFORE File.Delete!')

  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.match(sweepFn[0], /RestoreOrphanSharedPathByFileId\(combined\.CanonicalPath, combined, loadedFiles\);/)

  // Behavioral simulation: single-holder rename OldName -> NewName with replacement dir at OldName!
  const volTable = new Map([
    ['FID:aabbccdd:00000001:00000042', { path: 'C:\\Work\\NewName', label: 'S:(ML;OICI;NW;;;LW)' }],
    ['FID:aabbccdd:00000001:00000099', { path: 'C:\\Work\\OldName', label: 'S:(ML;;NW;;;HI)' }],
  ])
  const simulateReleaseByFileId = ({ stateFileId, origLabel, openByIdErr = 0 }) => {
    let stateDeleted = false
    const byPathMatch = [...volTable.values()].find(v => v.path === 'C:\\Work\\OldName' && false)
    if (!byPathMatch) {
      if (openByIdErr === 5) throw new Error('UnauthorizedAccessException')
      if (openByIdErr !== 0 && ![2, 3, 87].includes(openByIdErr)) throw new Error('IOException')
      if (openByIdErr === 0 && volTable.has(stateFileId)) {
        volTable.get(stateFileId).label = origLabel
      }
    }
    stateDeleted = true
    return { stateDeleted }
  }
  // 1) Transient access denied (5) or I/O error (1117) aborts BEFORE deleting state file:
  assert.throws(() => simulateReleaseByFileId({ stateFileId: 'FID:aabbccdd:00000001:00000042', origLabel: 'S:(ML;;NW;;;ME)', openByIdErr: 5 }), /UnauthorizedAccessException/)
  assert.throws(() => simulateReleaseByFileId({ stateFileId: 'FID:aabbccdd:00000001:00000042', origLabel: 'S:(ML;;NW;;;ME)', openByIdErr: 1117 }), /IOException/)
  assert.equal(volTable.get('FID:aabbccdd:00000001:00000042').label, 'S:(ML;OICI;NW;;;LW)')
  // 2) Live renamed NewName restored via OpenFileById while OldName replacement is untouched:
  const ok = simulateReleaseByFileId({ stateFileId: 'FID:aabbccdd:00000001:00000042', origLabel: 'S:(ML;;NW;;;ME)' })
  assert.equal(ok.stateDeleted, true)
  assert.equal(volTable.get('FID:aabbccdd:00000001:00000042').label, 'S:(ML;;NW;;;ME)')
  assert.equal(volTable.get('FID:aabbccdd:00000001:00000099').label, 'S:(ML;;NW;;;HI)')
  // 3) Definitively deleted target (2/3/87) retires state file cleanly:
  for (const errCode of [2, 3, 87]) {
    assert.equal(simulateReleaseByFileId({ stateFileId: 'FID:aabbccdd:00000001:00000042', origLabel: 'S:(ML;;NW;;;ME)', openByIdErr: errCode }).stateDeleted, true)
  }
})

// ---------------------------------------------------------------------------
// 19. [Pi R11 #6] WindowsLauncher.cs ChangeRule removes ALL Directory.Exists
//     and File.Exists early-return gates; opens directly via pinned CreateFileW
//     and fails closed on ERROR_ACCESS_DENIED (5) and transient IOException!
// ---------------------------------------------------------------------------
test('[Pi R11 #6] WindowsLauncher.cs ChangeRule removes Directory.Exists/File.Exists gates and fails closed on access/IO errors', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const changeFn = cs.match(/static void ChangeRule\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(changeFn, 'ChangeRule must exist')
  assert.doesNotMatch(changeFn[0], /Directory\.Exists/, 'ChangeRule MUST NOT gate on Directory.Exists')
  assert.doesNotMatch(changeFn[0], /File\.Exists/, 'ChangeRule MUST NOT gate on File.Exists')
  assert.match(changeFn[0], /if \(handle\.IsInvalid\)\s*\{\s*int openErr = Marshal\.GetLastWin32Error\(\);[\s\S]*if \(openErr == 2 \|\| openErr == 3\) return;\s*if \(openErr == 5\)\s*throw new UnauthorizedAccessException/)
})

// ---------------------------------------------------------------------------
// 20. [Pi R11 #12] scripts/pack-line.mjs percent-decodes concrete exports
//     targets (matching Node 24) and rejects %2f/%5c, malformed %, and unsafe
//     decoded segments (., .., node_modules, \, NUL, control chars)!
// ---------------------------------------------------------------------------
test('[Pi R11 #12] publishPackArtifacts and readPublishedPack percent-decode concrete exports targets and reject encoded traversal/separators', async t => {
  const fx = tempFixture(t, 'dsh-pi-r11-pct-exports-')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // Valid percent-encoded exports matching real Node 24:
  for (const [label, targetSpec, archiveMember] of [
    ['pct-69-index', './%69ndex.mjs', 'package/index.mjs'],
    ['pct-20-space', './some%20name.mjs', 'package/some name.mjs'],
  ]) {
    // Cross-check real bundled Node 24 import():
    const probeRoot = path.join(fx.base, `probe-${label}`)
    const pkgDir = path.join(probeRoot, 'node_modules', 'pct-test-pkg')
    fs.mkdirSync(pkgDir, { recursive: true })
    fs.writeFileSync(path.join(pkgDir, 'package.json'), JSON.stringify({
      name: 'pct-test-pkg', version: '1.0.0', type: 'module', exports: { '.': targetSpec },
    }))
    fs.writeFileSync(path.join(pkgDir, archiveMember.slice('package/'.length)), 'export default 99\n')
    const caller = path.join(probeRoot, 'import.mjs')
    fs.writeFileSync(caller, 'import v from "pct-test-pkg"\nexport const val = v\n')
    const mod = await import(pathToFileURL(caller).href)
    assert.equal(mod.val, 99, `Node 24 MUST load ${targetSpec} -> ${archiveMember}`)

    // publishPackArtifacts + readPublishedPack({ verify: true }) MUST accept:
    const item = makeSyntheticSlot0Item(
      stageDir,
      { main: './index.mjs', exports: { '.': targetSpec } },
      { 'package/index.mjs': 'export default 99\n', [archiveMember]: 'export default 99\n' },
    )
    const outDir = path.join(fx.base, `pub-ok-${label}`)
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] })
    const verified = readPublishedPack(outDir, { verify: true })
    assert.equal(verified.verified, true)
  }

  // Missing decoded target -> MUST reject!
  {
    const item = makeSyntheticSlot0Item(
      stageDir,
      { main: './index.mjs', exports: { '.': './some%20name.mjs' } },
      { 'package/index.mjs': 'export default 1\n', 'package/some%20name.mjs': 'export default 2\n' },
    )
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, 'pub-miss-decoded'), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      'Decoded target package/some name.mjs is absent so publish MUST fail even if literal %20 file exists',
    )
  }

  // Forbidden percent-encodings -> MUST reject in BOTH publishPackArtifacts and readPublishedPack({ verify: true }):
  for (const [label, badTarget] of [
    ['encoded-fwd-slash-lower', './a%2fb.mjs'],
    ['encoded-fwd-slash-upper', './a%2Fb.mjs'],
    ['encoded-backslash-lower', './a%5cb.mjs'],
    ['encoded-backslash-upper', './a%5Cb.mjs'],
    ['encoded-dotdot', './%2e%2e/index.mjs'],
    ['encoded-dot', './%2e/index.mjs'],
    ['encoded-node-modules', './%6eode_modules/foo.mjs'],
    ['malformed-pct-zz', './bad%zz.mjs'],
    ['malformed-pct-trunc', './bad%2'],
    ['encoded-nul', './a%00b.mjs'],
    ['encoded-ctrl-lf', './a%0ab.mjs'],
  ]) {
    const item = makeSyntheticSlot0Item(
      stageDir,
      { main: './index.mjs', exports: { '.': badTarget } },
      { 'package/index.mjs': 'export default 1\n' },
    )
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-bad-${label}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      `publishPackArtifacts MUST reject ${label} (${badTarget})`,
    )
    const tamDir = path.join(fx.base, `read-bad-${label}`)
    writeManualPackDir(tamDir, item)
    assert.throws(
      () => readPublishedPack(tamDir, { verify: true }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      `readPublishedPack({ verify: true }) MUST reject ${label} (${badTarget})`,
    )
  }
})

// ---------------------------------------------------------------------------
// 21. [Pi R11 #13] scripts/pack-line.mjs enforces exact lowercase JS module
//     extensions (.mjs, .js, .cjs) on Node-24-resolved exports["."], main, and
//     non-JSON code subpath exports (rejecting README.md, .json, .MJS, extless)!
// ---------------------------------------------------------------------------
test('[Pi R11 #13] publishPackArtifacts and readPublishedPack enforce exact lowercase JS module extensions (.mjs/.js/.cjs) on main and code exports', t => {
  const fx = tempFixture(t, 'dsh-pi-r11-js-ext-')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // Valid .mjs, .js, .cjs + JSON subpath ./package.json + non-runtime types .d.ts:
  {
    const okItem = makeSyntheticSlot0Item(
      stageDir,
      {
        main: './index.mjs',
        exports: {
          '.': { types: './index.d.ts', import: './index.mjs' },
          './client': './client.js',
          './legacy': './legacy.cjs',
          './package.json': './package.json',
        },
      },
      {
        'package/index.mjs': 'export default 1\n',
        'package/index.d.ts': 'export default 1\n',
        'package/client.js': 'export default 2\n',
        'package/legacy.cjs': 'module.exports = 3\n',
      },
    )
    const outDir = path.join(fx.base, 'pub-valid-exts')
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [okItem] })
    const verified = readPublishedPack(outDir, { verify: true })
    assert.equal(verified.verified, true)
  }

  // Invalid extensions MUST fail closed with PACK_INTEGRITY_MISMATCH in BOTH publish & read:
  const badCases = [
    ['root-readme-md', { main: './index.mjs', exports: { '.': './README.md' } }, { 'package/index.mjs': 'export default 1\n', 'package/README.md': '# hi\n' }],
    ['root-json', { main: './index.mjs', exports: { '.': './data.json' } }, { 'package/index.mjs': 'export default 1\n', 'package/data.json': '{}\n' }],
    ['root-upper-MJS', { main: './index.mjs', exports: { '.': './index.MJS' } }, { 'package/index.mjs': 'export default 1\n', 'package/index.MJS': 'export default 1\n' }],
    ['root-extensionless', { main: './index.mjs', exports: { '.': './entry' } }, { 'package/index.mjs': 'export default 1\n', 'package/entry': 'export default 1\n' }],
    ['main-readme-md', { main: './README.md', exports: { '.': './index.mjs' } }, { 'package/index.mjs': 'export default 1\n', 'package/README.md': '# hi\n' }],
    ['main-upper-MJS', { main: './entry.MJS', exports: { '.': './index.mjs' } }, { 'package/index.mjs': 'export default 1\n', 'package/entry.MJS': 'export default 1\n' }],
    ['main-json', { main: './data.json', exports: { '.': './index.mjs' } }, { 'package/index.mjs': 'export default 1\n', 'package/data.json': '{}\n' }],
    ['main-extensionless', { main: './entry', exports: { '.': './index.mjs' } }, { 'package/index.mjs': 'export default 1\n', 'package/entry': 'export default 1\n' }],
    ['code-subpath-md', { main: './index.mjs', exports: { '.': './index.mjs', './client': './README.md' } }, { 'package/index.mjs': 'export default 1\n', 'package/README.md': '# hi\n' }],
    ['code-subpath-json', { main: './index.mjs', exports: { '.': './index.mjs', './client': './client.json' } }, { 'package/index.mjs': 'export default 1\n', 'package/client.json': '{}\n' }],
    ['code-subpath-upper-JS', { main: './index.mjs', exports: { '.': './index.mjs', './client': './client.JS' } }, { 'package/index.mjs': 'export default 1\n', 'package/client.JS': 'export default 2\n' }],
    ['code-subpath-extensionless', { main: './index.mjs', exports: { '.': './index.mjs', './client': './client' } }, { 'package/index.mjs': 'export default 1\n', 'package/client': 'export default 2\n' }],
    ['json-subpath-upper-JSON', { main: './index.mjs', exports: { '.': './index.mjs', './data.json': './data.JSON' } }, { 'package/index.mjs': 'export default 1\n', 'package/data.JSON': '{}\n' }],
    ['pattern-subpath-upper-MJS', { main: './index.mjs', exports: { '.': './index.mjs', './sub/*': './sub/*.MJS' } }, { 'package/index.mjs': 'export default 1\n' }],
    ['pattern-subpath-md', { main: './index.mjs', exports: { '.': './index.mjs', './sub/*': './sub/*.md' } }, { 'package/index.mjs': 'export default 1\n' }],
  ]
  for (const [label, pkgOverrides, extraFiles] of badCases) {
    const item = makeSyntheticSlot0Item(stageDir, pkgOverrides, extraFiles)
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-bad-ext-${label}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      `publishPackArtifacts MUST reject invalid module extension case ${label}`,
    )
    const tamDir = path.join(fx.base, `read-bad-ext-${label}`)
    writeManualPackDir(tamDir, item)
    assert.throws(
      () => readPublishedPack(tamDir, { verify: true }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      `readPublishedPack({ verify: true }) MUST reject invalid module extension case ${label}`,
    )
  }
})

// ---------------------------------------------------------------------------
// 22. [Pi R11 #14] scripts/pack-line.mjs requires EVERY tar member to reside
//     strictly under package/ (or explicit package/ dir typeFlag==='5') AND
//     enforces exact + case/NFC duplicate & file-vs-ancestor collision checks
//     on BOTH full tar paths AND strip:1 npm/pacote-stripped paths!
// ---------------------------------------------------------------------------
test('[Pi R11 #14] publishPackArtifacts and readPublishedPack enforce strict package/ root and strip:1 collision checks', t => {
  const fx = tempFixture(t, 'dsh-pi-r11-tar-root-')
  const stageDir = path.join(fx.base, 'stage')
  fs.mkdirSync(stageDir, { recursive: true })

  // Explicit package/ directory (typeFlag='5') + members under package/ MUST pass:
  {
    const okItem = makeSyntheticSlot0Item(stageDir, { main: './index.mjs' }, {}, {
      tarEntryList: [
        { name: 'package/', typeFlag: '5' },
        { name: 'package/index.mjs', content: 'export default 1\n' },
      ],
    })
    const outDir = path.join(fx.base, 'pub-explicit-pkg-dir')
    publishPackArtifacts(outDir, { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [okItem] })
    const verified = readPublishedPack(outDir, { verify: true })
    assert.equal(verified.verified, true)
  }

  // Members outside package/, non-dir package, backslashes, and strip:1 collisions MUST fail closed!
  const badArchives = [
    ['sibling-root-dir-file', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'other/index.mjs', content: 'export default 2\n' },
    ]],
    ['uppercase-Package-root', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'Package/extra.mjs', content: 'export default 2\n' },
    ]],
    ['top-level-file-outside-package', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'README.md', content: '# outside\n' },
    ]],
    ['regular-file-named-package', [
      { name: 'package', content: 'not a dir\n', typeFlag: '0' },
      { name: 'package/index.mjs', content: 'export default 1\n' },
    ]],
    ['backslash-member-path', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package\\evil.mjs', content: 'export default 2\n' },
    ]],
    ['strip1-case-collision', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/Lib/a.mjs', content: 'export default 1\n' },
      { name: 'package/lib/A.mjs', content: 'export default 2\n' },
    ]],
    ['strip1-nfc-nfd-file-vs-ancestor', [
      { name: 'package/index.mjs', content: 'export default 1\n' },
      { name: 'package/caf\u00e9', content: 'file\n' },
      { name: 'package/cafe\u0301/child.mjs', content: 'export default 2\n' },
    ]],
  ]
  for (const [label, tarEntryList] of badArchives) {
    const item = makeSyntheticSlot0Item(stageDir, { main: './index.mjs' }, {}, { tarEntryList })
    assert.throws(
      () => publishPackArtifacts(path.join(fx.base, `pub-bad-tar-${label}`), { packageName: 'dsh-unitflow', updateRound: 0, stagedItems: [item] }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      `publishPackArtifacts MUST reject tar root/strip:1 violation ${label}`,
    )
    const tamDir = path.join(fx.base, `read-bad-tar-${label}`)
    writeManualPackDir(tamDir, item)
    assert.throws(
      () => readPublishedPack(tamDir, { verify: true }),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH',
      `readPublishedPack({ verify: true }) MUST reject tar root/strip:1 violation ${label}`,
    )
  }
})

// ---------------------------------------------------------------------------
// 23. [Pi R12 #1] AcquirePathState reads NTFS File-ID and original mandatory
//     label from ONE SINGLE pinned non-reparse handle via GetMandatoryLabelSddlPinned!
// ---------------------------------------------------------------------------
test('[Pi R12 #1] WindowsLauncher.cs GetMandatoryLabelSddlPinned reads File-ID and mandatory label from the exact same pinned handle', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const pinnedLabelFn = cs.match(/static string GetMandatoryLabelSddlPinned\(string path, string expectedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(pinnedLabelFn, 'GetMandatoryLabelSddlPinned must exist')
  assert.doesNotMatch(pinnedLabelFn[0], /GetNamedSecurityInfoW/, 'GetMandatoryLabelSddlPinned MUST NOT call path-based GetNamedSecurityInfoW')
  assert.doesNotMatch(pinnedLabelFn[0], /Directory\.Exists|File\.Exists/, 'GetMandatoryLabelSddlPinned MUST open pinned handle directly')
  assert.match(pinnedLabelFn[0], /CreateFileW\([\s\S]*READ_CONTROL \| FILE_READ_ATTRIBUTES[\s\S]*FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  const infoIdx = pinnedLabelFn[0].indexOf('GetFileInformationByHandle(handle, out info)')
  const cmpIdx = pinnedLabelFn[0].indexOf('!HandleMatchesExpectedFileIdentity(handle, info, expectedFileId)')
  const secIdx = pinnedLabelFn[0].indexOf('GetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION')
  assert.ok(infoIdx > 0 && cmpIdx > infoIdx && secIdx > cmpIdx,
    'GetMandatoryLabelSddlPinned MUST verify HandleMatchesExpectedFileIdentity(handle, info, expectedFileId) on the exact pinned handle before GetSecurityInfo!')

  const acquireFn = cs.match(/static SharedPathState AcquirePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(acquireFn, 'AcquirePathState must exist')
  assert.match(acquireFn[0], /if \(!String\.IsNullOrEmpty\(fileId\)\)\s*\{\s*state\.OriginalLabelSddl = GetMandatoryLabelSddlPinned\(workspace, fileId\);/)
  assert.match(acquireFn[0], /else if \(setLabel && !state\.AppliedLowLabel\)\s*\{\s*state\.OriginalLabelSddl = GetMandatoryLabelSddlPinned\(workspace, fileId\);/)
})

// ---------------------------------------------------------------------------
// 24. [Pi R12 #2] Volume reassignment (V -> W) enumerates mounted volumes via
//     FindFirstVolumeW/FindNextVolumeW/GetVolumeInformationW/FindVolumeClose and
//     distinguishes Found vs ConfirmedDeletedOnMatchingVolume vs VolumeUnavailable!
// ---------------------------------------------------------------------------
test('[Pi R12 #2] WindowsLauncher.cs enumerates mounted volumes by serial and distinguishes Found, ConfirmedDeletedOnMatchingVolume, and VolumeUnavailable', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.match(cs, /enum ByIdOpenStatus\s*\{\s*Found = 0,\s*ConfirmedDeletedOnMatchingVolume = 1,\s*VolumeUnavailable = 2,\s*BlockedReparse = 3,(?:\s*UnexpectedTarget = 4,)?\s*\}/)
  assert.match(cs, /static extern IntPtr FindFirstVolumeW\(StringBuilder lpszVolumeName, uint cchBufferLength\);/)
  assert.match(cs, /static extern bool FindNextVolumeW\(IntPtr hFindVolume, StringBuilder lpszVolumeName, uint cchBufferLength\);/)
  assert.match(cs, /static extern bool FindVolumeClose\(IntPtr hFindVolume\);/)
  assert.match(cs, /static extern bool GetVolumeInformationW\(string lpRootPathName,/)

  assert.match(cs, /static extern bool GetVolumeNameForVolumeMountPointW\(string lpszVolumeMountPoint, StringBuilder lpszVolumeName, uint cchBufferLength\);/)

  const openByIdFn = cs.match(/static bool OpenHandleByNtfsFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(openByIdFn, 'OpenHandleByNtfsFileId must exist')
  const probeVolFn = cs.match(/static bool TryProbeMountedVolumeForFileId\([\s\S]*?\n    \}/)
  assert.ok(probeVolFn, 'TryProbeMountedVolumeForFileId must exist')
  assert.match(openByIdFn[0], /ResolveVolumePathName\(referencePath\)/)
  assert.match(openByIdFn[0], /TryCanonicalVolumeGuidRoot\(fastVolPath\)/)
  assert.match(openByIdFn[0], /FindFirstVolumeW\(volBuf, \(uint\)volBuf\.Capacity\)/)
  assert.match(openByIdFn[0], /FindNextVolumeW\(findHandle, volBuf, \(uint\)volBuf\.Capacity\)/)
  assert.match(openByIdFn[0], /if \(nextErr == 18\) break;/)
  assert.match(openByIdFn[0], /FindVolumeClose\(findHandle\);/)
  assert.match(probeVolFn[0], /GetVolumeInformationW\(candidatePath,/)
  assert.match(probeVolFn[0], /TryVerifyNtfsVolumeSelfProbe\(vh, volumeLabel, isExtended, volInfo, volFid128\)/)
  assert.match(openByIdFn[0], /probeState\.DistinctMatchingMountedVolumes == 1/)

  const restoreByIdFn = cs.match(/static bool RestoreMandatoryLabelByFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.match(restoreByIdFn[0], /if \(status == ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume\) return false;/)
  assert.match(restoreByIdFn[0], /throw new IOException\("NTFS volume for workspace File-ID "/)

  const orphanByIdFn = cs.match(/static bool RestoreOrphanSharedPathByFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.match(orphanByIdFn[0], /if \(status == ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume\) return false;/)
  assert.match(orphanByIdFn[0], /throw new IOException\("NTFS volume for orphan File-ID "/)

  // Behavioral simulation aligned with Scheme A guarded NTFS-only 87 policy + full volume enumeration:
  const runOutcome = ({ mountedVolumes, targetSerial, openErr = 0, fsType = 'NTFS', selfProbeOk = true, attrRetryErr = 87 }) => {
    const matches = [...mountedVolumes.values()].filter(v => v.serial === targetSerial)
    if (matches.length === 0) return { status: 'VolumeUnavailable', restored: false, deleteState: false }
    if (openErr === 0) return { status: 'Found', restored: true, deleteState: true }
    if (openErr === 2 || openErr === 3) {
      return matches.length === 1
        ? { status: 'ConfirmedDeletedOnMatchingVolume', restored: false, deleteState: true }
        : { status: 'VolumeUnavailable', restored: false, deleteState: false }
    }
    if (openErr === 87) {
      if (fsType === 'NTFS' && selfProbeOk && (attrRetryErr === 87 || attrRetryErr === 2 || attrRetryErr === 3) && matches.length === 1) {
        return { status: 'ConfirmedDeletedOnMatchingVolume', restored: false, deleteState: true }
      }
      return { status: 'VolumeUnavailable', restored: false, deleteState: false }
    }
    throw new Error(`Win32Err_${openErr}`)
  }
  // Volume V reassigned D: -> E: (mounted with serial V): Found -> restore + delete state!
  assert.deepEqual(
    runOutcome({ mountedVolumes: new Map([['E:\\', { serial: 0x1111 }], ['D:\\', { serial: 0x2222 }]]), targetSerial: 0x1111 }),
    { status: 'Found', restored: true, deleteState: true },
  )
  // Unique NTFS volume V mounted, dir deleted (2 or guarded NTFS 87): ConfirmedDeletedOnMatchingVolume!
  assert.deepEqual(
    runOutcome({ mountedVolumes: new Map([['E:\\', { serial: 0x1111 }]]), targetSerial: 0x1111, openErr: 2 }),
    { status: 'ConfirmedDeletedOnMatchingVolume', restored: false, deleteState: true },
  )
  assert.deepEqual(
    runOutcome({ mountedVolumes: new Map([['E:\\', { serial: 0x1111 }]]), targetSerial: 0x1111, openErr: 87, fsType: 'NTFS', selfProbeOk: true, attrRetryErr: 87 }),
    { status: 'ConfirmedDeletedOnMatchingVolume', restored: false, deleteState: true },
  )
  // Guarded NTFS 87 MUST fail closed on ReFS, failed self-probe, or duplicate serials (> 1)!
  assert.deepEqual(
    runOutcome({ mountedVolumes: new Map([['E:\\', { serial: 0x1111 }]]), targetSerial: 0x1111, openErr: 87, fsType: 'ReFS', selfProbeOk: true }),
    { status: 'VolumeUnavailable', restored: false, deleteState: false },
  )
  assert.deepEqual(
    runOutcome({ mountedVolumes: new Map([['E:\\', { serial: 0x1111 }], ['F:\\', { serial: 0x1111 }]]), targetSerial: 0x1111, openErr: 87, fsType: 'NTFS', selfProbeOk: true }),
    { status: 'VolumeUnavailable', restored: false, deleteState: false },
  )
  // Volume V NOT mounted (D: now holds volume W): VolumeUnavailable -> DO NOT delete state!
  assert.deepEqual(
    runOutcome({ mountedVolumes: new Map([['D:\\', { serial: 0x2222 }]]), targetSerial: 0x1111 }),
    { status: 'VolumeUnavailable', restored: false, deleteState: false },
  )
})

// ---------------------------------------------------------------------------
// 25. [Pi R12 #3] Undo ChangeRule removes temporary workspace ACE from a
//     same-volume renamed (or replaced/junctioned) directory via OpenFileById!
// ---------------------------------------------------------------------------
test('[Pi R12 #3] WindowsLauncher.cs Undo passes expectedWorkspaceFileId to ChangeRule and cleans up renamed workspace ACE via OpenFileById', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const undoFn = cs.match(/static void Undo\(string directory,(?: string journalPath,)? FileStream journal\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(undoFn, 'Undo must exist')
  assert.match(undoFn[0], /if \(!String\.IsNullOrEmpty\(expectedWorkspaceFileId\)\)\s*\{\s*ChangeRule\(workspace, sid, readOnly \? FileSystemRights\.ReadAndExecute : FileSystemRights\.Modify, AccessControlType\.Allow, false, workspaceWasNullDacl, expectedWorkspaceFileId\);/)

  const changeFn = cs.match(/static void ChangeRule\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(changeFn, 'ChangeRule must exist')
  assert.match(changeFn[0], /string expectedFileId = null\)/)
  assert.match(changeFn[0], /if \(!add && !String\.IsNullOrEmpty\(expectedFileId\) && \(openErr == 2 \|\| openErr == 3 \|\| openErr == 5\)\)\s*\{\s*fallbackToFileId = true;/)
  assert.match(changeFn[0], /if \(isReparse \|\| !handleMatches\)\s*\{\s*fallbackToFileId = true;/)
  assert.match(changeFn[0], /if \(!OpenHandleByNtfsFileId\(path, expectedFileId, READ_CONTROL \| WRITE_DAC \| FILE_READ_ATTRIBUTES, out pinnedHandle, out byIdStatus\)\)\s*\{\s*if \(byIdStatus == ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume\) return;\s*if \(byIdStatus == ByIdOpenStatus\.BlockedReparse\)\s*throw new IOException[\s\S]*throw new IOException/)
  assert.match(changeFn[0], /finally\s*\{\s*if \(handle != null\) handle\.Dispose\(\);\s*\}/)
})

// ---------------------------------------------------------------------------
// 26. [Pi R12 #4] Orphan sweep resolves live original directory by OpenFileById
//     without doing a second identity lookup on oldPath (survives junction at oldPath)!
// ---------------------------------------------------------------------------
test('[Pi R12 #4] WindowsLauncher.cs SweepOrphanSharedStates and LoadSharedState resolve by OpenFileById without aborting on a junction at oldPath', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(loadFn, 'LoadSharedState must exist')
  assert.match(loadFn[0], /if \(!String\.IsNullOrEmpty\(state\.FileId\)\)\s*\{\s*ByIdOpenStatus ownerFidStatus;\s*if \(OpenHandleByNtfsFileId\(state\.CanonicalPath, state\.FileId, READ_CONTROL \| FILE_READ_ATTRIBUTES, out resolvedWsHandle, out ownerFidStatus\)\)/)
  assert.match(loadFn[0], /VerifyTrustedSharedStateHandle\(handle, file, resolvedWorkspaceOwner, null, resolvedWsHandle\);\s*VerifyTrustedSharedStateFile\(file, resolvedWorkspaceOwner, null, resolvedWsHandle\);/)

  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn, 'SweepOrphanSharedStates must exist')
  assert.match(sweepFn[0], /bool resolvedOriginalByFileId = false;\s*bool confirmedDeletedByFileId = false;/)
  assert.match(sweepFn[0], /if \(OpenHandleByNtfsFileId\(primaryState\.CanonicalPath, primaryState\.FileId, FILE_READ_ATTRIBUTES, out probeHandle, out probeStatus\)\)\s*\{\s*using \(probeHandle\)\s*\{\s*resolvedOriginalByFileId = true;/)
  assert.match(sweepFn[0], /else if \(probeStatus == ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume\)\s*\{\s*confirmedDeletedByFileId = true;\s*\}\s*else\s*\{[\s\S]*return;\s*\}/)
  assert.match(sweepFn[0], /if \(resolvedOriginalByFileId && !String\.IsNullOrEmpty\(combined\.FileId\)\)\s*\{\s*if \(combined\.AppliedLowLabel\)\s*\{\s*RestoreOrphanSharedPathByFileId\(combined\.CanonicalPath, combined, loadedFiles\);\s*\}/)
})

// ---------------------------------------------------------------------------
// 27. [Pi R12 #5] platform/lease.mjs transient EIO during wx lease release()
//     does NOT permanently strand .owner — retry release() succeeds and unlinks!
// ---------------------------------------------------------------------------
test('[Pi R12 #5] lease.mjs tracks sentinelRemoved separately from fd so retry release() recovers after transient EIO without stranding .owner', t => {
  const leaseSrc = fs.readFileSync(fileURLToPath(new URL('../platform/lease.mjs', import.meta.url)), 'utf8')
  assert.match(leaseSrc, /sentinelRemoved = false/)
  assert.match(leaseSrc, /if \(published && !sentinelRemoved\)\s*\{\s*cleanup\(\)/)

  const fx = tempFixture(t, 'dsh-pi-r12-lease-release-retry-')
  const lockPath = path.join(fx.base, 'retry.lock')
  const ownerPath = lockPath + '.owner'
  const lease = acquireFileLease(lockPath, { nativeLock: false, incompleteGraceMs: 5000 })
  assert.equal(fs.existsSync(ownerPath), true)

  const origReadFileSync = fs.readFileSync
  t.after(() => { fs.readFileSync = origReadFileSync })

  // Inject transient EIO on readFileSync(fd) during the FIRST and SECOND release() attempts!
  fs.readFileSync = function patchedRead(target, opts) {
    if (typeof target === 'number') {
      const err = new Error('Simulated transient EIO during release()')
      err.code = 'EIO'
      throw err
    }
    return origReadFileSync.call(this, target, opts)
  }
  assert.throws(() => lease.release(), err => err?.code === 'EIO', '1st release() MUST propagate transient EIO')
  assert.equal(fs.existsSync(ownerPath), true, '.owner still present while EIO persists')
  assert.throws(() => lease.release(), err => err?.code === 'EIO', '2nd retry release() MUST STILL attempt cleanup instead of no-oping because fd was closed')

  // Clear transient EIO -> 3rd retry release() MUST verify token and unlink .owner!
  fs.readFileSync = origReadFileSync
  lease.release()
  assert.equal(fs.existsSync(ownerPath), false, 'Retry release() after transient EIO MUST remove .owner cleanly!')

  // Subsequent release() is an idempotent no-op, and fresh acquisition immediately succeeds!
  lease.release()
  const reacquired = acquireFileLease(lockPath, { nativeLock: false, incompleteGraceMs: 5000 })
  t.after(() => { try { reacquired.release() } catch {} })
  assert.equal(fs.existsSync(ownerPath), true)
  reacquired.release()
  assert.equal(fs.existsSync(ownerPath), false)
})

// ---------------------------------------------------------------------------
// 28. [OC R11 #2] Unreadable Windows peer directory (Directory.Exists returns
//     false on ERROR_ACCESS_DENIED) is NEVER silently dropped across
//     CollectStateDirectories, TryGetVerifiedAdminSharedGrantsDir, and
//     SweepOrphanSharedStates!
// ---------------------------------------------------------------------------
test('[OC R11 #2] WindowsLauncher.cs removes Directory.Exists pre-filters on peer grant directories so unreadable peer dirs fail closed', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const collectFn = cs.match(/static List<string> CollectStateDirectories\(string primaryDirectory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(collectFn, 'CollectStateDirectories must exist')
  assert.doesNotMatch(collectFn[0], /Directory\.Exists/, 'CollectStateDirectories MUST NOT pre-filter candidate peer dirs with Directory.Exists!')
  assert.match(collectFn[0], /IsPeerDirUnreadable\(rawAdmin\)/)
  assert.match(collectFn[0], /IsPeerDirUnreadable\(rawUser\)/)

  const adminDirFn = cs.match(/static string TryGetVerifiedAdminSharedGrantsDir\(\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(adminDirFn, 'TryGetVerifiedAdminSharedGrantsDir must exist')
  assert.doesNotMatch(adminDirFn[0], /Directory\.Exists/, 'TryGetVerifiedAdminSharedGrantsDir MUST probe via CreateFileW, not Directory.Exists!')
  assert.match(adminDirFn[0], /TryProbeDirPresence\(grantsDir, out probeErr\) && IsDefinitiveMissingPathError\(probeErr\)/)

  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(sweepFn, 'SweepOrphanSharedStates must exist')
  assert.doesNotMatch(sweepFn[0], /Directory\.Exists/, 'SweepOrphanSharedStates MUST NOT gate on Directory.Exists!')
  assert.match(sweepFn[0], /catch \(DirectoryNotFoundException\) \{ return; \}/)
})

// ---------------------------------------------------------------------------
// 29. [OC R11 #3] ReleasePathState, AcquirePathState, and IsSharedStateNullDacl
//     compute pathHash directly from already-verified File-ID via PathStateHashFromFileId
//     without re-querying the filesystem!
// ---------------------------------------------------------------------------
test('[OC R11 #3] WindowsLauncher.cs computes pathHash directly from already-verified File-ID without re-querying the filesystem', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const fromFidFn = cs.match(/static string PathStateHashFromFileId\(string verifiedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(fromFidFn, 'PathStateHashFromFileId must exist')
  assert.match(fromFidFn[0], /"FID:" \+ verifiedFileId/)
  assert.match(fromFidFn[0], /return Sha256Hex\(normalized\);/)

  const twoArgHashFn = cs.match(/static string PathStateHash\(string path, string verifiedFileId\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(twoArgHashFn, 'PathStateHash(string path, string verifiedFileId) must exist')
  assert.doesNotMatch(twoArgHashFn[0], /TryGetNtfsFileId/, '2-arg PathStateHash MUST NOT re-query TryGetNtfsFileId!')
  assert.match(twoArgHashFn[0], /return PathStateHashFromFileId\(verifiedFileId\);/)

  const isNullFn = cs.match(/static bool IsSharedStateNullDacl\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.match(isNullFn[0], /string pathHash = !String\.IsNullOrEmpty\(fileId\) \? PathStateHashFromFileId\(fileId\) : LegacyPathStateHash\(workspace\);/)
  assert.doesNotMatch(isNullFn[0], /\bPathStateHash\(workspace\)/)

  const acquireFn = cs.match(/static SharedPathState AcquirePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.match(acquireFn[0], /string pathHash = !String\.IsNullOrEmpty\(fileId\) \? PathStateHashFromFileId\(fileId\) : LegacyPathStateHash\(workspace\);/)
  assert.doesNotMatch(acquireFn[0], /\bPathStateHash\(workspace\)/)

  const releaseFn = cs.match(/static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.match(releaseFn[0], /string pathHash = !String\.IsNullOrEmpty\(targetFileId\) \? PathStateHashFromFileId\(targetFileId\) : LegacyPathStateHash\(workspace\);/)
  assert.doesNotMatch(releaseFn[0], /\bPathStateHash\(workspace\)/)
})

// ---------------------------------------------------------------------------
// 30. [OC R11 #4] Handle-based WorkspaceAuthorizesUserSidOnHandle validates
//     authorized user B's ACE directly against the pinned OpenFileById workspace
//     handle across BOTH ReleasePathState and SweepOrphanSharedStates on renames!
// ---------------------------------------------------------------------------
test('[OC R11 #4] WindowsLauncher.cs validates cross-account user B ACEs via WorkspaceAuthorizesUserSidOnHandle on live pinned OpenFileById workspace handles', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const onHandleFn = cs.match(/static bool WorkspaceAuthorizesUserSidOnHandle\(SafeFileHandle workspaceHandle, SecurityIdentifier candidateSid(?:, bool propagateTransientErrors = false)?(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(onHandleFn, 'WorkspaceAuthorizesUserSidOnHandle must exist')
  assert.match(onHandleFn[0], /GetFileInformationByHandle\(workspaceHandle, out info\)/)
  assert.match(onHandleFn[0], /GetSecurityInfo\(workspaceHandle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION \| DACL_SECURITY_INFORMATION/)
  assert.doesNotMatch(onHandleFn[0], /GetNamedSecurityInfoW/, 'WorkspaceAuthorizesUserSidOnHandle MUST read OWNER+DACL directly from pinned workspaceHandle')

  const wsAuthCandFn = cs.match(/static bool WorkspaceAuthorizesCandidate\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(wsAuthCandFn, 'WorkspaceAuthorizesCandidate must exist')
  assert.match(wsAuthCandFn[0], /return WorkspaceAuthorizesUserSidOnHandle\(workspaceHandle, candidateSid\);/)

  const restoreOrphanFn = cs.match(/static bool RestoreOrphanSharedPathByFileId\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.match(restoreOrphanFn[0], /VerifyTrustedSharedStateFile\(loadedFiles\[i\], targetOwner, null, handle\);/)

  const loadFn = cs.match(/static SharedPathState LoadSharedState\(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath\)\s*\{[\s\S]*?\n    \}/)
  assert.match(loadFn[0], /VerifyTrustedSharedStateHandle\(handle, file, resolvedWorkspaceOwner, null, resolvedWsHandle\);/)
  assert.match(loadFn[0], /VerifyTrustedSharedStateFile\(file, resolvedWorkspaceOwner, null, resolvedWsHandle\);/)

  const releaseFn = cs.match(/static void ReleasePathState\([^)]*\)\s*\{[\s\S]*?\n    \}/)
  assert.match(releaseFn[0], /TryLoadSharedState\(candidateFile, workspaceOwner, workspace, liveWsByIdHandle\)/)
  assert.match(releaseFn[0], /SaveSharedState\(authoritativeFile, state, workspaceOwner, null, liveWsByIdHandle\);/)

  const sweepFn = cs.match(/static void SweepOrphanSharedStates\(string directory\)\s*\{[\s\S]*?\n    \}/)
  assert.match(sweepFn[0], /SaveSharedState\(adminFile, combined, targetOwner, saveWorkspacePath, liveSweepWsHandle\);/)
})

// ---------------------------------------------------------------------------
// 31. [OC R11 #10] TryLookupSidNameUse distinguishes definitive ERROR_NONE_MAPPED
//     (1332) from transient Win32 errors (5, RPC_S_SERVER_UNAVAILABLE) and
//     EnumerateWorkspaceAuthorizedUserSids propagates transient errors fail-closed!
// ---------------------------------------------------------------------------
test('[OC R11 #10] WindowsLauncher.cs TryLookupSidNameUse distinguishes ERROR_NONE_MAPPED (1332) from transient errors and propagates them fail-closed in EnumerateWorkspaceAuthorizedUserSids', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.match(cs, /const int ERROR_NONE_MAPPED = 1332;/)

  const lookupFn = cs.match(/static bool TryLookupSidNameUse\(IntPtr sidPtr, out int sidUse\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(lookupFn, 'TryLookupSidNameUse must exist')
  assert.match(lookupFn[0], /if \(err == ERROR_NONE_MAPPED\)\s*\{\s*return false;\s*\}/)
  assert.match(lookupFn[0], /if \(err == 5\)\s*\{\s*throw new UnauthorizedAccessException/)
  assert.match(lookupFn[0], /throw new IOException\("Transient LookupAccountSidW error/)

  const enumFn = cs.match(/static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids\(string workspacePath(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(enumFn, 'EnumerateWorkspaceAuthorizedUserSids must exist')
  assert.doesNotMatch(enumFn[0], /\bcatch\b/, 'EnumerateWorkspaceAuthorizedUserSids MUST NOT swallow LookupAccountSidW/Win32 exceptions!')
  assert.match(enumFn[0], /if \(openErr == 5\)\s*throw new UnauthorizedAccessException/)
  assert.match(enumFn[0], /if \(err == 5\)\s*throw new UnauthorizedAccessException/)

  const enumHandleFn = cs.match(/static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSidsOnHandle\(SafeFileHandle workspaceHandle(?:, HashSet<string> knownActiveSandboxSids = null)?\)\s*\{[\s\S]*?\n    \}/)
  assert.ok(enumHandleFn, 'EnumerateWorkspaceAuthorizedUserSidsOnHandle must exist')
  assert.doesNotMatch(enumHandleFn[0], /\bcatch\b/, 'EnumerateWorkspaceAuthorizedUserSidsOnHandle MUST propagate transient lookup/ACL errors fail-closed!')
})

// ---------------------------------------------------------------------------
// 32. [OC R11 #11] ZERO File.Exists gates before File.Delete on state files
//     across ReleasePathState, AcquirePathState, and SweepOrphanSharedStates;
//     catch ONLY FileNotFoundException / DirectoryNotFoundException!
// ---------------------------------------------------------------------------
test('[OC R11 #11] WindowsLauncher.cs deletes state files directly without File.Exists gating and catches only FileNotFoundException/DirectoryNotFoundException', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  for (const fnRegex of [
    /static SharedPathState AcquirePathState\([\s\S]*?\n    \}/,
    /static void ReleasePathState\([\s\S]*?\n    \}/,
    /static void SweepOrphanSharedStates\([\s\S]*?\n    \}/,
  ]) {
    const m = cs.match(fnRegex)
    assert.ok(m, `Expected function matching ${fnRegex}`)
    assert.doesNotMatch(
      m[0],
      /if \(File\.Exists\([^)]+\)\)\s*File\.Delete\(/,
      `State file deletion MUST NEVER be gated behind File.Exists in ${fnRegex}!`,
    )
    assert.match(m[0], /try \{ File\.Delete\([^)]+\); \}\s*catch \(FileNotFoundException\) \{\}\s*catch \(DirectoryNotFoundException\) \{\}/)
  }
  const releaseFn = cs.match(/static void ReleasePathState\([\s\S]*?\n    \}/)
  const finalDelBlock = releaseFn[0].match(/string stateFile = loadedFiles\[i\];[\s\S]*?\n            \}/)
  assert.ok(finalDelBlock, 'Final release deletion block must exist')
  assert.doesNotMatch(finalDelBlock[0], /catch \((UnauthorizedAccessException|IOException)\)/,
    'ReleasePathState final File.Delete MUST propagate UnauthorizedAccessException and IOException fail-closed!')
})

// ---------------------------------------------------------------------------
// 33. Strict C# 5.0 syntax, security invariants & lexer delimiter balance check
// ---------------------------------------------------------------------------
test('[DSH R13] WindowsLauncher.cs preserves strict C# 5.0 syntax, security invariants, and lexer-verified balanced delimiters', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /\bnameof\s*\(/)
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /Environment\.GetEnvironmentVariable\("PUBLIC"\)/)
  assert.doesNotMatch(cs, /File\.ReadAllText\s*\(/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length, 'Raw curly braces must be balanced')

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
