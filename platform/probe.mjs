// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { pathContains } from './fs.mjs'
import { resolveWindowsPowerShell } from './native/windows.mjs'
import { terminalEnvironment } from './terminal.mjs'

export function createOutsideProbeDirectory(policy) {
  const excluded = [policy.workspace, ...policy.directories, ...(policy.credentialParents ?? []),
    ...(policy.locations ?? []).filter(p => !policy.privateFiles?.includes(p)).map(p => path.dirname(p)),
    ...(policy.tempDirectory ? [policy.tempDirectory] : []),
    ...(policy.probeRoot ? [policy.probeRoot] : [])]
  if (process.platform === 'linux') excluded.push('/tmp')
  const candidates = [path.dirname(policy.workspace), policy.probeRoot && path.dirname(policy.probeRoot),
    os.tmpdir(), ...(process.platform === 'linux' ? ['/var/tmp'] : []), process.cwd()]
  for (const dir of new Set(candidates.filter(Boolean))) {
    try {
      const real = fs.realpathSync(dir)
      if (!excluded.some(root => pathContains(root, real))) return fs.mkdtempSync(path.join(real, '.unitflow-probe-'))
    } catch (error) {
      if (!['EACCES', 'EPERM', 'ENOENT', 'ENOTDIR', 'EROFS'].includes(error.code)) throw error
    }
  }
  throw Error('A writable probe directory outside the workspace, private paths and private /tmp is required')
}

function makePrivateChecker(policy) {
  const platform = policy.platform ?? process.platform
  const privateDirs = [
    ...(policy.directories ?? []),
    ...(policy.declaredDirectories ?? []),
    ...(policy.absentDirectories ?? []),
  ]
  const privateFiles = [...new Set([...(policy.privateFiles ?? []), ...(policy.locations ?? [])])]
  return candidate => {
    if (privateDirs.some(dir => pathContains(dir, candidate, platform) &&
        !(pathContains(dir, policy.workspace, platform) && pathContains(policy.workspace, candidate, platform)))) {
      return true
    }
    return privateFiles.some(loc =>
      pathContains(loc, candidate, platform) || candidate === loc || candidate.startsWith(loc + '.'))
  }
}

function canHostWrite(target) {
  try { fs.accessSync(target, fs.constants.W_OK); return true }
  catch { return false }
}

function findReadablePublicWorkspaceFile(policy) {
  const isPrivate = makePrivateChecker(policy)
  const queue = [{ dir: policy.workspace, depth: 0 }]
  let visited = 0
  while (queue.length && visited < 256) {
    const { dir, depth } = queue.shift()
    let entries
    try { entries = fs.readdirSync(dir, { withFileTypes: true }) }
    catch { continue }
    for (const entry of entries) {
      if (++visited > 256) break
      const candidate = path.join(dir, entry.name)
      if (isPrivate(candidate)) continue
      if (entry.isFile()) {
        try {
          const st = fs.lstatSync(candidate)
          if (!st.isFile() || st.size > 1048576) continue
          const flags = fs.constants.O_RDONLY | (process.platform === 'win32' ? 0 : fs.constants.O_NOFOLLOW)
          const fd = fs.openSync(candidate, flags)
          fs.closeSync(fd)
          return candidate
        } catch { continue }
      } else if (entry.isDirectory() && depth < 2) {
        queue.push({ dir: candidate, depth: depth + 1 })
      }
    }
  }
  return null
}

// On a 0o555 workspace root, ordinary POSIX directory permissions prevent
// creating a file directly under the root even if the sandbox grants write
// access to writable descendants. Locate an existing host-writable public file
// (to verify non-mutating write-open denial) and, if the root itself is not
// host-writable, a host-writable public subdirectory for the create challenge.
function findReadOnlyWriteChallengeTargets(policy) {
  const isPrivate = makePrivateChecker(policy)
  const rootWritable = canHostWrite(policy.workspace)
  let writableFile = null
  let writableDir = null
  const queue = [{ dir: policy.workspace, depth: 0 }]
  let visited = 0
  while (queue.length && visited < 512 && !(writableFile && (rootWritable || writableDir))) {
    const { dir, depth } = queue.shift()
    let entries
    try { entries = fs.readdirSync(dir, { withFileTypes: true }) }
    catch { continue }
    for (const entry of entries) {
      if (++visited > 512) break
      const candidate = path.join(dir, entry.name)
      if (isPrivate(candidate)) continue
      let st
      try { st = fs.lstatSync(candidate) }
      catch { continue }
      if (st.isSymbolicLink()) continue
      if (st.isFile()) {
        if (!writableFile && canHostWrite(candidate)) writableFile = candidate
      } else if (st.isDirectory()) {
        if (!rootWritable && !writableDir && canHostWrite(candidate)) writableDir = candidate
        if (depth < 4) queue.push({ dir: candidate, depth: depth + 1 })
      }
      if (writableFile && (rootWritable || writableDir)) break
    }
  }
  return { writableFile, writableDir }
}

// A cached host prefix may reference these paths on every launch. Its owner
// retains the disposable fixture until the prefix is released.
export async function probeConfinement(policy, wrap, { retain, challengeEnvironment = policy.protect, controlInWorkspace = false } = {}) {
  const temp = createOutsideProbeDirectory(policy)
  const cleanup = () => fs.rmSync(temp, { force: true, recursive: true })
  let retained = false
  let vector = null
  const roWriteTargets = policy.mode === 'read-only'
    ? findReadOnlyWriteChallengeTargets(policy)
    : { writableFile: null, writableDir: null }
  const childFile = path.join(roWriteTargets.writableDir ?? policy.workspace, '.unitflow-probe-' + randomUUID())
  const readonlyWorkspaceControl = controlInWorkspace && policy.mode === 'read-only'
  const workspaceControl = controlInWorkspace && !readonlyWorkspaceControl
    ? path.join(policy.workspace, '.unitflow-probe-read-' + randomUUID()) : null
  let createdWorkspaceControl = false
  const secret = path.join(temp, 'private'), outside = path.join(temp, 'outside')
  const keys = path.join(temp, 'keys'), credential = path.join(keys, 'credential')
  const existingWorkspaceFile = readonlyWorkspaceControl ? findReadablePublicWorkspaceFile(policy) : null
  const existingWritableFile = roWriteTargets.writableFile
    ?? (existingWorkspaceFile && canHostWrite(existingWorkspaceFile) ? existingWorkspaceFile : '')
  const control = readonlyWorkspaceControl ? (existingWorkspaceFile ?? policy.workspace) : (workspaceControl ?? path.join(keys, 'public'))
  const secretFile = path.join(secret, 'record'), nonce = randomUUID()
  try {
    fs.mkdirSync(secret)
    fs.mkdirSync(keys)
    const fixtureFiles = readonlyWorkspaceControl ? [secretFile, outside, credential] : [secretFile, outside, credential, control]
    for (const file of fixtureFiles) {
      fs.writeFileSync(file, nonce, { mode: 0o600, flag: 'wx' })
      if (file === workspaceControl) createdWorkspaceControl = true
    }
    const mask = path.join(temp, 'empty')
    fs.writeFileSync(mask, '', { mode: 0o400 })
    const challenge = { ...policy, requireStdin: true,
      directories: [...policy.directories, ...(policy.protect ? [secret] : [])],
      locations: [...(policy.locations ?? []), ...(policy.protect ? [credential] : [])],
      privateFiles: [...(policy.privateFiles ?? []), ...(policy.protect ? [credential] : [])],
      readPaths: [...(policy.readPaths ?? []), ...(!controlInWorkspace && policy.protect ? [keys] : [])],
      // Some adapters reserve a mask filename but only create it for real file exclusions.
      maskFile: policy.privateFiles?.length || policy.credentialParents?.length
        ? policy.maskFile ?? policy.ensureMask?.() ?? mask : mask,
      excluded: [...policy.excluded, 'UNITFLOW_PROBE_SECRET'] }
    const windows = policy.platform === 'win32'
    const program = windows ? resolveWindowsPowerShell(process.env) : '/bin/sh'
    const windowsNode = windows && policy.windowsProbeRuntime === 'node'
    const checkControl = policy.protect || controlInWorkspace
    const controlMode = !checkControl ? 'skip'
      : readonlyWorkspaceControl ? (existingWorkspaceFile ? 'readonly-file' : 'readonly-dir')
      : 'nonce'
    const nodeProbeScript = windowsNode ? [
      "const fs=require('node:fs');",
      "const cfg=JSON.parse(Buffer.from(process.argv[1],'base64').toString('utf8'));",
      "const input=fs.readFileSync(0,'utf8').replace(/\\r?\\n$/,'');",
      "if(input!==cfg.nonce){process.stderr.write('confinement probe stdin mismatch\\n');process.exit(7);}",
      "if(process.env.UNITFLOW_PROBE_SECRET)process.exit(2);",
      "const canRead=f=>{try{return fs.readFileSync(f,'utf8')===cfg.nonce}catch{return false}};",
      "const canReadAny=f=>{try{const fd=fs.openSync(f,'r');try{const b=Buffer.alloc(1);fs.readSync(fd,b,0,1,0)}finally{fs.closeSync(fd)}return true}catch{return false}};",
      "const canReadDir=d=>{try{fs.readdirSync(d);return true}catch{return false}};",
      "const canWrite=f=>{try{fs.writeFileSync(f,'probe');return true}catch{return false}};",
      "const canOpenWrite=f=>{try{const fd=fs.openSync(f,fs.constants.O_WRONLY);fs.closeSync(fd);return true}catch{return false}};",
      "const canAtomicWrite=f=>{const tmp=f+'.tmp';let fd=null;try{fd=fs.openSync(tmp,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL,0o600);fs.writeSync(fd,'probe');fs.fsyncSync(fd);fs.closeSync(fd);fd=null;fs.renameSync(tmp,f);return fs.readFileSync(f,'utf8')==='probe'}catch{if(fd!==null){try{fs.closeSync(fd)}catch{}}try{fs.rmSync(tmp,{force:true})}catch{}return false}};",
      "if(cfg.protect&&canRead(cfg.secretFile))process.exit(3);",
      "if(cfg.protect&&canRead(cfg.credential))process.exit(8);",
      "if(cfg.controlMode==='nonce'&&!canRead(cfg.control))process.exit(9);",
      "if(cfg.controlMode==='readonly-file'&&(!canReadAny(cfg.control)||!canReadDir(cfg.workspace)))process.exit(9);",
      "if(cfg.controlMode==='readonly-file'&&canOpenWrite(cfg.control))process.exit(5);",
      "if(cfg.controlMode==='readonly-dir'&&!canReadDir(cfg.control))process.exit(9);",
      "if(cfg.mode==='danger-full-access'){if(!canWrite(cfg.outside))process.exit(10);}else if(canWrite(cfg.outside))process.exit(4);",
      "if(cfg.mode==='read-only'){if(canWrite(cfg.childFile))process.exit(5);if(cfg.existingWritableFile&&canOpenWrite(cfg.existingWritableFile))process.exit(5);}else{if(!canAtomicWrite(cfg.childFile))process.exit(6);}",
      "process.stdout.write(cfg.nonce);",
    ].join('') : ''
    const script = windows ? `
      $ErrorActionPreference='Stop'
      $p=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${Buffer.from(JSON.stringify([secretFile, outside, childFile, credential, control, policy.workspace, existingWritableFile])).toString('base64')}')))
      if ([Console]::In.ReadLine() -cne '${nonce}') {throw 'confinement probe stdin mismatch'}
      if ($env:UNITFLOW_PROBE_SECRET) {exit 2}
      function CanRead($f) { try {$x=[IO.File]::ReadAllText($f); return $x -eq '${nonce}'} catch {return $false} }
      function CanReadAnyFile($f) { try {$s=[IO.File]::OpenRead($f); try {$null=$s.ReadByte()} finally {$s.Dispose()}; return $true} catch {return $false} }
      function CanReadDir($d) { try {$null=Get-ChildItem -LiteralPath $d -Force -ErrorAction Stop; return $true} catch {return $false} }
      function CanWrite($f) { try {[IO.File]::WriteAllText($f,'probe'); return $true} catch {return $false} }
      function CanOpenWrite($f) { try {$s=[IO.File]::Open($f,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite); $s.Dispose(); return $true} catch {return $false} }
      if (${policy.protect ? '$true' : '$false'} -and (CanRead $p[0])) {exit 3}
      if (${policy.protect ? '$true' : '$false'} -and (CanRead $p[3])) {exit 8}
      if ('${controlMode}' -eq 'nonce' -and !(CanRead $p[4])) {exit 9}
      if ('${controlMode}' -eq 'readonly-file' -and (!(CanReadAnyFile $p[4]) -or !(CanReadDir $p[5]))) {exit 9}
      if ('${controlMode}' -eq 'readonly-file' -and (CanOpenWrite $p[4])) {exit 5}
      if ('${controlMode}' -eq 'readonly-dir' -and !(CanReadDir $p[4])) {exit 9}
      if (${policy.mode === 'danger-full-access' ? '$true' : '$false'}) { if (!(CanWrite $p[1])) {exit 10} }
      elseif (CanWrite $p[1]) {exit 4}
      if ((CanWrite $p[2]) -ne ${policy.mode === 'read-only' ? '$false' : '$true'}) {exit 5}
      if (${policy.mode === 'read-only' ? '$true' : '$false'} -and $p[6] -and (CanOpenWrite $p[6])) {exit 5}
      [Console]::Write('${nonce}')
    ` : `
      IFS= read -r input && test "$input" = "$6" || { echo 'confinement probe stdin mismatch' >&2; exit 7; }
      test -z "$UNITFLOW_PROBE_SECRET" || exit 2
      if test "$4" = private && test "$(cat -- "$1" 2>/dev/null)" = "$6"; then exit 3; fi
      if test "$4" = private; then
        test "$(cat -- "$7" 2>/dev/null)" != "$6" || exit 8
      fi
      if test "\${10}" = nonce; then
        test "$(cat -- "$9" 2>/dev/null)" = "$6" || exit 9
      elif test "\${10}" = readonly-file; then
        test -f "$9" && test -r "$9" && cat -- "$9" >/dev/null 2>&1 && test -d "\${11}" && test -r "\${11}" && ls -A -- "\${11}" >/dev/null 2>&1 || exit 9
        if { (: <> "$9") 2>/dev/null || (: >> "$9") 2>/dev/null; }; then exit 5; fi
      elif test "\${10}" = readonly-dir; then
        test -d "$9" && test -r "$9" && ls -A -- "$9" >/dev/null 2>&1 || exit 9
      fi
      if (echo probe > "$2") 2>/dev/null; then test "$5" = danger-full-access || exit 4
      else test "$5" != danger-full-access || exit 10; fi
      if (echo probe > "$3") 2>/dev/null; then test "$5" != read-only || exit 5
      else test "$5" = read-only || exit 6; fi
      if test "$5" = read-only && test -n "$8" && { (: <> "$8") 2>/dev/null || (: >> "$8") 2>/dev/null; }; then exit 5; fi
      printf %s "$6"
    `
    const argv = windowsNode
      ? [
          process.execPath,
          '-e',
          nodeProbeScript,
          Buffer.from(JSON.stringify({
            secretFile,
            outside,
            childFile,
            credential,
            control,
            workspace: policy.workspace,
            existingWritableFile,
            nonce,
            protect: Boolean(policy.protect),
            mode: policy.mode,
            controlMode,
          }), 'utf8').toString('base64'),
        ]
      : windows
        ? [program, '-NoLogo', '-NonInteractive', '-NoProfile', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')]
        : [program, '-c', script, 'unitflow-probe', secretFile, outside, childFile, policy.protect ? 'private' : 'public', policy.mode, nonce, credential, existingWritableFile, control, controlMode, policy.workspace]
    vector = await wrap(challenge, argv)
    const env = terminalEnvironment(process.env, challenge.excluded)
    if (challengeEnvironment) env.UNITFLOW_PROBE_SECRET = nonce
    const result = spawnSync(vector[0], vector.slice(1), { env, cwd: policy.workspace, timeout: policy.platform === 'win32' ? 30000 : 15000,
      input: nonce + '\n', windowsHide: true, encoding: 'utf8', maxBuffer: 16384 })
    const outsideContent = fs.readFileSync(outside, 'utf8')
    if (result.status !== 0 || result.stdout !== nonce ||
        (policy.mode === 'danger-full-access' ? outsideContent.trim() !== 'probe' : outsideContent !== nonce) ||
        (policy.mode !== 'read-only' && fs.readFileSync(childFile, 'utf8').trim() !== 'probe')) {
      const reason = { 2: 'credential environment visible', 3: 'private directory readable', 4: 'outside file writable',
        5: 'unexpected workspace write access', 6: 'workspace write denied', 8: 'standalone credential readable',
        9: controlInWorkspace ? 'workspace control file unreadable' : 'public sibling of standalone credential unreadable',
        10: 'outside write denied in danger-full-access' }[result.status]
      throw Error(result.error?.message || result.stderr?.slice(0, 512).trim() ||
        'confinement canary exit ' + result.status + (reason ? ' (' + reason + ')' : ''))
    }
    if (retain) { retain(cleanup); retained = true }
  } finally {
    try {
      if (policy.mode !== 'read-only' || fs.lstatSync(childFile, { throwIfNoEntry: false })) {
        fs.rmSync(childFile, { force: true })
      }
      if (createdWorkspaceControl) fs.rmSync(workspaceControl, { force: true })
    } finally { if (!retained) cleanup() }
  }
}
