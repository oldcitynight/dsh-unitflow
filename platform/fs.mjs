// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'

export function isWindowsDevice(part) {
  return /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:[ .:]|$)/i.test(part)
}

export function logicalKey(raw, platform) {
  if (typeof raw !== 'string') {
    throw Object.assign(Error('WORKFLOW_STORAGE_INVALID_KEY'), { code: 'WORKFLOW_STORAGE_INVALID_KEY' })
  }
  const preserveBackslash = typeof platform === 'string' && platform !== 'win32'
  const key = preserveBackslash ? raw : raw.replaceAll('\\', '/')
  if (!key || key.split('/').some(p => !p || p === '.' || p === '..' ||
    /[\0:]/.test(p) || isWindowsDevice(p))) {
    throw Object.assign(Error('WORKFLOW_STORAGE_INVALID_KEY'), { code: 'WORKFLOW_STORAGE_INVALID_KEY' })
  }
  return key
}

// Normalize only the DOS-drive and UNC forms of the extended namespace.
export function ordinaryPath(value, platform = process.platform) {
  if (platform !== 'win32') return value
  return value.replaceAll('/', '\\').replace(/^\\\\\?\\UNC\\/i, '\\\\').replace(/^\\\\\?\\(?=[A-Z]:\\)/i, '')
}

// Resolve candidate exact on-disk casings for a path on Windows (or modeled
// case-insensitive volumes), using native realpath and directory-entry walk.
export function resolveDiskCanonicalCase(inputPath, platform = process.platform, probeCache = null) {
  if (typeof inputPath !== 'string' || !inputPath) return []
  const candidates = []
  const add = value => {
    if (typeof value === 'string' && value && !candidates.includes(value)) candidates.push(value)
  }
  add(inputPath)
  if (platform !== 'win32') return candidates

  const useWin32 = !inputPath.startsWith('/')
  const pathApi = useWin32 ? path.win32 : path.posix
  const normalize = value => (useWin32 ? ordinaryPath(value, 'win32') : value)
  const fold = value => {
    const ord = normalize(value)
    return normalize(pathApi.resolve(ord)).toLowerCase()
  }

  const ordinary = normalize(inputPath)
  const resolved = normalize(pathApi.resolve(ordinary))
  add(ordinary)
  add(resolved)
  const targetFold = fold(resolved)

  const addWithDriveVariants = value => {
    add(value)
    if (useWin32 && /^[a-zA-Z]:\\/.test(value)) {
      add(value[0].toUpperCase() + value.slice(1))
      add(value[0].toLowerCase() + value.slice(1))
    }
  }
  addWithDriveVariants(resolved)

  const cachedRealpath = (fn, tag, probe) => {
    if (probeCache) {
      const k = `rp:${tag}:${probe}`
      if (probeCache.has(k)) return probeCache.get(k)
      let res = null
      try { res = normalize(fn(probe)) } catch {}
      probeCache.set(k, res)
      return res
    }
    try { return normalize(fn(probe)) } catch { return null }
  }
  const cachedReaddir = cursor => {
    if (probeCache) {
      const k = `rd:${cursor}`
      if (probeCache.has(k)) return probeCache.get(k)
      try {
        const res = fs.readdirSync(cursor)
        probeCache.set(k, res)
        return res
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR' || isWin32UnreachableUnc(cursor, error)) {
          probeCache.set(k, null)
        }
        return null
      }
    }
    try { return fs.readdirSync(cursor) } catch { return null }
  }

  const seenProbes = new Set()
  for (const probe of [ordinary, resolved]) {
    if (seenProbes.has(probe)) continue
    seenProbes.add(probe)
    if (typeof fs.realpathSync?.native === 'function') {
      const real = cachedRealpath(fs.realpathSync.native, 'native', probe)
      if (real && fold(real) === targetFold) addWithDriveVariants(real)
    }
    if (typeof fs.realpathSync === 'function' && fs.realpathSync !== fs.realpathSync?.native) {
      const real = cachedRealpath(fs.realpathSync, 'std', probe)
      if (real && fold(real) === targetFold) addWithDriveVariants(real)
    }
  }

  // Walk path components via readdirSync to discover on-disk entry casing even
  // when realpathSync.native is unavailable or mocked without case expansion.
  const parsedRoot = pathApi.parse(resolved).root
  if (parsedRoot) {
    const sep = pathApi.sep
    const rest = resolved.slice(parsedRoot.length)
    const segments = rest.split(useWin32 ? /[\\/]+/ : '/').filter(Boolean)
    const rootVariants = useWin32 && /^[a-zA-Z]:\\$/.test(parsedRoot)
      ? [parsedRoot[0].toUpperCase() + parsedRoot.slice(1), parsedRoot[0].toLowerCase() + parsedRoot.slice(1)]
      : [parsedRoot]
    for (const startRoot of rootVariants) {
      let cursor = startRoot
      let matchedAny = false
      let ok = true
      for (const seg of segments) {
        const entries = cachedReaddir(cursor)
        if (!entries) {
          ok = false
          break
        }
        const segLower = seg.toLowerCase()
        const matches = entries.filter(name => typeof name === 'string' && name.toLowerCase() === segLower)
        if (!matches.length) {
          ok = false
          break
        }
        const chosen = matches.length === 1 ? matches[0] : (matches.includes(seg) ? seg : matches[0])
        if (chosen !== seg) matchedAny = true
        cursor = cursor.endsWith(sep) ? cursor + chosen : cursor + sep + chosen
      }
      if (ok && (matchedAny || cursor !== resolved)) {
        addWithDriveVariants(cursor)
        break
      }
    }
  }
  return candidates
}

export function isRealPath(file) {
  if (process.platform !== 'win32') return fs.realpathSync(file) === file
  // A native realpath may expand an 8.3 component or change case. Verify
  // the chain before accepting aliases, then compare full-width file IDs.
  assertDirectoryChain(file)
  const real = fs.realpathSync.native(file)
  const a = fs.lstatSync(file, { bigint: true }), b = fs.lstatSync(real, { bigint: true })
  return a.dev === b.dev && a.ino === b.ino
}

// Expand existing Windows components before applying workspace/private-root
// policy, including for a missing descendant beneath an 8.3 directory alias.
export function workspacePath(file) {
  if (process.platform !== 'win32') return file
  const missing = []
  let current = ordinaryPath(file)
  while (!fs.lstatSync(current, { throwIfNoEntry: false })) {
    const parent = path.dirname(current)
    if (parent === current) return ordinaryPath(file)
    missing.unshift(path.basename(current))
    current = parent
  }
  assertDirectoryChain(current)
  return path.join(ordinaryPath(fs.realpathSync.native(current)), ...missing)
}

function isWin32UnreachableUnc(target, error) {
  return process.platform === 'win32' && error?.code === 'UNKNOWN' && typeof target === 'string' && /^\\\\/.test(target)
}

function statBigIntAbsentAware(target) {
  let st
  try {
    st = fs.statSync(target, { throwIfNoEntry: false, bigint: true })
  } catch (error) {
    if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR' && !isWin32UnreachableUnc(target, error)) throw error
    st = undefined
  }
  if (st) return st
  try {
    const lst = fs.lstatSync(target, { throwIfNoEntry: false, bigint: true })
    if (lst && !lst.isSymbolicLink()) return lst
  } catch (error) {
    if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR' && !isWin32UnreachableUnc(target, error)) throw error
  }
  return undefined
}

function splitResolvedComponents(resolved, api, platform) {
  const parsed = api.parse(resolved)
  const rest = parsed.root ? resolved.slice(parsed.root.length) : resolved
  const segments = rest.split(platform === 'win32' ? /[\\/]+/ : '/').filter(Boolean)
  return { root: parsed.root, segments }
}

function sameExactPrefixSegments(rootInfo, targetInfo, platform) {
  const sameRoot = platform === 'win32'
    ? rootInfo.root.toLowerCase() === targetInfo.root.toLowerCase()
    : rootInfo.root === targetInfo.root
  if (!sameRoot || targetInfo.segments.length < rootInfo.segments.length) return false
  for (let i = 0; i < rootInfo.segments.length; i++) {
    if (rootInfo.segments[i] !== targetInfo.segments[i]) return false
  }
  return true
}

function foldPlatformSegment(value, platform) {
  if (platform === 'darwin') return value.normalize('NFC').toLowerCase().normalize('NFC')
  return value.toLowerCase()
}

function directoryHasCaseCollision(parentDir, platform = process.platform) {
  let entries
  try {
    entries = fs.readdirSync(parentDir)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR' || isWin32UnreachableUnc(parentDir, error)) return false
    throw error
  }
  const seen = new Map()
  for (const name of entries) {
    if (typeof name !== 'string') continue
    const folded = foldPlatformSegment(name, platform)
    const prev = seen.get(folded)
    if (prev !== undefined && prev !== name) return true
    seen.set(folded, name)
  }
  return false
}

export function pathContains(root, target, platform = process.platform) {
  const api = platform === 'win32' ? path.win32 : path.posix
  const rawRoot = api.resolve(ordinaryPath(root, platform))
  const rawTarget = api.resolve(ordinaryPath(target, platform))
  if (platform === 'linux') {
    return rawTarget === rawRoot || rawTarget.startsWith(rawRoot.endsWith(api.sep) ? rawRoot : rawRoot + api.sep)
  }
  const base = foldPlatformSegment(rawRoot, platform)
  const value = foldPlatformSegment(rawTarget, platform)
  if (!(value === base || value.startsWith(base.endsWith(api.sep) ? base : base + api.sep))) {
    return false
  }
  const rootInfo = splitResolvedComponents(rawRoot, api, platform)
  const targetInfo = splitResolvedComponents(rawTarget, api, platform)
  if (sameExactPrefixSegments(rootInfo, targetInfo, platform)) return true

  // Folded containment matched, but at least one prefix segment differs in case
  // or Unicode normalization form. Never conflate distinct case-sensitive NTFS
  // or APFS sibling directories, while honoring macOS NFC/NFD same-inode aliases!
  const usePosixFs = platform === 'win32' && typeof root === 'string' && root.startsWith('/')
  const fsApi = usePosixFs ? path.posix : api
  const fsRootResolved = usePosixFs ? path.posix.resolve(root) : rawRoot
  const fsTargetResolved = usePosixFs ? path.posix.resolve(target) : rawTarget
  const fsRootInfo = splitResolvedComponents(fsRootResolved, fsApi, usePosixFs ? 'linux' : platform)
  const fsTargetInfo = splitResolvedComponents(fsTargetResolved, fsApi, usePosixFs ? 'linux' : platform)
  const targetPrefix = fsTargetInfo.root + fsTargetInfo.segments.slice(0, fsRootInfo.segments.length).join(fsApi.sep)
  const probeMissingSibling = process.platform === platform || (platform === 'win32' && !usePosixFs)

  const stRoot = statBigIntAbsentAware(fsRootResolved)
  const stPrefix = statBigIntAbsentAware(targetPrefix)
  if (stRoot && stPrefix) {
    return stRoot.dev === stPrefix.dev && stRoot.ino === stPrefix.ino
  }
  if ((stRoot || stPrefix) && probeMissingSibling) {
    return false
  }

  let cursor = fsRootInfo.root
  for (let i = 0; i < fsRootInfo.segments.length; i++) {
    const rSeg = fsRootInfo.segments[i]
    const tSeg = fsTargetInfo.segments[i]
    if (rSeg !== tSeg) {
      if (directoryHasCaseCollision(cursor, platform)) return false
      const stR = statBigIntAbsentAware(fsApi.join(cursor, rSeg))
      const stT = statBigIntAbsentAware(fsApi.join(cursor, tSeg))
      if (stR && stT) {
        if (stR.dev !== stT.dev || stR.ino !== stT.ino) return false
      } else if ((stR || stT) && probeMissingSibling) {
        return false
      }
    }
    cursor = fsApi.join(cursor, rSeg)
  }
  return true
}

export function relativeWithin(root, target, platform = process.platform) {
  if (!pathContains(root, target, platform)) return null
  const usePosixFs = platform === 'win32' && typeof root === 'string' && root.startsWith('/')
  const api = platform === 'win32' && !usePosixFs ? path.win32 : path.posix
  const rawRoot = usePosixFs ? path.posix.resolve(root) : api.resolve(ordinaryPath(root, platform))
  const rawTarget = usePosixFs ? path.posix.resolve(target) : api.resolve(ordinaryPath(target, platform))
  const rootInfo = splitResolvedComponents(rawRoot, api, usePosixFs ? 'linux' : platform)
  const targetInfo = splitResolvedComponents(rawTarget, api, usePosixFs ? 'linux' : platform)
  return targetInfo.segments.slice(rootInfo.segments.length).join(api.sep)
}

// Grants on case-sensitive APFS or case-sensitive NTFS must not admit a
// case-variant sibling. Use on-disk identity whenever folded and lexical
// containment disagree.
export function withinWorkspace(root, target, platform = process.platform) {
  if (!pathContains(root, target, platform)) return false
  if (platform === 'linux') return true
  const api = platform === 'win32' ? path.win32 : path.posix
  const rawRoot = api.resolve(ordinaryPath(root, platform))
  const rawTarget = api.resolve(ordinaryPath(target, platform))
  const rootInfo = splitResolvedComponents(rawRoot, api, platform)
  const targetInfo = splitResolvedComponents(rawTarget, api, platform)
  if (sameExactPrefixSegments(rootInfo, targetInfo, platform)) return true
  const usePosixFs = platform === 'win32' && typeof root === 'string' && root.startsWith('/')
  const fsApi = usePosixFs ? path.posix : api
  const fsRootResolved = usePosixFs ? path.posix.resolve(root) : rawRoot
  const fsTargetResolved = usePosixFs ? path.posix.resolve(target) : rawTarget
  const fsRootInfo = splitResolvedComponents(fsRootResolved, fsApi, usePosixFs ? 'linux' : platform)
  const fsTargetInfo = splitResolvedComponents(fsTargetResolved, fsApi, usePosixFs ? 'linux' : platform)
  if (fsTargetInfo.segments.length < fsRootInfo.segments.length) return false
  const prefix = fsTargetInfo.root + fsTargetInfo.segments.slice(0, fsRootInfo.segments.length).join(fsApi.sep)
  const a = statBigIntAbsentAware(fsRootResolved)
  const b = statBigIntAbsentAware(prefix)
  return Boolean(a && b && a.dev === b.dev && a.ino === b.ino)
}

let attributesWithError
function initWindowsAttributes() {
  if (attributesWithError) return
  const kernel = createRequire(import.meta.url)('koffi').load('kernel32.dll')
  const getFileAttributes = kernel.func('uint32_t __stdcall GetFileAttributesW(str16 path)')
  const lastError = kernel.func('uint32_t __stdcall GetLastError()')
  attributesWithError = target => {
    const bits = getFileAttributes(target)
    return bits === 0xffffffff ? { bits, win32: lastError() } : { bits, win32: null }
  }
}

export function assertNoReparse(file, { platform = process.platform, getAttributes } = {}) {
  if (platform !== 'win32') return
  // Junctions and symlinks are visible to lstat. Other reparse tags require
  // FILE_ATTRIBUTE_REPARSE_POINT, which Node's Stats does not expose.
  let res
  if (typeof getAttributes === 'function') {
    res = getAttributes(file)
  } else {
    initWindowsAttributes()
    res = attributesWithError(path.toNamespacedPath(file))
  }
  const bits = typeof res === 'number' ? res : res?.bits
  const win32 = typeof res === 'object' && res !== null ? res.win32 : null
  if (bits === 0xffffffff) {
    if (win32 === 2 || win32 === 3) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, lstat '${file}'`), { code: 'ENOENT', win32 })
    }
    if (win32 === 267) {
      throw Object.assign(new Error(`ENOTDIR: not a directory, lstat '${file}'`), { code: 'ENOTDIR', win32 })
    }
    if (win32 === 5) {
      throw Object.assign(new Error(`EACCES: permission denied, lstat '${file}'`), { code: 'EACCES', win32 })
    }
    throw Object.assign(new Error('Unverified Windows path'), { code: 'ELOOP', ...(win32 !== null ? { win32 } : {}) })
  }
  if (bits & 0x400) {
    throw Object.assign(new Error('Unverified Windows path'), { code: 'ELOOP' })
  }
}

export function assertDirectoryChain(directory, { platform = process.platform, getAttributes } = {}) {
  if (platform !== 'win32') return
  const api = platform === 'win32' && typeof directory === 'string' && !directory.startsWith('/') ? path.win32 : path
  const chain = []
  let ancestor = api.resolve(ordinaryPath(directory, platform))
  while (true) {
    chain.push(ancestor)
    const parent = api.dirname(ancestor)
    if (parent === ancestor) break
    ancestor = parent
  }
  // Check TOP-DOWN so any existing reparse/junction ancestor ALWAYS fails with
  // ELOOP before an absent descendant directory surfaces ENOENT!
  for (let i = chain.length - 1; i >= 0; i--) {
    assertNoReparse(chain[i], { platform, getAttributes })
  }
}

// On Windows use this only in an ACL-protected directory. Node does not expose
// FILE_FLAG_OPEN_REPARSE_POINT. Pin the opened regular file before using it.
export function openNoFollow(file, flags, mode = 0o600, { platform = process.platform, getAttributes } = {}) {
  if (platform !== 'win32') {
    const isWrite = Boolean(flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT))
    if (!isWrite) {
      const prior = fs.lstatSync(file, { throwIfNoEntry: false })
      if (prior) {
        if (prior.isSymbolicLink()) {
          throw Object.assign(new Error(`ELOOP: too many symbolic links encountered, open '${file}'`), { code: 'ELOOP' })
        }
        if (!prior.isFile() && !prior.isDirectory()) {
          throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
        }
      }
    }
    const openFlags = flags | fs.constants.O_NOFOLLOW | (fs.constants.O_NONBLOCK ?? 0)
    const fd = fs.openSync(file, openFlags, mode)
    if (!isWrite) {
      try {
        const stat = fs.fstatSync(fd)
        if (!stat.isFile()) {
          throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
        }
      } catch (error) {
        try { fs.closeSync(fd) } catch {}
        throw error
      }
    }
    return fd
  }
  const reject = () => { throw Object.assign(Error('Unsafe file or reparse point'), { code: 'ELOOP' }) }
  const useWin32Api = typeof file === 'string' && !file.startsWith('/')
  const prior = fs.lstatSync(file, { throwIfNoEntry: false, bigint: true })
  assertDirectoryChain((useWin32Api ? path.win32 : path).dirname(file), { platform, getAttributes })
  if (prior) {
    assertNoReparse(file, { platform, getAttributes })
    if (prior.isSymbolicLink()) reject()
    if (!prior.isFile()) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    }
  }
  if (flags & fs.constants.O_TRUNC) throw new Error('Truncate only after pinning the file')
  const fd = fs.openSync(file, flags, mode)
  try {
    assertNoReparse(file, { platform, getAttributes })
    const opened = fs.fstatSync(fd, { bigint: true }), current = fs.lstatSync(file, { bigint: true })
    if (!current.isFile() || opened.ino !== current.ino || opened.dev !== current.dev ||
        (prior && (prior.ino !== opened.ino || prior.dev !== opened.dev)) ||
        !isRealPath(file)) reject()
    return fd
  } catch (error) { fs.closeSync(fd); throw error }
}

const HOST_IS_WIN32 = process.platform === 'win32'

export function syncDirectory(dir) {
  // Win32 Node exposes FlushFileBuffers for files, but cannot open directory handles.
  if (HOST_IS_WIN32 || process.platform === 'win32') return
  const fd = fs.openSync(dir, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW)
  try { fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
}

let moveWithError
let moveExclusiveWithError
function initWindowsMove() {
  if (moveWithError) return
  const kernel = createRequire(import.meta.url)('koffi').load('kernel32.dll')
  const moveFile = kernel.func('int __stdcall MoveFileExW(str16 source, str16 dest, uint32_t flags)')
  const lastError = kernel.func('uint32_t __stdcall GetLastError()')
  // Koffi saves the Win32 LastErrorValue on native return and restores it
  // on the next synchronous FFI call. Keep those calls adjacent.
  // 9 = MOVEFILE_REPLACE_EXISTING (1) | MOVEFILE_WRITE_THROUGH (8)
  moveWithError = (source, dest) => moveFile(source, dest, 9) ? null : lastError()
  // 8 = MOVEFILE_WRITE_THROUGH only (NO MOVEFILE_REPLACE_EXISTING -> kernel-atomic non-replacing)
  moveExclusiveWithError = (source, dest) => moveFile(source, dest, 8) ? null : lastError()
}
function mapWin32MoveError(win32) {
  const code = { 2: 'ENOENT', 3: 'ENOENT', 5: 'EACCES', 17: 'EXDEV', 32: 'EBUSY', 33: 'EBUSY', 80: 'EEXIST', 183: 'EEXIST' }[win32] ?? 'EIO'
  return Object.assign(Error('MoveFileExW failed (' + win32 + ')'), { code, win32 })
}
function windowsRename(from, to) {
  initWindowsMove()
  // MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH. The latter supplies
  // the Windows durability boundary in lieu of POSIX directory fsync.
  const win32 = moveWithError(path.toNamespacedPath(from), path.toNamespacedPath(to))
  if (win32 !== null) throw mapWin32MoveError(win32)
}
function windowsRenameExclusive(from, to) {
  initWindowsMove()
  for (let attempt = 0; ; attempt++) {
    const win32 = moveExclusiveWithError(path.toNamespacedPath(from), path.toNamespacedPath(to))
    if (win32 === null) return
    const error = mapWin32MoveError(win32)
    if (attempt >= 5 || !['EPERM', 'EBUSY', 'EACCES'].includes(error.code)) throw error
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * 2 ** attempt)
  }
}

const ORIGINAL_RENAME_SYNC = fs.renameSync

function isTestMockedFsFn(current, original) {
  return current !== original && (
    typeof current?.mock === 'object'
    || Boolean(process.env.NODE_TEST_CONTEXT)
  )
}

export function atomicRename(from, to, { platform = process.platform,
  rename = (process.platform === 'win32' && !isTestMockedFsFn(fs.renameSync, ORIGINAL_RENAME_SYNC)) ? windowsRename : fs.renameSync } = {}) {
  for (let attempt = 0; ; attempt++) {
    try { return rename(from, to) } catch (error) {
      if (platform !== 'win32' || attempt >= 5 || !['EPERM', 'EBUSY', 'EACCES'].includes(error.code)) throw error
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * 2 ** attempt)
    }
  }
}

const EXCLUSIVE_LINK_FALLBACK_CODES = new Set(['EXDEV', 'EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS'])
const EXCLUSIVE_RENAME_UNSUPPORTED_CODES = new Set(['EXDEV', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EINVAL'])

const LINUX_RENAMEAT2_PY = [
  'import ctypes, errno, os, platform, sys',
  'src = os.fsencode(sys.argv[1])',
  'dst = os.fsencode(sys.argv[2])',
  'libc = ctypes.CDLL(None, use_errno=True)',
  'AT_FDCWD = -100',
  'RENAME_NOREPLACE = 1',
  "nr_map = {'x86_64': 316, 'amd64': 316, 'aarch64': 276, 'arm64': 276, 'riscv64': 276, 'loongarch64': 276, 'i386': 353, 'i686': 353, 'armv7l': 382, 'armv6l': 382, 'arm': 382, 'ppc64le': 357, 'ppc64': 357, 's390x': 347}",
  "fn = getattr(libc, 'renameat2', None)",
  'if fn is not None:',
  '  fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]',
  '  fn.restype = ctypes.c_int',
  '  rc = fn(AT_FDCWD, src, AT_FDCWD, dst, RENAME_NOREPLACE)',
  'else:',
  '  nr = nr_map.get(platform.machine().lower())',
  '  if nr is None:',
  "    sys.stdout.write('ENOSYS')",
  '    sys.exit(2)',
  '  libc.syscall.restype = ctypes.c_long',
  '  rc = libc.syscall(ctypes.c_long(nr), ctypes.c_int(AT_FDCWD), ctypes.c_char_p(src), ctypes.c_int(AT_FDCWD), ctypes.c_char_p(dst), ctypes.c_uint(RENAME_NOREPLACE))',
  'if rc == 0:',
  '  sys.exit(0)',
  'err = ctypes.get_errno()',
  "sys.stdout.write(errno.errorcode.get(err, f'ERRNO_{err}'))",
  'sys.exit(2)',
].join('\n')

const DARWIN_RENAMEX_PY = [
  'import ctypes, errno, os, sys',
  'src = os.fsencode(sys.argv[1])',
  'dst = os.fsencode(sys.argv[2])',
  "libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)",
  "fn = getattr(libc, 'renamex_np', None)",
  'if fn is None:',
  "  sys.stdout.write('ENOSYS')",
  '  sys.exit(2)',
  'fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]',
  'fn.restype = ctypes.c_int',
  'rc = fn(src, dst, 4)',
  'if rc == 0:',
  '  sys.exit(0)',
  'err = ctypes.get_errno()',
  "sys.stdout.write(errno.errorcode.get(err, f'ERRNO_{err}'))",
  'sys.exit(2)',
].join('\n')

function resolvePython3Candidates(explicitPython) {
  if (explicitPython !== undefined) return explicitPython ? [explicitPython] : []
  const candidates = []
  for (const candidate of ['/opt/homebrew/bin/python3', '/usr/local/bin/python3', '/usr/bin/python3']) {
    if (fs.existsSync(candidate)) candidates.push(candidate)
  }
  return candidates
}

function posixRenameNoReplace(from, to, { platform = process.platform, python } = {}) {
  const script = platform === 'linux'
    ? LINUX_RENAMEAT2_PY
    : (platform === 'darwin' ? DARWIN_RENAMEX_PY : null)
  if (!script) {
    throw Object.assign(new Error(`ENOTSUP: non-replacing atomic rename unsupported on ${platform}`), { code: 'ENOTSUP' })
  }
  const candidates = resolvePython3Candidates(python)
  if (candidates.length === 0) {
    throw Object.assign(new Error('ENOTSUP: python3 helper unavailable for non-replacing atomic rename'), { code: 'ENOTSUP' })
  }
  let lastError = null
  for (const py of candidates) {
    const result = spawnSync(py, ['-IS', '-c', script, from, to], {
      encoding: 'utf8',
      timeout: 15000,
      windowsHide: true,
      env: { LC_ALL: 'C', PATH: '/usr/bin:/bin' },
    })
    if (result.error) {
      lastError = Object.assign(new Error(`ENOTSUP: non-replacing atomic rename helper failed: ${result.error.message}`), {
        code: 'ENOTSUP',
        cause: result.error,
      })
      continue
    }
    if (result.status === 0) return
    const code = (result.stdout || '').trim()
    if (code === 'EEXIST') {
      throw Object.assign(new Error(`EEXIST: destination already exists: ${to}`), { code: 'EEXIST' })
    }
    if (!code) {
      // Helper crashed before emitting an errno (e.g. broken Homebrew shim/binary): try next candidate.
      lastError = Object.assign(new Error(`ENOTSUP: non-replacing atomic rename rejected (${result.status})`), {
        code: 'ENOTSUP',
      })
      continue
    }
    if (EXCLUSIVE_RENAME_UNSUPPORTED_CODES.has(code) || code.startsWith('ERRNO_')) {
      throw Object.assign(new Error(`ENOTSUP: non-replacing atomic rename rejected (${code})`), {
        code: 'ENOTSUP',
      })
    }
    throw Object.assign(new Error(`${code}: non-replacing atomic rename failed for '${to}'`), { code })
  }
  throw lastError ?? Object.assign(new Error('ENOTSUP: python3 helper unavailable for non-replacing atomic rename'), { code: 'ENOTSUP' })
}

function unlinkStaged(file, platform) {
  for (let attempt = 0; ; attempt++) {
    try {
      fs.unlinkSync(file)
      return
    } catch (error) {
      if (error.code === 'ENOENT') return
      const retryable = error.code === 'EBUSY'
        || (platform === 'win32' && ['EPERM', 'EACCES'].includes(error.code))
      if (attempt >= 5 || !retryable) throw error
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * 2 ** attempt)
    }
  }
}

/**
 * Atomically publish an already-staged & fsynced file to `to` WITHOUT EVER
 * overwriting an existing entry at `to` (even if an independent creator raced
 * without holding any application lock) and WITHOUT EVER exposing a partial
 * or zero-byte file at `to`.
 *
 * Tier 1 (POSIX): kernel-atomic `linkSync(from, to)` + unlink staged `from`.
 * Tier 2 (when linkSync throws EXDEV/EPERM/ENOTSUP/EOPNOTSUPP/ENOSYS):
 *   - Linux: real kernel `renameat2(AT_FDCWD, from, AT_FDCWD, to, RENAME_NOREPLACE)`
 *   - Darwin: real kernel `renamex_np(from, to, RENAME_EXCL)`
 *   - Win32: `MoveFileExW(from, to, MOVEFILE_WRITE_THROUGH)` (no REPLACE_EXISTING)
 * Tier 3: if BOTH Tier 1 and Tier 2 are unsupported, remove `from` and FAIL CLOSED
 * with `ENOTSUP`. NEVER falls back to replace-existing rename or byte-by-byte copy.
 */
export function atomicPublishExclusive(from, to, {
  platform = process.platform,
  link = fs.linkSync,
  renameNoReplace,
  python,
  onPublished,
} = {}) {
  assertDirectoryChain(path.dirname(to))
  const srcStat = fs.lstatSync(from)
  if (srcStat.isSymbolicLink() || !srcStat.isFile()) {
    throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  }
  let linked = false
  try {
    link(from, to)
    linked = true
  } catch (error) {
    if (error.code === 'EEXIST') throw error
    if (!EXCLUSIVE_LINK_FALLBACK_CODES.has(error.code)) throw error
  }
  if (linked) {
    onPublished?.()
    unlinkStaged(from, platform)
    syncDirectory(path.dirname(to))
    return
  }
  const doRenameNoReplace = renameNoReplace
    ?? (platform === 'win32'
      ? windowsRenameExclusive
      : (src, dst) => posixRenameNoReplace(src, dst, { platform, python }))
  try {
    doRenameNoReplace(from, to)
  } catch (error) {
    if (error.code === 'EEXIST') throw error
    if (EXCLUSIVE_RENAME_UNSUPPORTED_CODES.has(error.code)) {
      try { unlinkStaged(from, platform) } catch {}
      throw Object.assign(new Error(`ENOTSUP: kernel-atomic exclusive publish unsupported (${error.code})`), {
        code: 'ENOTSUP',
      })
    }
    throw error
  }
  onPublished?.()
  syncDirectory(path.dirname(to))
}
