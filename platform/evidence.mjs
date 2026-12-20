// SPDX-License-Identifier: GPL-3.0-only
import { workspacePath, ordinaryPath, isRealPath, openNoFollow, relativeWithin } from './fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { resolveWorkflowLimits } from 'unitflow-core/limits'
import { createHash, randomUUID } from 'node:crypto'
import { TransactionGraph, canonical, copy, digest, evidenceRefs, GraphError, view } from 'unitflow-core/graph'
import { describe } from 'unitflow-core/rules'

const fail = (code, detail = code) => { throw new GraphError(code, detail) }

function sameDevIno(a, b) {
  if (!a || !b) return false
  if (a.dev === undefined || a.dev === null || a.ino === undefined || a.ino === null) return false
  if (b.dev === undefined || b.dev === null || b.ino === undefined || b.ino === null) return false
  return BigInt(a.dev) === BigInt(b.dev) && BigInt(a.ino) === BigInt(b.ino)
}

function isSingleLinkStat(st) {
  return Boolean(st && (st.nlink === 1n || st.nlink === 1))
}

function lstatSafe(target, { ignoreNotDir = false, bigint = false } = {}) {
  try {
    return fs.lstatSync(target, bigint ? { throwIfNoEntry: false, bigint: true } : { throwIfNoEntry: false })
  } catch (error) {
    if (ignoreNotDir && error?.code === 'ENOTDIR') return undefined
    throw error
  }
}

function flipAsciiCaseName(name) {
  let out = ''
  let changed = false
  for (let i = 0; i < name.length; i++) {
    const code = name.charCodeAt(i)
    if (code >= 65 && code <= 90) {
      out += String.fromCharCode(code + 32)
      changed = true
    } else if (code >= 97 && code <= 122) {
      out += String.fromCharCode(code - 32)
      changed = true
    } else {
      out += name[i]
    }
  }
  return changed ? out : null
}

function foldSegmentForPlatform(seg, platform) {
  if (platform === 'win32') return seg.toLowerCase()
  return seg.normalize('NFC').toLowerCase().normalize('NFC')
}

function splitPathParts(targetPath, api, useWin32Api) {
  const parsed = api.parse(targetPath)
  const rest = parsed.root ? targetPath.slice(parsed.root.length) : targetPath
  const segments = rest.split(useWin32Api ? /[\\/]+/ : '/').filter(Boolean)
  return { root: parsed.root, segments }
}

function foldPathForPlatform(targetPath, platform, useWin32Api) {
  const api = useWin32Api ? path.win32 : path
  const { root, segments } = splitPathParts(targetPath, api, useWin32Api)
  const foldedRoot = useWin32Api ? root.toLowerCase() : root
  return foldedRoot + segments.map(seg => foldSegmentForPlatform(seg, platform)).join(api.sep)
}

function verifyRealPathOrVerifiedAlias(file, platform) {
  if (isRealPath(file)) return { ok: true, path: file }
  const useWin32Api = platform === 'win32' && typeof file === 'string' && !file.startsWith('/')
  const api = useWin32Api ? path.win32 : path
  const real = fs.realpathSync(file)
  const fileParts = splitPathParts(file, api, useWin32Api)
  const realParts = splitPathParts(real, api, useWin32Api)
  const sameRoot = useWin32Api
    ? fileParts.root.toLowerCase() === realParts.root.toLowerCase()
    : fileParts.root === realParts.root
  if (!sameRoot || fileParts.segments.length !== realParts.segments.length) {
    return { ok: false, path: file }
  }
  const stFile = lstatSafe(file, { bigint: true })
  const stReal = lstatSafe(real, { bigint: true })
  if (!stFile || !stReal || stFile.isSymbolicLink() || stReal.isSymbolicLink() || !sameDevIno(stFile, stReal)) {
    return { ok: false, path: file }
  }
  let cursorFile = fileParts.root
  let cursorReal = realParts.root
  for (let i = 0; i < fileParts.segments.length; i++) {
    const fSeg = fileParts.segments[i]
    const rSeg = realParts.segments[i]
    cursorFile = api.join(cursorFile, fSeg)
    cursorReal = api.join(cursorReal, rSeg)
    if (fSeg !== rSeg) {
      if (foldSegmentForPlatform(fSeg, platform) !== foldSegmentForPlatform(rSeg, platform)) {
        return { ok: false, path: file }
      }
      const stF = lstatSafe(cursorFile, { bigint: true })
      const stR = lstatSafe(cursorReal, { bigint: true })
      if (!stF || !stR || stF.isSymbolicLink() || stR.isSymbolicLink() || !sameDevIno(stF, stR)) {
        return { ok: false, path: file }
      }
    }
  }
  return { ok: true, path: real }
}

function probeSingleDirCaseInsensitive(parentDir, api, cache) {
  const dirStat = lstatSafe(parentDir, { ignoreNotDir: true, bigint: true })
  if (!dirStat || dirStat.isSymbolicLink() || !dirStat.isDirectory()) return null
  const cacheKey = `ci:${parentDir}\0${dirStat.dev}:${dirStat.ino}`
  if (cache?.has(cacheKey)) return cache.get(cacheKey)
  let entries
  try {
    entries = fs.readdirSync(parentDir)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return null
    throw error
  }
  const seenFolded = new Map()
  const entrySet = new Set(entries)
  for (const name of entries) {
    if (typeof name !== 'string') continue
    const folded = name.toLowerCase()
    const prev = seenFolded.get(folded)
    if (prev !== undefined && prev !== name) {
      cache?.set(cacheKey, false)
      return false
    }
    seenFolded.set(folded, name)
  }
  const candidates = []
  for (const name of entries) {
    if (typeof name !== 'string' || !name) continue
    if (/[a-zA-Z]/.test(name)) candidates.unshift(name)
    else if (flipAsciiCaseName(name) !== null) candidates.push(name)
  }
  for (const name of candidates) {
    const flipped = flipAsciiCaseName(name)
    if (!flipped || flipped === name) continue
    if (entrySet.has(flipped)) {
      cache?.set(cacheKey, false)
      return false
    }
    const stEntry = lstatSafe(api.join(parentDir, name), { ignoreNotDir: true, bigint: true })
    if (!stEntry) continue
    const stFlipped = lstatSafe(api.join(parentDir, flipped), { ignoreNotDir: true, bigint: true })
    const result = Boolean(stFlipped && sameDevIno(stEntry, stFlipped))
    cache?.set(cacheKey, result)
    return result
  }
  return null
}

function probeSingleDirUnicodeNormalizing(parentDir, api, probeNames, cache) {
  const dirStat = lstatSafe(parentDir, { ignoreNotDir: true, bigint: true })
  if (!dirStat || dirStat.isSymbolicLink() || !dirStat.isDirectory()) return null
  const cacheKey = `unorm:${parentDir}\0${dirStat.dev}:${dirStat.ino}`
  if (cache?.has(cacheKey)) return cache.get(cacheKey)
  let entries
  try {
    entries = fs.readdirSync(parentDir)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return null
    throw error
  }
  const seenNfc = new Map()
  const entrySet = new Set(entries)
  for (const name of entries) {
    if (typeof name !== 'string') continue
    const nfc = name.normalize('NFC')
    const prev = seenNfc.get(nfc)
    if (prev !== undefined && prev !== name) {
      cache?.set(cacheKey, false)
      return false
    }
    seenNfc.set(nfc, name)
  }
  const candidates = []
  const seenCand = new Set()
  const addCand = name => {
    if (typeof name !== 'string' || !name || seenCand.has(name)) return
    if (name.normalize('NFC') === name.normalize('NFD')) return
    seenCand.add(name)
    candidates.push(name)
  }
  for (const name of probeNames) addCand(name)
  for (const name of entries) addCand(name)
  for (const name of candidates) {
    const nfc = name.normalize('NFC')
    const nfd = name.normalize('NFD')
    if (nfc === nfd) continue
    if (entrySet.has(nfc) && entrySet.has(nfd)) {
      cache?.set(cacheKey, false)
      return false
    }
    const stNfc = lstatSafe(api.join(parentDir, nfc), { ignoreNotDir: true, bigint: true })
    const stNfd = lstatSafe(api.join(parentDir, nfd), { ignoreNotDir: true, bigint: true })
    if (!stNfc && !stNfd) continue
    const result = Boolean(stNfc && stNfd && sameDevIno(stNfc, stNfd))
    cache?.set(cacheKey, result)
    return result
  }
  return null
}

function deepestExistingDirectoryUnderRoot(startDir, normRoot, api, platform) {
  let cursor = startDir
  while (cursor) {
    const st = lstatSafe(cursor, { ignoreNotDir: true, bigint: true })
    if (st && !st.isSymbolicLink() && st.isDirectory()) return { dir: cursor, stat: st }
    if (cursor === normRoot || relativeWithin(normRoot, cursor, platform) === null) return null
    const parent = api.dirname(cursor)
    if (parent === cursor) return null
    cursor = parent
  }
  return null
}

function probeCaseInsensitiveChain(startInfo, normRoot, api, platform, cache) {
  let cursor = startInfo.dir
  const baseDev = startInfo.stat.dev
  while (cursor) {
    const st = lstatSafe(cursor, { ignoreNotDir: true, bigint: true })
    if (!st || st.isSymbolicLink() || !st.isDirectory()) break
    if (baseDev !== undefined && st.dev !== undefined && BigInt(st.dev) !== BigInt(baseDev)) break
    const res = probeSingleDirCaseInsensitive(cursor, api, cache)
    if (res !== null) return res
    // Windows NTFS supports per-directory case sensitivity
    // (FILE_CS_FLAG_CASE_SENSITIVE_DIR). Never climb out of an existing
    // directory to borrow case-insensitivity from an ancestor directory.
    if (platform === 'win32') break
    if (cursor === normRoot || relativeWithin(normRoot, cursor, platform) === null) break
    const parent = api.dirname(cursor)
    if (parent === cursor) break
    cursor = parent
  }
  return false
}

function probeUnicodeNormalizingChain(startInfo, normRoot, api, platform, probeNames, cache) {
  let cursor = startInfo.dir
  const baseDev = startInfo.stat.dev
  while (cursor) {
    const st = lstatSafe(cursor, { ignoreNotDir: true, bigint: true })
    if (!st || st.isSymbolicLink() || !st.isDirectory()) break
    if (baseDev !== undefined && st.dev !== undefined && BigInt(st.dev) !== BigInt(baseDev)) break
    const res = probeSingleDirUnicodeNormalizing(cursor, api, probeNames, cache)
    if (res !== null) return res
    if (cursor === normRoot || relativeWithin(normRoot, cursor, platform) === null) break
    const parent = api.dirname(cursor)
    if (parent === cursor) break
    cursor = parent
  }
  return false
}

/**
 * Determine whether two already-validated absolute evidence paths under `root`
 * refer to the same physical file on `platform`, without ever writing probe
 * files and while propagating all transient OS/FS errors.
 */
export function sameEvidencePath(root, pathA, pathB, { platform = process.platform } = {}) {
  if (pathA === pathB) return true
  if (platform !== 'darwin' && platform !== 'win32') return false
  const useWin32Api = platform === 'win32' && typeof root === 'string' && !root.startsWith('/')
  const api = useWin32Api ? path.win32 : path
  const normRoot = useWin32Api ? api.resolve(ordinaryPath(root, 'win32')) : api.resolve(root)
  const normA = useWin32Api ? api.resolve(ordinaryPath(pathA, 'win32')) : api.resolve(pathA)
  const normB = useWin32Api ? api.resolve(ordinaryPath(pathB, 'win32')) : api.resolve(pathB)
  if (normA === normB) return true

  const stA = lstatSafe(normA, { ignoreNotDir: true, bigint: true })
  const stB = lstatSafe(normB, { ignoreNotDir: true, bigint: true })
  if (stA && stB) {
    if (stA.isSymbolicLink() || stB.isSymbolicLink()) fail('PROJECT_SYMLINK_REJECTED')
    if (!stA.isFile() || !stB.isFile()) return false
    if (!isSingleLinkStat(stA) || !isSingleLinkStat(stB)) return false
    if (!sameDevIno(stA, stB)) return false
    if (BigInt(stA.ino) === 0n) {
      return foldPathForPlatform(normA, platform, useWin32Api) === foldPathForPlatform(normB, platform, useWin32Api)
    }
    return true
  }
  if (stA || stB) return false

  const relA = relativeWithin(normRoot, normA, platform)
  const relB = relativeWithin(normRoot, normB, platform)
  if (relA === null || relB === null) return false
  const segsA = relA.split(api.sep).filter(Boolean)
  const segsB = relB.split(api.sep).filter(Boolean)
  if (segsA.length !== segsB.length) return false
  const cache = new Map()
  let cursorA = normRoot
  let cursorB = normRoot
  for (let i = 0; i < segsA.length; i++) {
    const segA = segsA[i]
    const segB = segsB[i]
    const nextA = api.join(cursorA, segA)
    const nextB = api.join(cursorB, segB)
    if (segA !== segB) {
      const dA = lstatSafe(nextA, { ignoreNotDir: true, bigint: true })
      const dB = lstatSafe(nextB, { ignoreNotDir: true, bigint: true })
      if (dA && dB) {
        if (dA.isSymbolicLink() || dB.isSymbolicLink()) fail('PROJECT_SYMLINK_REJECTED')
        if (!sameDevIno(dA, dB)) return false
      } else if (dA || dB) {
        return false
      } else {
        const probeInfo = deepestExistingDirectoryUnderRoot(cursorA, normRoot, api, platform)
        const ci = probeInfo ? probeCaseInsensitiveChain(probeInfo, normRoot, api, platform, cache) : false
        const unorm = probeInfo && platform === 'darwin'
          ? probeUnicodeNormalizingChain(probeInfo, normRoot, api, platform, [segA, segB], cache)
          : false
        let aNorm = unorm ? segA.normalize('NFC') : segA
        let bNorm = unorm ? segB.normalize('NFC') : segB
        if (ci) {
          aNorm = aNorm.toLowerCase()
          bNorm = bNorm.toLowerCase()
        }
        if (aNorm !== bNorm) return false
      }
    }
    cursorA = nextA
    cursorB = nextB
  }
  return true
}

// Preserve the standalone pre-extension default. Callers may opt into a policy.
export function realProjectPath(root, requested, { directory = true, allowMissing = false, singleLink = false, platform = process.platform, canonicalizeCase = true } = {}) {
  const useWin32Api = platform === 'win32' && typeof root === 'string' && !root.startsWith('/')
  const api = useWin32Api ? path.win32 : path
  if (typeof requested !== 'string' || !api.isAbsolute(requested)) fail('ABSOLUTE_PROJECT_PATH_REQUIRED')
  root = workspacePath(root)
  const value = workspacePath(api.resolve(useWin32Api ? ordinaryPath(requested, 'win32') : ordinaryPath(requested)))
  const rel = relativeWithin(root, value, platform)
  if (rel === null) fail('PATH_OUTSIDE_OWN_PROJECT')
  const parts = rel.split(api.sep).filter(Boolean)
  let cursor = root
  for (let i = 0; i < parts.length; i++) {
    cursor = api.join(cursor, parts[i])
    const entry = fs.lstatSync(cursor, { throwIfNoEntry: !allowMissing })
    if (!entry) {
      const parent = api.dirname(cursor)
      if (!fs.statSync(parent).isDirectory()) fail('PROJECT_PATH_TYPE_OR_IDENTITY')
      const verifiedParent = verifyRealPathOrVerifiedAlias(parent, platform)
      if (!verifiedParent.ok) fail('PROJECT_PATH_TYPE_OR_IDENTITY')
      if (canonicalizeCase && verifiedParent.path !== parent) {
        return api.join(verifiedParent.path, ...parts.slice(i))
      }
      return value
    }
    if (entry.isSymbolicLink()) fail('PROJECT_SYMLINK_REJECTED')
  }
  const info = fs.lstatSync(value)
  if (singleLink && !isSingleLinkStat(info)) fail('WORKSPACE_FILE_TYPE_DENIED')
  if (directory ? !info.isDirectory() : !info.isFile()) fail('PROJECT_PATH_TYPE_OR_IDENTITY')
  const verified = verifyRealPathOrVerifiedAlias(value, platform)
  if (!verified.ok) fail('PROJECT_PATH_TYPE_OR_IDENTITY')
  return canonicalizeCase ? verified.path : value
}
export const sessionReference = (sessionId, seq) => `dsh-session:${encodeURIComponent(sessionId)}#event=${seq}`
// Official JSONL toHeaderLine uses delegationDepth ?? 0; a freshly created
// Session may omit this one optional field. Every other header field remains
// part of exact equality; this is not a general projection or subset compare.
export function sameStoredSessionHeader(a, b) {
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) || Array.isArray(b)) return false
  return canonical({ ...a, delegationDepth: a.delegationDepth ?? 0 }) === canonical({ ...b, delegationDepth: b.delegationDepth ?? 0 })
}
function referenceSeq(reference, sessionId) {
  const prefix = `dsh-session:${encodeURIComponent(sessionId)}#event=`
  if (!reference.startsWith(prefix) || !/^\d+$/.test(reference.slice(prefix.length))) fail('EVIDENCE_OTHER_SESSION_OR_FORMAT')
  const value = Number(reference.slice(prefix.length))
  if (!Number.isSafeInteger(value) || value < 0) fail('EVIDENCE_BAD_SEQ')
  return value
}
export function artifactProof(projectRoot, ref, signal, { maxBytes = null, platform = process.platform, canonicalizeCase = true } = {}) {
  if (!ref.sha256) fail('ARTIFACT_SHA_REQUIRED')
  const identity = readArtifactIdentity(projectRoot, ref, signal, { maxBytes, platform, canonicalizeCase })
  if (identity.sha256 !== ref.sha256) fail('ARTIFACT_CHANGED_OR_HASH_MISMATCH', { path: '/sha256', item: ref.ref, reason: 'The declared SHA-256 differs from current file bytes.', expected: ref.sha256, observed: identity.sha256, repair: 'Check the existing evidence and the intended file identity; do not fabricate a hash or silently change the acceptance criterion.' })
  return identity
}
/** Observation of a historically verified deliverable, never current acceptance. */
export function artifactCurrentIdentity(projectRoot, ref, signal, options) {
  if (!ref.sha256) fail('ARTIFACT_SHA_REQUIRED')
  try {
    const identity = readArtifactIdentity(projectRoot, ref, signal, options)
    return { ref: identity.path, acceptedSha256: ref.sha256, currentSha256: identity.sha256,
      status: identity.sha256 === ref.sha256 ? 'UNCHANGED' : 'CHANGED', stat: identity.stat }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
    return { ref: ref.ref, acceptedSha256: ref.sha256, currentSha256: null, status: 'MISSING' }
  }
}
/** Host-only current-byte identity, without an asserted prior hash or acceptance. */
export function readArtifactIdentity(projectRoot, ref, signal, { maxBytes = null, platform = process.platform, canonicalizeCase = true } = {}) {
  if (maxBytes !== null && (!Number.isSafeInteger(maxBytes) || maxBytes < 1)) fail('ARTIFACT_BYTE_POLICY_INVALID')
  const requested = path.isAbsolute(ref.ref) ? ref.ref : path.resolve(projectRoot, ref.ref)
  const file = realProjectPath(projectRoot, requested, { directory: false, platform, canonicalizeCase })
  if (file.toLowerCase().endsWith('.gguf')) fail('MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT')
  const fd = openNoFollow(file, fs.constants.O_RDONLY)
  try {
    const before = fs.fstatSync(fd, { bigint: true })
    if (!before.isFile() || maxBytes !== null && before.size > BigInt(maxBytes)) fail('ARTIFACT_BYTE_LIMIT')
    const hash = createHash('sha256'), buffer = Buffer.alloc(65536)
    let total = 0n
    while (true) {
      signal?.throwIfAborted()
      const bytes = fs.readSync(fd, buffer, 0, buffer.length, null)
      if (!bytes) break
      total += BigInt(bytes); if (total > before.size) fail('ARTIFACT_GREW_DURING_READ')
      hash.update(buffer.subarray(0, bytes))
    }
    const after = fs.fstatSync(fd, { bigint: true }), outside = fs.lstatSync(file, { bigint: true })
    const keys = ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs']
    if (total !== before.size || keys.some(key => before[key] !== after[key] || before[key] !== outside[key])
        || !verifyRealPathOrVerifiedAlias(file, platform).ok) fail('ARTIFACT_CHANGED_OR_HASH_MISMATCH')
    return { kind: 'artifact', refDigest: digest(ref), path: file, sha256: hash.digest('hex'),
      stat: Object.fromEntries(keys.map(key => [key, String(before[key])])) }
  } finally { fs.closeSync(fd) }
}

export function resolveEvidence({ references, state, binding, activeProof, outcome, signal }) {
  const refs = evidenceRefs(references), result = []
  let successfulAfterBegin = 0
  for (const ref of refs) {
    if (ref.kind === 'artifact') { result.push(artifactProof(binding.projectRoot, ref, signal)); continue }
    const seq = referenceSeq(ref.ref, binding.sessionId)
    const proof = state.proofs.find(row => row.seq === seq)
    if (seq < state.ownFrom || !proof || proof.rootResultSeq >= state.lastSeq + 1) fail('EVIDENCE_NOT_OWN_COMMITTED_TOOL_RESULT')
    if (ref.sha256 && ref.sha256 !== proof.eventDigest) fail('EVIDENCE_EVENT_DIGEST_MISMATCH')
    if (activeProof && (seq <= activeProof.beginResultSeq || proof.rootCallSeq <= activeProof.beginResultSeq || proof.rootResultSeq <= activeProof.beginResultSeq))
      fail('ACTIVE_EVIDENCE_MUST_FOLLOW_BEGIN_COMMIT')
    if (outcome === 'complete') {
      if (!activeProof) fail('ACTIVE_BEGIN_PROOF_REQUIRED')
      if (!proof.successful || proof.qualification !== 'SUCCESS' || proof.ownOutcome !== 'UNVERIFIED') fail('FAILED_UNKNOWN_OR_NOT_RUN_CANNOT_COMPLETE')
      successfulAfterBegin++
    }
    result.push({ kind: ref.kind, refDigest: digest(ref), ...copy(proof) })
  }
  if (outcome === 'complete' && successfulAfterBegin < 1) fail('COMPLETE_REQUIRES_ACTUAL_SUCCESSFUL_TOOL_EVIDENCE')
  return result
}

// Each wire describes the signed tests on its own source. A repeated source
// with different tests can have mixed evidence within the target's alternatives.
function sourceTests(expr, key, outcome, negated = false) {
  if (expr.node) return expr.node === key ? [expr.in.includes(outcome) !== negated] : []
  if (expr.not) return sourceTests(expr.not, key, outcome, !negated)
  return (expr.all ?? expr.any).flatMap(term => sourceTests(term, key, outcome, negated))
}

export function formatGraphView(display, plan, pending = null) {
  const parents = new Map(plan.nodes.map(node => [node.id, node.parent]))
  const blocked = new Set(display.pendingButBlocked.filter(node => node.unmetPrerequisites.length).map(node => node.id))
  const choices = rows => pending ? [] : rows.map(({ id, choice }) => ({ id, choice }))
  const labels = Object.fromEntries(plan.nodes.map(n=>[n.key,n.label]))
  const byId = new Map(plan.nodes.map(node => [node.id, node]))
  const states = new Map(display.nodes.map(node => [node.id, node.ruleState]))
  const reference = (from, to) => {
    const outcome = states.get(from)
    if (!['PASS', 'FAILED', 'BLOCK'].includes(outcome)) return 'PENDING'
    const tests = (byId.get(to).rules ?? []).flatMap(row => sourceTests(row.when, byId.get(from).key, outcome))
    return tests.every(Boolean) ? 'MATCH' : tests.some(Boolean) ? 'MIXED' : 'MISS'
  }
  const terminals = new Set(plan.nodes.map(node => node.terminal).filter(Boolean))
  const policy = plan.hierarchy?.version === 2 ? { version: 2, maxDepth: plan.hierarchy.maxGroupDepth } : plan.hierarchy
  return { revision: display.revision, title: display.graph.title,
    ...(plan.hierarchy ? { hierarchy: { ...copy(policy), focusScopeId: display.focusScopeId ?? display.hierarchy.pending?.scopeId
      ?? parents.get(display.active?.nodeId ?? display.legalNext[0]?.id) ?? plan.nodes.find(node => node.parent === null).id,
      pending: copy(display.hierarchy.pending), complete: display.goalReached } } : {}),
    nodes: display.nodes.map(({ id, label, kind, status, disposition, branchState, selectedBranch, terminal, acceptance, gate, ruleState, rules }) => ({
      ...(ruleState ? {ruleState,ruleText:rules.map(row=>row.id+' · '+describe(row.when,labels))} : {}),
      id, label, ...(plan.hierarchy?.version === 2 ? { kind: 'unit', mode: kind === 'container' ? 'planned' : 'direct' } : { kind }),
      status, parent: parents.get(id), ...(disposition === undefined ? {} : { disposition }),
      ...(terminal ? { terminal, acceptance, gate } : {}), ...(terminals.has(id) ? { isTerminal: true } : {}),
      ...(blocked.has(id) && !display.legalNext.some(node => node.id === id) ? { blocked: true } : {}),
      ...(branchState ? { branchState } : {}), ...(selectedBranch ? { selectedBranch } : {}),
    })),
    edges: plan.edges.map(({ from, to, kind, outcome, case: selectedCase }) => ({ from, to, kind,
      ...(kind === 'rule' ? { reference: reference(from, to) } : {}), ...(outcome === undefined ? {} : { outcome }), ...(selectedCase === undefined ? {} : { case: selectedCase }) })),
    active: display.active ? { nodeId: display.active.nodeId, recoveryRequired: display.active.recoveryRequired } : null,
    pending, legalNext: choices(display.legalNext), skipChoices: choices(display.skipChoices) }
}

