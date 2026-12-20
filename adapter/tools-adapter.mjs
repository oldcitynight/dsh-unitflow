// SPDX-License-Identifier: GPL-3.0-only
/**
 * DSH Host Protocol v1 ToolsPort & WorkspacePort implementations.
 *
 * - ToolsPort: exposes DSH native tool catalog & defaults, bridges direct
 *   execution scopes via prepareDirectRuntime + dsh-shims Era 1/2/3 tool
 *   dispatch + native filesystem/shell observation annotations, and delegates
 *   native preplanning to preplanning.mjs.
 * - WorkspacePort: read-only, O_NOFOLLOW, TOCTOU-verified workspace inspection
 *   (path resolution, file stat, UTF-8 text pagination, shallow directory listing,
 *   recursive directory snapshot, ZIP32 streaming inventory, audit image read,
 *   and skill file read).
 */
import { isShellTool } from '../platform/terminal.mjs'
import { workspacePath, isRealPath, openNoFollow, pathContains, relativeWithin } from '../platform/fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { AsyncLocalStorage } from 'node:async_hooks'
import { ToolCallId } from '@deepseek-ai/dsh-llm'
import { validateJsonSchemaValue } from '@deepseek-ai/dsh-tools'
import { canonical, digest } from 'unitflow-core/graph'
import { located } from 'unitflow-core/validation'
import { DynamicContextError, fail } from 'unitflow-core/engine/core.mjs'
import { deepFreeze } from 'unitflow-core/engine/execution/request-policy.mjs'
import { readLocalSource } from 'unitflow-core/engine/policies/context-budget.mjs'
import { ROLE_DIRECTORY, UNITFLOW_ROLE_DIRECTORY } from 'unitflow-core/engine/workflow/roles.mjs'
import { ROLE_PROMPTS_SERVICE, ROLE_TOOLS_SERVICE } from 'unitflow-core/engine/policies/role-policy.mjs'
import { ROLE_MODELS_SERVICE } from 'unitflow-core/engine/policies/role-models.mjs'
import { TOOL_ERROR_POLICY_SERVICE } from 'unitflow-core/engine/policies/tool-error-policy.mjs'
import { isAuditReference } from 'unitflow-core/engine/evidence/audit-artifacts.mjs'
import { DIRECTORY_HASH_SCHEME, directoryDigest } from 'unitflow-core/engine/evidence/directory-digest.mjs'
import dshNativeDefaults from '../policies/dsh-native-tool-defaults.json' with { type: 'json' }
import dshToolErrorPolicy from '../policies/tool-errors.json' with { type: 'json' }
import {
  IMAGE_TOOL,
  nativeLeafImageAvailable,
} from '../image-content.mjs'
import { nativeImageDescription, readAuditImage as dshReadAuditImage } from '../audit-image.mjs'
import { prepareDirectRuntime, TOOL_REQUEST_REJECTIONS } from '../direct-runtime.mjs'
import { runPreplanning } from '../preplanning.mjs'
import { realProjectPath, readArtifactIdentity } from '../artifacts.mjs'
import { createPrivatePathGuard, workflowCredentialFiles } from '../execution-privacy.mjs'
import { maxArchiveBytes, isZipBuffer, zipInventoryBuffer } from '../zip-stream.mjs'
import {
  executeNativeToolCalls,
  isNoopEditError,
  isToolExecutable,
  listToolsInScope,
  resolveExecutableTools,
  TOOL_ALIASES,
} from '../compat/dsh-shims.mjs'

const TEXT_BYTES = 16 * 1024 * 1024

const inside = (root, target, platform = process.platform) =>
  pathContains(workspacePath(root), workspacePath(target), platform)

function traversesAboveBase(relativeInput) {
  let depth = 0
  for (const part of String(relativeInput).replaceAll('\\', '/').split('/')) {
    if (!part || part === '.') continue
    if (part === '..') {
      depth--
      if (depth < 0) return true
    } else {
      depth++
    }
  }
  return false
}

export function resolveWorkspaceTarget(root, allowedRoot, requested, platform = process.platform) {
  const useWin32Api = platform === 'win32' && typeof root === 'string' && !root.startsWith('/')
  const api = useWin32Api ? path.win32 : path
  if (typeof requested !== 'string' || requested.includes('\0')) return null
  if (api.isAbsolute(requested)) return workspacePath(api.resolve(requested))
  if (traversesAboveBase(requested)) return null
  const normalizedRoot = workspacePath(root)
  const normalizedAllowed = workspacePath(allowedRoot)
  if (normalizedAllowed === normalizedRoot) {
    return workspacePath(api.resolve(normalizedRoot, requested))
  }
  const fromRoot = workspacePath(api.resolve(normalizedRoot, requested))
  const fromAllowed = workspacePath(api.resolve(normalizedAllowed, requested))
  if (inside(normalizedAllowed, fromRoot, platform)) {
    const fromRootExists = fs.lstatSync(fromRoot, { throwIfNoEntry: false }) !== undefined
    const fromAllowedExists = fs.lstatSync(fromAllowed, { throwIfNoEntry: false }) !== undefined
    if (fromAllowedExists && !fromRootExists) return fromAllowed
    return fromRoot
  }
  return fromAllowed
}

const relativePosix = (root, file, platform = process.platform) => {
  const rel = relativeWithin(root, file, platform)
  if (rel !== null) return (platform === 'win32' ? rel.split(/[\\/]/).join('/') : rel) || '.'
  return (platform === 'win32' ? path.relative(root, file).split(/[\\/]/).join('/') : path.relative(root, file)) || '.'
}

const sameStat = (a, b) =>
  ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'nlink', 'mode'].every(key => a[key] === b[key])

const rejectLocated = (code, at, reason, extra = {}) => {
  throw located(code, { path: at, reason, ...extra })
}

const slash = value => value.split(path.sep).join('/')
const comparePathEntry = (a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path))
const dirStatFields = ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'mode', 'nlink']
const dirStatIdentity = value => Object.fromEntries(dirStatFields.map(key => [key, String(value[key])]))
const strictProtectedDirName = file => ['.git', '.dsh', '.agents', 'credentials', 'secrets'].includes(path.basename(file).toLowerCase())
  || /^(?:\.env.*|credentials\.json|auth\.json|tokens?\.json)$/i.test(path.basename(file))
  || /\.(?:key|pem|p12)$/i.test(file)
const repositoryProtectedDirName = file => ['.git', '.dsh', '.agents'].includes(path.basename(file).toLowerCase())
  || /^(?:\.env.*|credentials\.json|auth\.json|tokens?\.json)$/i.test(path.basename(file))
const protectedNameMatcher = config => (
  config?.direct?.runtime?.privacyMode === 'repository' ? repositoryProtectedDirName : strictProtectedDirName
)

function truncateHeadTailText(text, maxBytes) {
  if (typeof text !== 'string' || !Number.isInteger(maxBytes) || maxBytes < 1024) return text
  const totalBytes = Buffer.byteLength(text, 'utf8')
  if (totalBytes <= maxBytes) return text
  const buf = Buffer.from(text, 'utf8')
  const headBytes = Math.max(256, Math.floor(maxBytes * 0.45))
  const tailBytes = Math.max(256, Math.floor(maxBytes * 0.45))
  const omitted = Math.max(0, totalBytes - headBytes - tailBytes)
  const head = buf.subarray(0, headBytes).toString('utf8')
  const tail = buf.subarray(buf.length - tailBytes).toString('utf8')
  return `${head}\n\n[... output truncated: ${omitted} middle bytes omitted (${totalBytes} total bytes, cap ${maxBytes} bytes) ...]\n\n${tail}`
}

function applyMaxToolOutputBytes(result, maxBytes) {
  if (!result || typeof result !== 'object' || !Number.isInteger(maxBytes) || maxBytes < 1024) return result
  let changed = false
  const next = { ...result }
  if (typeof next.text === 'string') {
    const capped = truncateHeadTailText(next.text, maxBytes)
    if (capped !== next.text) { next.text = capped; changed = true }
  }
  if (Array.isArray(next.content)) {
    const mapped = next.content.map(block => {
      if (block && typeof block === 'object' && block.type === 'text' && typeof block.text === 'string') {
        const capped = truncateHeadTailText(block.text, maxBytes)
        if (capped !== block.text) { changed = true; return { ...block, text: capped } }
      }
      return block
    })
    if (changed) next.content = mapped
  }
  if (next.value && typeof next.value === 'object') {
    let valChanged = false
    const val = { ...next.value }
    for (const field of ['stdout', 'stderr', 'output', 'content', 'text']) {
      if (typeof val[field] === 'string') {
        const capped = truncateHeadTailText(val[field], maxBytes)
        if (capped !== val[field]) { val[field] = capped; valChanged = true }
      }
    }
    if (valChanged) { next.value = val; changed = true }
  }
  return changed ? next : result
}

/** Read-only POSIX directory snapshot with O_NOFOLLOW/TOCTOU pinning. */
export function dshSnapshotDirectory(config, requested, signal, pathGuard) {
  const platform = config?.platform ?? process.platform
  const reject = (code, file, reason, extra = {}) => {
    throw located(code, { path: '/path', item: file, reason, ...extra })
  }
  if (typeof requested !== 'string' || !requested.trim()) {
    reject('DIRECTORY_PATH_REQUIRED', requested, 'Provide one nonempty project-relative directory path.')
  }
  const projectRoot = workspacePath(fs.realpathSync(config.projectRoot))
  const forbidden = [config.directory, ...(config.direct?.runtime?.privateReadRoots ?? [])].filter(Boolean).map(value => path.resolve(value))
  const allowedRoot = workspacePath(realProjectPath(projectRoot, path.resolve(projectRoot, config.direct?.runtime?.cwd ?? '.'), { directory: true }))
  const candidate = resolveWorkspaceTarget(projectRoot, allowedRoot, requested, platform)
  if (!candidate || !inside(projectRoot, candidate, platform) || !inside(allowedRoot, candidate, platform)) {
    reject('DIRECTORY_OUTSIDE_WORKSPACE', requested, 'The directory is outside this worker workspace.', { workspace: allowedRoot })
  }
  const root = realProjectPath(projectRoot, candidate, { directory: true })
  if (!inside(allowedRoot, root, platform)) {
    reject('DIRECTORY_OUTSIDE_WORKSPACE', requested, 'The directory is outside this worker workspace.', { workspace: allowedRoot })
  }
  const checkGuard = typeof pathGuard === 'function' ? pathGuard : file => pathGuard?.assertPath?.(file)
  const isProtectedName = protectedNameMatcher(config)
  const ensurePublic = file => {
    checkGuard(file)
    const relFromRoot = relativeWithin(projectRoot, file, platform) ?? ''
    if (forbidden.some(folder => inside(folder, file, platform)) || relFromRoot.split(platform === 'win32' ? /[\\/]/ : '/').filter(Boolean).some(isProtectedName)) {
      reject('DIRECTORY_PRIVATE_ENTRY_DENIED', slash(relFromRoot || path.relative(projectRoot, file)), 'This protected entry cannot be included. Select the authorized deliverable subtree; it will not be silently excluded.')
    }
  }
  const entries = [], pins = [], files = [], subdirectories = []
  const walk = folder => {
    signal?.throwIfAborted(); ensurePublic(folder)
    const before = fs.lstatSync(folder, { bigint: true })
    if (!before.isDirectory() || before.isSymbolicLink()) {
      reject('DIRECTORY_NONREGULAR_ENTRY', folder, 'A real directory is required; symbolic links are not followed.')
    }
    entries.push({ path: slash(path.relative(root, folder)), kind: 'directory', mode: Number(before.mode & 0o7777n) })
    pins.push({ file: folder, stat: dirStatIdentity(before) })
    for (const entry of fs.readdirSync(folder, { withFileTypes: true })) {
      const file = path.join(folder, entry.name); ensurePublic(file); signal?.throwIfAborted()
      if (entry.isDirectory()) { subdirectories.push(slash(path.relative(projectRoot, file))); walk(file); continue }
      if (!entry.isFile()) {
        reject('DIRECTORY_NONREGULAR_ENTRY', slash(path.relative(projectRoot, file)), 'Symbolic links and special filesystem entries are not supported; no entry is skipped.')
      }
      const beforeFile = fs.lstatSync(file, { bigint: true })
      if (beforeFile.nlink !== 1n) {
        reject('DIRECTORY_HARDLINK_DENIED', slash(path.relative(projectRoot, file)), 'Hard-linked files cannot be isolated as deliverable evidence.')
      }
      const relative = slash(path.relative(projectRoot, file))
      const identity = readArtifactIdentity(projectRoot, { kind: 'artifact', ref: relative }, signal)
      const after = fs.lstatSync(file, { bigint: true })
      if (canonical(dirStatIdentity(beforeFile)) !== canonical(dirStatIdentity(after))) {
        reject('DIRECTORY_CHANGED_DURING_SNAPSHOT', relative, 'The file changed while its snapshot was being calculated; wait for writers to finish.')
      }
      entries.push({ path: slash(path.relative(root, file)), kind: 'file', mode: Number(after.mode & 0o7777n), sha256: identity.sha256 })
      files.push({ path: relative, sha256: identity.sha256 }); pins.push({ file, stat: dirStatIdentity(after) })
    }
  }
  walk(root)
  for (const pin of pins) {
    signal?.throwIfAborted()
    if (canonical(pin.stat) !== canonical(dirStatIdentity(fs.lstatSync(pin.file, { bigint: true })))) {
      reject('DIRECTORY_CHANGED_DURING_SNAPSHOT', slash(path.relative(projectRoot, pin.file)), 'Directory membership or file identity changed while the snapshot was being calculated.')
    }
  }
  entries.sort(comparePathEntry); files.sort(comparePathEntry); subdirectories.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))
  return {
    path: slash(path.relative(projectRoot, root)) || '.',
    hashScheme: DIRECTORY_HASH_SCHEME,
    sha256: directoryDigest(entries),
    entries,
    files,
    subdirectories,
  }
}

function pageText(text, start, endArg, maxLimit) {
  const count = text.length
  const split = n =>
    n > 0 && n < count
    && /[\uD800-\uDBFF]/.test(text[n - 1])
    && /[\uDC00-\uDFFF]/.test(text[n])
  if (!Number.isInteger(maxLimit) || maxLimit <= 0) {
    rejectLocated(
      'WORKSPACE_PAGE_RANGE_INVALID',
      '/limit',
      'Use a positive integer character limit.',
      { count },
    )
  }
  if (
    !Number.isInteger(start)
    || start < 0
    || start > count
    || split(start)
    || (endArg !== undefined && (!Number.isInteger(endArg) || endArg <= start || split(endArg)))
  ) {
    rejectLocated(
      'WORKSPACE_PAGE_RANGE_INVALID',
      endArg !== undefined && (!Number.isInteger(endArg) || endArg <= start || split(endArg)) ? '/end' : '/start',
      'Use an in-range start and a greater end; do not split a UTF-16 character.',
      { count },
    )
  }
  let end = Math.min(endArg ?? start + maxLimit, start + maxLimit, count)
  if (split(end)) {
    end = end - 1 > start ? end - 1 : end + 1
  }
  return {
    start,
    end,
    count,
    totalLength: count,
    next: end < count ? end : null,
    text: text.slice(start, end),
    offsets: 'UTF-16',
  }
}

function normalizeSchemaDef(def) {
  if (!def) return null
  const params = def.parameters ?? def.inputSchema ?? { type: 'object', properties: {} }
  return {
    name: def.name,
    description: def.description ?? '',
    parameters: structuredClone(params),
    ...(def.deferLoading === true ? { deferLoading: true } : {}),
  }
}

/**
 * Inspect a native DSH tool result and return Core-agnostic observation events
 * and optional batch repairDeferral message, preserving exact direct-channel.mjs
 * semantics across Era 1/2/3 (including dual no-op edit detection).
 */
function annotateNativeToolOutcome({ callId, name, inputArgs, result, execution }) {
  const events = []
  let repairDeferral
  const modules = execution?.facts?.modules ?? []
  const nativeFilesystem = modules.includes('filesystem')

  const missingRead = nativeFilesystem
    && name === 'read'
    && result.isError
    && result.error?.info?.code === 'FS_NOT_FOUND'
  const needsObservation = nativeFilesystem
    && ['write', 'edit'].includes(name)
    && result.isError
    && ['FS_NOT_OBSERVED', 'FS_STALE_VERSION'].includes(result.error?.info?.code)
  const unchangedEdit = nativeFilesystem
    && name === 'edit'
    && result.isError
    && typeof inputArgs?.old_string === 'string'
    && inputArgs.old_string.length > 0
    && inputArgs.old_string === inputArgs.new_string
    && isNoopEditError(result.error)
    && result.value === undefined
    && result.meta === undefined
  const rejectedEdit = nativeFilesystem
    && name === 'edit'
    && result.isError
    && ['FS_EDIT_NOT_FOUND', 'FS_AMBIGUOUS_EDIT'].includes(result.error?.info?.code)
  const shellTimedOut = modules.includes('shell')
    && isShellTool(name)
    && result.value?.kind === 'foreground'
    && result.value.timedOut === true
    && !result.value.aborted

  if (missingRead) {
    events.push({
      type: 'tool/missing-file-observed',
      data: { callId, name: 'read', code: 'FS_NOT_FOUND', effects: 'READ_ONLY', originalErrorRetained: true },
    })
  }
  if (needsObservation) {
    events.push({
      type: 'tool/observation-required',
      data: { callId, name, code: result.error.info.code, effects: 'NOT_EXECUTED', originalErrorRetained: true },
    })
  }
  if (rejectedEdit) {
    events.push({
      type: 'tool/edit-rejected-before-write',
      data: { callId, name, code: result.error.info.code, effects: 'NOT_EXECUTED', originalErrorRetained: true },
    })
  }
  if (unchangedEdit) {
    events.push({
      type: 'tool/edit-rejected-before-write',
      data: {
        callId,
        name: 'edit',
        code: 'FS_EDIT_UNCHANGED_INPUT',
        path: '/arguments/new_string',
        effects: 'NOT_EXECUTED',
        originalErrorRetained: true,
      },
    })
    repairDeferral = `NOT_EXECUTED: the preceding edit (${callId}) supplied identical old_string and new_string. No write occurred. Remaining calls in this batch are deferred; reconsider whether any change is needed and submit only still-needed operations with fresh IDs.`
  }
  if (needsObservation || rejectedEdit) {
    repairDeferral = `NOT_EXECUTED: a preceding native file change (${callId}, ${result.error.info.code}) was rejected before writing. Remaining calls in this batch are deferred. Read the current file and reconsider the change; do not replay successful earlier calls. Submit any still-needed operations as new calls.`
  }
  if (shellTimedOut) {
    events.push({
      type: 'tool/shell-timed-out',
      data: { callId, name, effects: 'POSSIBLE_PARTIAL_EFFECTS', originalResultRetained: true },
    })
    repairDeferral = `NOT_EXECUTED: the preceding command (${callId}) timed out and may have partial effects. Remaining calls in this batch were not dispatched. Inspect the saved output and current artifacts, then choose new calls; do not blindly replay prior writes.`
  }

  return {
    ...result,
    ...(events.length ? { events } : {}),
    ...(repairDeferral ? { repairDeferral } : {}),
    ...(shellTimedOut ? { timedOut: true } : {}),
  }
}

export function createDshToolsAdapter({
  ctx,
  config,
  resolveAgent,
  workflowId = null,
  blobs = null,
  output = null,
  getRoleModels = null,
} = {}) {
  const defaultToolErrorRules = Array.isArray(dshToolErrorPolicy?.rules)
    ? structuredClone(dshToolErrorPolicy.rules)
    : []

  const nativeRoleDefaults = Object.freeze({
    catalog: dshNativeDefaults.nativeTools,
    roles: dshNativeDefaults.nativeRoleDefaults,
  })

  return {
    catalog(scope = {}) {
      const targetAgent = scope?.agent ?? (scope?.sessionId ? resolveAgent?.(scope.sessionId) : null)
      const registeredTools = ctx?.get?.('tools') ? listToolsInScope(ctx, targetAgent) : []
      const liveNativeTools = registeredTools.map(normalizeSchemaDef).filter(Boolean)
      const byName = new Map()
      for (const tool of liveNativeTools) byName.set(tool.name, tool)
      for (const group of dshNativeDefaults.nativeTools) {
        for (const name of group.tools) {
          if (!byName.has(name)) byName.set(name, { name, origin: 'native', family: group.family })
        }
      }
      const catalogNativeTools = [...byName.values()]
      return {
        nativeTools: catalogNativeTools,
        nativeToolCatalog: dshNativeDefaults.nativeTools,
        nativeRoleDefaults,
        defaultToolErrorRules,
        visualEvidenceToolId: IMAGE_TOOL,
        visualEvidenceToolDescription: nativeImageDescription,
        userQuestionToolId: 'ask_user_question',
        nativeLeafImageAvailable: Boolean(ctx && config && nativeLeafImageAvailable(ctx, config)),
        toolAliases: TOOL_ALIASES,
        validateArgs: (schema, value) => validateJsonSchemaValue(schema, value),
        createCallId: raw => ToolCallId(raw),
      }
    },

    async createExecutionScope(spec = {}) {
      const effectiveConfig = spec.config ?? config
      const control = spec.control ?? new AbortController()
      const sourceAgent = spec.sourceAgent ?? (spec.sourceSessionId ? resolveAgent?.(spec.sourceSessionId) : null)
      const runtimeConfigured = spec.runtimeConfigured ?? Boolean(effectiveConfig?.direct?.runtime)
      const record = typeof spec.record === 'function' ? spec.record : () => {}

      let execution = null
      const owned = new AsyncLocalStorage()
      const disposers = []
      const surfaceListeners = new Set()
      let completed = false
      let disposed = false
      let disposePromise = null
      const releaseListeners = () => {
        surfaceListeners.clear()
        for (const dispose of disposers.reverse()) {
          try {
            if (typeof dispose === 'function') dispose()
            else dispose?.dispose?.()
          } catch {}
        }
        disposers.length = 0
        owned.disable()
      }
      const disposeScope = async () => {
        if (disposePromise) return disposePromise
        if (disposed || completed) return
        disposed = true
        disposePromise = (async () => {
          releaseListeners()
          if (execution) await execution.close?.()
        })()
        try {
          return await disposePromise
        } finally {
          disposePromise = null
        }
      }

      try {
        if (runtimeConfigured && spec.assembly) {
          execution = await prepareDirectRuntime({
            ctx,
            config: effectiveConfig,
            assembly: spec.assembly,
            sessionId: spec.sessionId,
            sourceAgent,
            control,
            record,
            resumeState: spec.resumeState,
            sourceReader: spec.sourceReader,
            sharedContext: spec.sharedContext,
            roleExtensions: spec.roleExtensions ?? [],
            reportTools: spec.reportTools ?? [],
            runtimeGuidance: spec.runtimeGuidance ?? (text => text),
            correctionSource: spec.correctionSource ?? false,
            allowedTools: spec.allowedTools ?? effectiveConfig?.allowedTools,
            credentialEnvironment: spec.credentialEnvironment,
          })
        }

        const agent = execution?.agent ?? null
        const toolsService = ctx?.get?.('tools') ?? ctx?.tools
        const agentsService = ctx?.get?.('agents') ?? ctx?.agents
        const coreToolMap = new Map()
        for (const tool of spec.coreTools ?? []) {
          if (tool?.name) coreToolMap.set(tool.name, tool)
        }

        const pinnedDefinitions = new Map()
        const scopedTools = toolsService ? listToolsInScope(ctx, agent) : []
        const toolSchemas = []
        const seenSchemaNames = new Set()

        for (const def of scopedTools) {
          if (!def?.name) continue
          pinnedDefinitions.set(def.name, def)
          if (!seenSchemaNames.has(def.name)) {
            seenSchemaNames.add(def.name)
            toolSchemas.push(normalizeSchemaDef(def))
          }
        }
        for (const name of spec.allowedTools ?? []) {
          if (!pinnedDefinitions.has(name) && toolsService?.get) {
            const def = toolsService.get(name, agent)
            if (def) {
              pinnedDefinitions.set(name, def)
              if (!seenSchemaNames.has(name)) {
                seenSchemaNames.add(name)
                toolSchemas.push(normalizeSchemaDef(def))
              }
            }
          }
        }
        for (const [name, tool] of coreToolMap) {
          if (!seenSchemaNames.has(name)) {
            seenSchemaNames.add(name)
            toolSchemas.push(normalizeSchemaDef(tool))
          }
        }

        // Guard native tool execution boundary identically to direct-channel.mjs toolBridge.
        const denyReason = exec => {
          const current = owned.getStore()
          if (!current) return undefined
          const deny = text => {
            control.abort(new DynamicContextError('DIRECT_TOOL_EXECUTION_CONTRACT_MISMATCH', { detail: text }))
            return text
          }
          if (current.token !== undefined && current.token !== exec.token) {
            return deny('Nested or repeated direct tool dispatch is not permitted')
          }
          current.token ??= exec.token
          if (
            exec.agent !== agent
            || exec.parent !== undefined
            || exec.callId !== current.callId
            || exec.rootCallId !== current.callId
            || exec.name !== current.name
            || canonical(exec.arguments) !== canonical(current.args)
          ) {
            return deny('Direct task tool execution identity changed')
          }
          if (pinnedDefinitions.has(exec.name) && toolsService?.get?.(exec.name, agent) !== pinnedDefinitions.get(exec.name)) {
            return deny('Direct task tool definition changed')
          }
          try {
            execution?.authorize?.(exec.name, exec.arguments)
          } catch (error) {
            if (!TOOL_REQUEST_REJECTIONS.has(error.code)) control.abort(error)
            throw error
          }
          return undefined
        }

        if (typeof toolsService?.guard === 'function') {
          disposers.push(toolsService.guard(denyReason))
        }
        if (typeof ctx?.on === 'function') {
          disposers.push(ctx.on('tools/execute', (exec, next) => {
            if (!owned.getStore()) return next()
            const denied = denyReason(exec)
            if (denied) fail(denied === 'ROLE_TOOL_DENIED' ? denied : 'DIRECT_TOOL_EXECUTION_CONTRACT_MISMATCH')
            deepFreeze(exec.arguments)
            deepFreeze(exec.schema)
            for (const field of ['token', 'name', 'callId', 'rootCallId', 'arguments', 'agent', 'parent', 'schema']) {
              const descriptor = Object.getOwnPropertyDescriptor(exec, field)
              Object.defineProperty(exec, field, {
                value: exec[field],
                writable: false,
                configurable: false,
                enumerable: descriptor?.enumerable ?? false,
              })
            }
            return next()
          }))
          disposers.push(ctx.on('llm/stream', async function* (_request, next) {
            if (owned.getStore()) {
              const error = new DynamicContextError('DIRECT_TOOL_MODEL_CALL_UNSUPPORTED')
              control.abort(error)
              throw error
            }
            yield* next()
          }))
          disposers.push(ctx.on('tools/change', () => {
            const liveTools = ctx.get?.('tools') ?? toolsService
            for (const [name, pinned] of pinnedDefinitions) {
              if (liveTools?.get?.(name, agent) === pinned) continue
              const detail = { code: 'DIRECT_TOOL_REGISTRY_CHANGED', toolId: name }
              for (const listener of surfaceListeners) listener(detail)
              control.abort(new DynamicContextError('DIRECT_TOOL_REGISTRY_CHANGED', { toolId: name }))
              break
            }
          }))
        }

        return {
          scopeId: spec.sessionId ?? agent?.id ?? 'direct-scope',
          agent,
          facts: execution?.facts ?? null,
          nativeModules: execution?.facts?.modules ?? [],
          toolSchemas,
          systemPrompt: execution?.systemPrompt ?? null,
          systemPromptAdditions: execution?.systemPromptAdditions ?? null,
          permissionsSnapshot: execution?.permissions ?? null,

          checkPermissionsChanged() {
            return execution?.permissionUpdate?.() ?? execution?.checkPermissions?.() ?? null
          },

          permissionUpdate() {
            return execution?.permissionUpdate?.() ?? null
          },

          onToolSurfaceInvalidated(listener) {
            if (typeof listener !== 'function') return () => {}
            surfaceListeners.add(listener)
            return () => surfaceListeners.delete(listener)
          },

          precheckTool(name) {
            if (coreToolMap.has(name) && !pinnedDefinitions.has(name)) return
            const pinned = pinnedDefinitions.get(name)
            if (!pinned || toolsService?.get?.(name, agent) !== pinned) {
              fail('DIRECT_TOOL_DEFINITION_CHANGED', { toolId: name })
            }
          },

          async verifyTools(target, signal) {
            const defsMap = target?.definitions instanceof Map ? target.definitions : null
            const names = Array.isArray(target)
              ? target
              : defsMap
                ? [...defsMap.keys()]
                : Array.isArray(target?.assembly?.tools)
                  ? target.assembly.tools
                  : [...pinnedDefinitions.keys()]
            const nativeNames = names.filter(name => {
              if (coreToolMap.has(name) && !pinnedDefinitions.has(name)) return false
              if (!execution && defsMap?.get(name)?.execute === readLocalSource) return false
              return true
            })
            if (!nativeNames.length) return
            const resolved = execution?.resolveTools
              ? {
                  toolSet: await execution.resolveTools(),
                  executable: (toolName, ts) => isToolExecutable(ctx, toolName, agent, ts),
                  dispose: ts => ts?.dispose?.(),
                }
              : await resolveExecutableTools(ctx, agent, { signal: signal ?? control.signal })
            const toolSet = resolved.toolSet
            try {
              for (const name of nativeNames) {
                const pinned = pinnedDefinitions.get(name)
                if (!pinned) fail('TASK_TOOL_NOT_AVAILABLE', { toolId: name })
                const liveExec = typeof resolved.executable === 'function'
                  ? resolved.executable(name, toolSet)
                  : isToolExecutable(ctx, name, agent, toolSet)
                if (liveExec !== pinned) {
                  fail('TASK_TOOL_NOT_AVAILABLE', { toolId: name })
                }
              }
            } finally {
              toolSet?.dispose?.()
            }
          },

          start: (...args) => execution?.start?.(...args),
          preflight: (...args) => execution?.preflight?.(...args),
          authorize: (...args) => execution?.authorize?.(...args),
          assistant: (...args) => execution?.assistant?.(...args),
          toolCall: (...args) => execution?.toolCall?.(...args),
          toolResult: (...args) => execution?.toolResult?.(...args),
          endStep: (...args) => execution?.endStep?.(...args),
          beforeRequest: (...args) => execution?.beforeRequest?.(...args),
          beforeAuxiliaryRequest: (...args) => execution?.beforeAuxiliaryRequest?.(...args),
          checkpoint: (...args) => execution?.checkpoint?.(...args),
          snapshot: (...args) => execution?.snapshot?.(...args),
          residentContext: (...args) => execution?.residentContext?.(...args),
          projectResult: execution?.projectResult
            ? (result, name) => execution.projectResult(result, name)
            : undefined,
          check: (...args) => execution?.check?.(...args),

          async executeTool(call, execMeta = {}) {
            const callId = call.callId ?? call.id
            const name = call.name
            const inputArgs = call.args !== undefined
              ? call.args
              : (typeof call.arguments === 'string' ? JSON.parse(call.arguments) : (call.arguments ?? {}))
            const argsStr = typeof call.arguments === 'string' ? call.arguments : JSON.stringify(inputArgs)
            const signal = execMeta.signal ?? control.signal

            // If this is a pure Core tool not mounted into DSH's native tool registry, execute directly.
            const coreTool = coreToolMap.get(name)
            if (coreTool && !pinnedDefinitions.has(name) && typeof coreTool.execute === 'function') {
              return coreTool.execute(inputArgs, { signal, callId, role: execMeta.role ?? call.role })
            }

            const pinned = pinnedDefinitions.get(name)
            if (!pinned || toolsService?.get?.(name, agent) !== pinned) {
              fail('DIRECT_TOOL_DEFINITION_CHANGED', { toolId: name })
            }

            const ownedCall = { callId, name, args: inputArgs, role: execMeta.role ?? call.role }
            const invoke = async (effectiveSignal = signal) => {
              const resolved = execution?.resolveTools
                ? {
                    toolSet: await execution.resolveTools(),
                    executable: (toolName, ts) => isToolExecutable(ctx, toolName, agent, ts),
                    dispose: ts => ts?.dispose?.(),
                  }
                : await resolveExecutableTools(ctx, agent, { signal: effectiveSignal })

              const toolSet = resolved.toolSet
              try {
                const liveExec = typeof resolved.executable === 'function'
                  ? resolved.executable(name, toolSet)
                  : isToolExecutable(ctx, name, agent, toolSet)
                if (liveExec !== pinned) fail('TASK_TOOL_NOT_AVAILABLE', { toolId: name })
                const settled = await owned.run(ownedCall, () => executeNativeToolCalls(ctx, {
                  calls: [{ id: callId, name, args: inputArgs, arguments: argsStr }],
                  agent,
                  toolSet,
                  signal: effectiveSignal,
                }))
                if (!settled?.results || settled.results.length !== 1 || settled.results[0].callId !== callId) {
                  fail('DIRECT_TOOL_EXECUTION_CONTRACT_MISMATCH')
                }
                return settled.results[0].result
              } finally {
                toolSet?.dispose?.()
              }
            }

            const runWithScope = () => (execution?.runTool ? execution.runTool(invoke) : invoke())
            const rawResult = typeof agentsService?.withoutInitiator === 'function'
              ? await agentsService.withoutInitiator(runWithScope)
              : await runWithScope()

            const cappedResult = applyMaxToolOutputBytes(rawResult, effectiveConfig?.direct?.runtime?.maxToolOutputBytes)

            return annotateNativeToolOutcome({
              callId,
              name,
              inputArgs,
              result: cappedResult,
              execution,
            })
          },

          snapshotChildEvents() {
            return execution?.agent?.session?.snapshotEvents?.() ?? []
          },

          async complete() {
            if (completed || disposed) return
            releaseListeners()
            await execution?.complete?.()
            completed = true
          },

          close: disposeScope,
          dispose: disposeScope,
        }
      } catch (error) {
        try {
          await disposeScope()
        } catch {
          // Preserve the primary setup failure after releasing listeners and closing execution.
        }
        throw error
      }
    },

    async runPreplanner(spec) {
      const preplanningContext = spec.preplanningContext ?? null
      const planningContract = spec.planningContract ?? spec.contract ?? null
      const plannerSessionId = spec.plannerSessionId ?? planningContract?.sessionId ?? preplanningContext?.plannerSessionId
      const historySnapshot = spec.historySnapshot !== undefined
        ? spec.historySnapshot
        : (planningContract && Object.hasOwn(planningContract, 'history') ? planningContract.history : undefined)
      const service = key => ctx?.get?.(key) ?? ctx?.[key]
      const effectiveConfig = preplanningContext?.config ?? spec.config ?? config
      const effectiveWorkflowId = preplanningContext?.workflowId
        ?? spec.workflowId
        ?? planningContract?.workflowId
        ?? workflowId
      const effectiveBlobs = preplanningContext?.host?.storage?.blobs
        ?? preplanningContext?.blobs
        ?? blobs
        ?? null
      const rawOutput = preplanningContext?.output ?? spec.output ?? output ?? null
      const effectiveOutput = rawOutput
        ? Object.freeze({
            ...(typeof rawOutput.nativeEvent === 'function' ? { nativeEvent: (...args) => rawOutput.nativeEvent(...args) } : {}),
            ...(typeof rawOutput.nativeModel === 'function' ? { nativeModel: (...args) => rawOutput.nativeModel(...args) } : {}),
            ...(typeof rawOutput.interrupt === 'function' ? { interrupt: (...args) => rawOutput.interrupt(...args) } : {}),
            ...(typeof rawOutput.publish === 'function' ? { publish: (...args) => rawOutput.publish(...args) } : {}),
          })
        : null
      const effectiveGraphRead = preplanningContext?.graph?.read ?? preplanningContext?.graphRead
      const effectiveUnitLimit = preplanningContext?.graph?.unitLimit ?? preplanningContext?.unitLimit
      const readOnlyRunner = Object.freeze({
        config: effectiveConfig,
        workflowId: effectiveWorkflowId,
        unitWorkflowVersion: preplanningContext?.unitWorkflowVersion ?? planningContract?.unitWorkflowVersion,
        roleDirectory: preplanningContext?.roleDirectory ?? service(ROLE_DIRECTORY) ?? service(UNITFLOW_ROLE_DIRECTORY),
        rolePrompts: preplanningContext?.rolePrompts ?? service(ROLE_PROMPTS_SERVICE),
        roleTools: preplanningContext?.roleTools ?? service(ROLE_TOOLS_SERVICE),
        roleModels: preplanningContext?.roleModels ?? getRoleModels?.() ?? service(ROLE_MODELS_SERVICE),
        toolErrorPolicy: preplanningContext?.toolErrorPolicy ?? service(TOOL_ERROR_POLICY_SERVICE),
        ...(effectiveGraphRead || effectiveUnitLimit ? {
          graph: Object.freeze({
            ...(effectiveGraphRead ? { read: effectiveGraphRead } : {}),
            ...(effectiveUnitLimit ? { unitLimit: effectiveUnitLimit } : {}),
          }),
        } : {}),
        output: effectiveOutput,
        blobs: effectiveBlobs,
        host: preplanningContext?.host ?? {
          storage: { blobs: effectiveBlobs },
          tools: { catalog: scope => this.catalog(scope) },
        },
      })
      const rawOwner = spec.ownerSessionId ?? spec.sessionId ?? spec.owner ?? spec.agent
      const resolvedOwner = typeof rawOwner === 'string'
        ? (resolveAgent?.(rawOwner)
          ?? ctx?.agents?.get?.(rawOwner)
          ?? (typeof ctx?.agents?.list === 'function' ? ctx.agents.list().find(a => a?.id === rawOwner || a?.session?.id === rawOwner) : null)
          ?? rawOwner)
        : rawOwner
      return runPreplanning({
        ctx,
        config: effectiveConfig,
        workflowId: effectiveWorkflowId,
        output: effectiveOutput,
        preplanningContext,
        pauseRequested: preplanningContext?.pauseRequested ?? spec.pauseRequested,
        guidancePending: preplanningContext?.guidancePending ?? spec.guidancePending,
        setActivePlanner: preplanningContext?.setActivePlanner
          ?? spec.setActivePlanner
          ?? (plannerAgent => {
            const orch = ctx?.dynamicContext?.interaction?.orchestrator
            const workflowControl = orch?.running?.get?.(resolvedOwner)
              ?? orch?.running?.get?.(resolvedOwner?.session?.id ?? resolvedOwner?.id)
            if (workflowControl) workflowControl.planner = plannerAgent
          }),
        agent: resolvedOwner,
        owner: resolvedOwner,
        readOnlyRunner,
        signal: spec.signal,
        position: spec.position,
        draft: spec.draft,
        plannerSessionId,
        planningContract,
        historySnapshot,
        resuming: spec.resuming,
        previousLifecycle: spec.previousLifecycle ?? preplanningContext?.previousLifecycle,
        helpers: spec.helpers ?? (spec.validateSubmission ? { validateSubmission: spec.validateSubmission } : null),
      })
    },
  }
}

export function createDshWorkspaceAdapter({ ctx, config, blobs } = {}) {
  const platform = config?.platform ?? process.platform
  const root = workspacePath(fs.realpathSync(config.projectRoot))
  const allowedRoot = workspacePath(realProjectPath(root, path.resolve(root, config.direct?.runtime?.cwd ?? '.'), { directory: true }))
  const storageRoot = config.storageRoot ?? root
  const configuredRoots = [
    config.directory,
    config.storageRoot,
    path.join(storageRoot, '.dsh', 'workflow-witnesses-v1'),
    ...(config.direct?.runtime?.privateReadRoots ?? []),
  ].filter(Boolean)
  const privateRoots = [
    config.directory,
    path.join(storageRoot, '.dsh', 'workflow-witnesses-v1'),
    ...(config.direct?.runtime?.privateReadRoots ?? []),
  ].filter(Boolean)
  const protectedRoots = configuredRoots.filter(p => fs.existsSync(p) && fs.realpathSync(p) !== root)
  const guard = createPrivatePathGuard({
    workspaceRoot: root,
    protectedRoots,
    credentialFiles: workflowCredentialFiles(config, ctx?.get?.('credentials')),
  })

  const isProtectedName = protectedNameMatcher(config)

  function ensurePublic(requested, signal) {
    signal?.throwIfAborted()
    let target
    try {
      target = resolveWorkspaceTarget(root, allowedRoot, requested, platform)
    } catch (error) {
      if (error?.code === 'ELOOP') {
        throw Object.assign(new Error('PROJECT_SYMLINK_REJECTED'), { code: 'PROJECT_SYMLINK_REJECTED', cause: error })
      }
      throw error
    }
    if (!target || !inside(root, target, platform) || !inside(allowedRoot, target, platform)) {
      rejectLocated('WORKSPACE_PATH_OUTSIDE_PROJECT', '/path', 'Choose a path inside this workflow workspace.', {
        item: requested,
        workspace: relativePosix(root, allowedRoot, platform),
      })
    }
    const relFromRoot = relativeWithin(root, target, platform) ?? ''
    if (
      relFromRoot.split(platform === 'win32' ? /[\\/]/ : '/').filter(Boolean).some(isProtectedName)
      || privateRoots.some(p => inside(path.resolve(p), target, platform))
      || configuredRoots.some(p => {
        const value = workspacePath(path.resolve(p))
        return value !== root && inside(root, value, platform) && inside(value, target, platform)
      })
    ) {
      rejectLocated(
        'WORKSPACE_PRIVATE_PATH_DENIED',
        '/path',
        'Workflow stores and private read roots are not public project evidence.',
        { item: requested },
      )
    }
    try {
      guard.assertPath(target)
    } catch (error) {
      if (error?.code === 'ELOOP') {
        throw Object.assign(new Error('PROJECT_SYMLINK_REJECTED'), { code: 'PROJECT_SYMLINK_REJECTED', cause: error })
      }
      throw error
    }
    return target
  }

  function resolvePublicFile(requested, signal) {
    return realProjectPath(root, ensurePublic(requested, signal), { directory: false })
  }

  function observePinnedFile(resolveFile, identityPath, includeBytes = false, maxBytes = Infinity, expectedHash, signal) {
    signal?.throwIfAborted()
    const file = resolveFile()
    const fd = openNoFollow(file, fs.constants.O_RDONLY)
    try {
      const before = fs.fstatSync(fd, { bigint: true })
      if (!before.isFile() || before.nlink !== 1n) {
        rejectLocated('WORKSPACE_FILE_TYPE_DENIED', '/path', 'Only regular files with one link can be inspected.', {
          item: identityPath,
        })
      }
      if (Number.isFinite(maxBytes) && before.size > BigInt(maxBytes)) {
        rejectLocated('WORKSPACE_FILE_TOO_LARGE', '/path', 'The file exceeds the byte limit for this read.', {
          item: identityPath,
          maxBytes,
          bytes: Number(before.size),
        })
      }
      const hash = createHash('sha256')
      const parts = []
      const buffer = Buffer.alloc(65536)
      let total = 0
      for (;;) {
        signal?.throwIfAborted()
        const size = fs.readSync(fd, buffer, 0, buffer.length, null)
        if (!size) break
        total += size
        if (total > Number(before.size)) {
          rejectLocated('WORKSPACE_CHANGED_DURING_READ', '/path', 'The file changed while being read; repeat this read.', {
            item: identityPath,
          })
        }
        hash.update(buffer.subarray(0, size))
        if (includeBytes) parts.push(Buffer.from(buffer.subarray(0, size)))
      }
      const after = fs.fstatSync(fd, { bigint: true })
      const outside = fs.lstatSync(resolveFile(), { bigint: true })
      if (total !== Number(before.size) || !sameStat(before, after) || !sameStat(before, outside) || !isRealPath(file)) {
        rejectLocated('WORKSPACE_CHANGED_DURING_READ', '/path', 'The file changed while being read; repeat this read.', {
          item: identityPath,
        })
      }
      const fileSha256 = hash.digest('hex')
      if (expectedHash && fileSha256 !== expectedHash) {
        rejectLocated(
          'AUDIT_EVIDENCE_CHANGED',
          '/file_path',
          'The file differs from its issued evidence reference. Obtain a new observation.',
          { item: identityPath },
        )
      }
      const identity = {
        path: identityPath,
        kind: 'file',
        fileSha256,
        sha256: fileSha256,
        bytes: total,
        size: total,
        mode: Number(before.mode & 0o7777n),
      }
      return {
        stat: before,
        ref: file,
        identity,
        ...(includeBytes ? { bytes: Buffer.concat(parts) } : {}),
      }
    } finally {
      fs.closeSync(fd)
    }
  }

  function identityPathFor(requested) {
    const resolved = resolveWorkspaceTarget(root, allowedRoot, requested) ?? path.resolve(root, requested)
    const name = relativePosix(root, resolved)
    return isAuditReference(name) ? './' + name : name
  }

  return {
    resolvePublicPath(relPath, { fileOnly = false } = {}) {
      const target = ensurePublic(relPath)
      const directory = !fileOnly && Boolean(fs.lstatSync(target, { throwIfNoEntry: false })?.isDirectory())
      return realProjectPath(root, target, { directory, allowMissing: true, singleLink: fileOnly })
    },

    statFile(relPath) {
      const identityPath = identityPathFor(relPath)
      const { identity, ref } = observePinnedFile(() => resolvePublicFile(relPath), identityPath, false)
      return { ...identity, ref }
    },

    readTextPage(relPath, options = {}) {
      const start = options.start ?? options.offset ?? 0
      const endArg = options.end
      const maxLimit = options.limit ?? 16000
      const paginationRequested = Boolean(options.paginationRequested)
      const file = resolvePublicFile(relPath)
      const identityPath = identityPathFor(relPath)
      const small = fs.statSync(file).size <= TEXT_BYTES
      const { identity, bytes, ref } = observePinnedFile(
        () => resolvePublicFile(relPath),
        identityPath,
        small,
        small ? TEXT_BYTES : Infinity,
      )
      let text
      if (bytes && !bytes.includes(0)) {
        try {
          text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
        } catch {}
      }
      if (text === undefined) {
        return {
          ...identity,
          ref,
          content: small ? 'binary-identity-only' : 'large-file-identity-only',
          next: null,
          ...(paginationRequested
            ? {
                pagination: {
                  applied: false,
                  reason: 'Text pagination is unavailable for this file. Only the whole-file SHA-256 and byte size were verified.',
                },
              }
            : {}),
        }
      }
      return {
        ...identity,
        ref,
        ...pageText(text, start, endArg, maxLimit),
      }
    },

    listDirectory(relPath, options = {}) {
      const folder = realProjectPath(root, ensurePublic(relPath))
      const before = fs.lstatSync(folder, { bigint: true })
      const entries = []
      let excluded = 0
      const handle = fs.opendirSync(folder)
      try {
        for (;;) {
          const entry = handle.readSync()
          if (!entry) break
          const child = path.join(folder, entry.name)
          const st = fs.lstatSync(child)
          if (st.isSymbolicLink()) {
            const relFromRoot = relativeWithin(root, child, platform) ?? ''
            if (
              relFromRoot.split(platform === 'win32' ? /[\\/]/ : '/').filter(Boolean).some(isProtectedName)
              || privateRoots.some(p => pathContains(workspacePath(path.resolve(p)), child, platform))
              || configuredRoots.some(p => {
                const value = workspacePath(path.resolve(p))
                return value !== root && inside(root, value, platform) && pathContains(value, child, platform)
              })
            ) {
              excluded++
              continue
            }
            try {
              guard.assertPath(child)
            } catch (error) {
              if (['WORKSPACE_PRIVATE_PATH_DENIED', 'DIRECT_RUNTIME_PRIVATE_PATH_DENIED'].includes(error.code)) {
                excluded++
                continue
              }
              if (error?.code !== 'ELOOP') throw error
            }
          } else {
            try {
              ensurePublic(child)
            } catch (error) {
              if (['WORKSPACE_PRIVATE_PATH_DENIED', 'DIRECT_RUNTIME_PRIVATE_PATH_DENIED'].includes(error.code)) {
                excluded++
                continue
              }
              throw error
            }
          }
          entries.push({
            name: entry.name,
            kind: st.isSymbolicLink()
              ? 'symlink-not-followed'
              : st.isDirectory()
                ? 'directory'
                : st.isFile()
                  ? 'file'
                  : 'special-not-readable',
            bytes: st.size,
          })
          if (entries.length > 100000) {
            rejectLocated(
              'WORKSPACE_DIRECTORY_TOO_LARGE',
              '/path',
              'Choose a more specific directory; this shallow listing exceeds 100000 entries.',
            )
          }
        }
      } finally {
        handle.closeSync()
      }
      if (!sameStat(before, fs.lstatSync(ensurePublic(relPath), { bigint: true })) || !isRealPath(folder)) {
        rejectLocated('WORKSPACE_CHANGED_DURING_READ', '/path', 'Directory membership changed while listing; repeat this read.')
      }
      entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
      const identity = {
        path: relativePosix(root, folder),
        kind: 'directory',
        listingSha256: digest(entries),
        excludedPrivateEntries: excluded,
        coverage: 'shallow-visible-entry-names-types-sizes-not-recursive-file-content',
      }
      if (options.start !== undefined || options.end !== undefined) {
        const start = options.start ?? 0
        const count = entries.length
        if (start > count || (options.end !== undefined && options.end <= start)) {
          rejectLocated(
            'WORKSPACE_PAGE_RANGE_INVALID',
            options.end !== undefined && options.end <= start ? '/end' : '/start',
            'Use an in-range start and a greater end.',
            { count },
          )
        }
        const end = Math.min(options.end ?? start + 200, start + 200, count)
        return {
          ...identity,
          start,
          end,
          count,
          next: end < count ? end : null,
          entries: entries.slice(start, end),
        }
      }
      return { ...identity, entries }
    },

    async snapshotDirectory(relPath, signal) {
      return dshSnapshotDirectory(config, relPath, signal, guard)
    },

    async inspectZip(relPath, signal) {
      const identityPath = identityPathFor(relPath)
      const { identity, bytes, ref } = observePinnedFile(
        () => resolvePublicFile(relPath, signal),
        identityPath,
        true,
        maxArchiveBytes,
        undefined,
        signal,
      )
      const buf = bytes
      const fileSha256 = identity.fileSha256
      if (!isZipBuffer(buf)) {
        return {
          isZip: false,
          identity,
          ...identity,
          path: identityPath,
          ref,
          sha256: fileSha256,
          size: buf.byteLength,
          entries: [],
        }
      }
      const entries = await zipInventoryBuffer(buf, signal)
      return {
        isZip: true,
        identity,
        ...identity,
        path: identityPath,
        ref,
        sha256: fileSha256,
        size: buf.byteLength,
        entries,
      }
    },

    async readAuditImage(targetPath, route = {}, signal) {
      const modelConfig = {
        ...config,
        ...(route.provider ? { provider: route.provider } : {}),
        ...(route.model ? { model: route.model } : {}),
      }
      const locate = requested => {
        if (route.blobKey && blobs) {
          return {
            file: () => blobs.refFor(route.blobKey),
            identityPath: route.identityPath ?? requested,
            sha256: route.expectedSha256,
          }
        }
        if (route.expectedSha256 && path.isAbsolute(targetPath)) {
          return {
            file: () => targetPath,
            identityPath: route.identityPath ?? requested,
            sha256: route.expectedSha256,
          }
        }
        return {
          file: () => resolvePublicFile(requested, signal),
          identityPath: route.identityPath ?? identityPathFor(requested),
          sha256: route.expectedSha256,
        }
      }
      const observe = (resolveFile, identityPath, includeBytes, maxBytes, expectedHash) => {
        if (route.blobKey && blobs) {
          const bytes = Buffer.from(blobs.readBytes(route.blobKey))
          if (Number.isFinite(maxBytes) && bytes.byteLength > maxBytes) {
            rejectLocated('WORKSPACE_FILE_TOO_LARGE', '/path', 'The file exceeds the byte limit for this read.', {
              item: identityPath,
              maxBytes,
              bytes: bytes.byteLength,
            })
          }
          const fileSha256 = createHash('sha256').update(bytes).digest('hex')
          if (expectedHash && fileSha256 !== expectedHash) {
            rejectLocated('AUDIT_EVIDENCE_CHANGED', '/file_path', 'The file differs from its issued evidence reference.', {
              item: identityPath,
            })
          }
          return {
            identity: { path: identityPath, kind: 'file', fileSha256, bytes: bytes.byteLength },
            ...(includeBytes ? { bytes } : {}),
          }
        }
        return observePinnedFile(resolveFile, identityPath, includeBytes, maxBytes, expectedHash, signal)
      }
      return dshReadAuditImage({ ctx, config: modelConfig }, targetPath, signal, locate, observe)
    },

    async readSkillFile(skillId, relPath) {
      const skills = ctx?.get?.('skills')
      if (skills && typeof skills.read === 'function') {
        try {
          const content = await skills.read(skillId, relPath)
          if (typeof content === 'string') return content
        } catch {}
      }
      if (skills && typeof skills.get === 'function') {
        const entry = skills.get(skillId)
        const filePath = entry?.filePath ?? entry?.path ?? entry?.file
        if (typeof filePath === 'string' && fs.existsSync(filePath)) {
          return fs.promises.readFile(filePath, 'utf8')
        }
      }
      const target = typeof relPath === 'string' ? relPath : skillId
      if (typeof target === 'string' && path.isAbsolute(target) && fs.existsSync(target)) {
        return fs.promises.readFile(target, 'utf8')
      }
      return null
    },
  }
}
