// SPDX-License-Identifier: GPL-3.0-only
/**
 * Single-codebase DSH runtime compatibility shims spanning 0.1.7-rc.2 .. 0.3.0-rc.1.
 *
 * Every version-specific Cordis / DSH API adaptation lives here so the rest of
 * dsh-unitflow (and UnitFlowCore) stays completely free of DSH release branches.
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { scopeChainOf } from '@deepseek-ai/dsh-scope'
import { ToolCallId } from '@deepseek-ai/dsh-llm'
import * as DshSession from '@deepseek-ai/dsh-session'
import * as DshTools from '@deepseek-ai/dsh-tools'
import { checkedTool } from 'unitflow-core/validation'

// DSH >= 0.2.3-alpha.4 / 0.3.0-rc.1 split Session, Sessions (SessionStore), and
// appendPluginRecord out of @deepseek-ai/dsh-session into @deepseek-ai/dsh-session-store
// while keeping session contracts/event types (e.g. KNOWN_SESSION_EVENT_TYPES) in
// @deepseek-ai/dsh-session. Load dsh-session-store when present and fall back to
// dsh-session on <= 0.2.3-alpha.3.
let DshSessionStore = null
try {
  DshSessionStore = await import('@deepseek-ai/dsh-session-store')
} catch {
  DshSessionStore = null
}

let DshSessionData = null
try {
  DshSessionData = await import('@deepseek-ai/dsh-session-data')
} catch {
  DshSessionData = null
}

let DshSessionDataPersisted = null
try {
  DshSessionDataPersisted = await import('@deepseek-ai/dsh-session-data-persisted')
} catch {
  DshSessionDataPersisted = null
}

export const SESSION_STORE_PACKAGE = DshSessionStore?.Session
  ? '@deepseek-ai/dsh-session-store'
  : '@deepseek-ai/dsh-session'

export const SessionStorePlugin = DshSessionStore?.default ?? DshSession.default ?? DshSessionStore?.SessionStore
export const SessionDataPlugin = DshSessionDataPersisted?.default ?? null
export const SessionsPlugin = SessionStorePlugin && SessionDataPlugin
  ? {
      name: 'unitflow-sessions-compat',
      apply(ctx) {
        ctx.plugin(SessionStorePlugin)
        ctx.plugin(SessionDataPlugin)
      },
    }
  : SessionStorePlugin
export const SessionClass = DshSessionStore?.Session ?? DshSession.Session
export const nativeAppendPluginRecord = DshSessionStore?.appendPluginRecord ?? DshSession.appendPluginRecord

/** Resolve AgentLoop plugin config across <= 0.2.3-alpha.3 ({ agents: [] }) and >= 0.3.0-rc.1 (agents: z.never()). */
export function resolveAgentLoopPluginConfig(agentLoopPlugin) {
  if (agentLoopPlugin?.Config?.dict?.agents?.type === 'never') {
    return undefined
  }
  return { agents: [] }
}

/** Construct a detached in-memory Session across <= 0.2.3-alpha.3 (Session.create) and >= 0.2.3-alpha.4 (Session.fromData + ArraySessionData). */
export function createSessionCompat(id, seed = [], header = undefined, inheritedEventCount = 0, options = {}) {
  if (typeof SessionClass?.create === 'function') {
    return SessionClass.create(id, seed, header, inheritedEventCount)
  }
  if (typeof SessionClass?.fromData === 'function' && DshSessionData?.ArraySessionData) {
    const hasFullHeader = Boolean(
      header
      && typeof header === 'object'
      && typeof header.id === 'string'
      && header.formatVersion !== undefined,
    )
    const normalizedHeader = hasFullHeader
      ? header
      : DshSession.buildSessionHeader(id, header && typeof header === 'object' ? header : undefined)
    const events = Array.isArray(seed) ? seed : []
    const inherited = Number.isInteger(inheritedEventCount) && inheritedEventCount >= 0 ? inheritedEventCount : 0
    const log = DshSession.checkSessionLog(normalizedHeader.id, normalizedHeader, events, inherited, 'snapshot')
    const fallbackSessionData = {
      getState: () => undefined,
      getStates: () => ({}),
    }
    const service = options?.sessionData
      ?? options?.ctx?.get?.('sessionData')
      ?? options?.projectionRegistry?.ctx?.get?.('sessionData')
      ?? options?.projectionRegistry?.ctx?.sessionData
      ?? fallbackSessionData
    const data = new DshSessionData.ArraySessionData(log, service)
    return SessionClass.fromData(data, {
      mode: options?.mode ?? 'create',
      projections: options?.projections ?? [],
    })
  }
  throw new Error('SESSION_CREATE_UNSUPPORTED')
}

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

export const TOOL_REGISTRY_ERAS = Object.freeze({
  ERA1: 'era1', // >= 0.2.3-alpha.3 (@deepseek-ai/dsh-tools/pipeline NativeToolRegistry / ToolStep.capture / setRoot / getAll / toolStep)
  ERA2: 'era2', // 0.2.2-alpha.2 .. 0.2.3-alpha.2 (@deepseek-ai/dsh-tool-executor-native / tools.resolve / toolSet)
  ERA3: 'era3', // <= 0.2.1-rc.5 (tools.presentAs('native') / single-call tools.execute / sync agents.create)
})

const installedRootObservations = new WeakSet()
let cachedToolsPipeline = undefined

async function loadToolsPipeline() {
  if (cachedToolsPipeline !== undefined) return cachedToolsPipeline
  try {
    cachedToolsPipeline = await import('@deepseek-ai/dsh-tools/pipeline')
  } catch {
    cachedToolsPipeline = null
  }
  return cachedToolsPipeline
}

// ---------------------------------------------------------------------------
// 1. Tool registry / native executor era (0.1.7-rc.2 .. 0.2.3-alpha.3)
// ---------------------------------------------------------------------------

export function detectToolRegistryEra(ctx, options = {}) {
  if (options?.pipeline?.NativeToolRegistry || options?.pipeline?.ToolStep) {
    return TOOL_REGISTRY_ERAS.ERA1
  }
  const tools = ctx?.get?.('tools') ?? ctx?.tools
  const nativeTools = ctx?.get?.('nativeTools') ?? ctx?.get?.('toolPipeline')
  if (
    nativeTools
    || typeof tools?.setRoot === 'function'
    || typeof tools?.getAll === 'function'
    || typeof tools?.toolStep === 'function'
    || Boolean(tools?.nativeRegistry)
  ) {
    return TOOL_REGISTRY_ERAS.ERA1
  }
  if (typeof tools?.resolve === 'function' || typeof tools?.executable === 'function') {
    return TOOL_REGISTRY_ERAS.ERA2
  }
  return TOOL_REGISTRY_ERAS.ERA3
}

/** Handle both sync (<= 0.2.1-rc.5) and async (>= 0.2.2-alpha.2) agents.create(). */
export async function createAgentCompat(agents, options) {
  return Promise.resolve(agents.create(options))
}

export async function resolveToolsPluginConfig({ toolsPlugin, pipeline, nativeExecutorLoader } = {}) {
  const resolvedPipeline = pipeline !== undefined ? pipeline : await loadToolsPipeline()
  if (resolvedPipeline?.NativeToolRegistry) {
    return undefined
  }
  const loadNative = typeof nativeExecutorLoader === 'function'
    ? nativeExecutorLoader
    : () => import('@deepseek-ai/dsh-tool-executor-native')
  try {
    const mod = await loadNative()
    if (mod) return undefined
  } catch {
    // Era 3 (<= 0.2.1-rc.5): neither NativeToolRegistry nor dsh-tool-executor-native is available.
  }
  if (toolsPlugin?.Config?.dict?.mode?.type === 'never') {
    return undefined
  }
  return { mode: 'native' }
}

export async function installNativeExecutor(agentCtx, options = {}) {
  const era = options.era ?? detectToolRegistryEra(agentCtx, options)
  let isRoot = options.isRoot
  if (isRoot === undefined) {
    try {
      if (agentCtx?.root) {
        isRoot = agentCtx.root === agentCtx
      } else if (agentCtx?.fiber?.ctx) {
        isRoot = agentCtx.fiber.ctx === agentCtx
      } else {
        isRoot = false
      }
    } catch {
      isRoot = false
    }
  }
  if (era === TOOL_REGISTRY_ERAS.ERA1) {
    const pipeline = options.pipeline !== undefined ? options.pipeline : await loadToolsPipeline()
    if (pipeline?.NativeToolRegistry) {
      const nativeRootPlugin = {
        name: 'dynamic-context-native-root',
        inject: ['tools'],
        apply(ctx) {
          ctx.tools.setRoot(new pipeline.NativeToolRegistry())
        },
      }
      if (typeof agentCtx?.plugin === 'function') {
        await Promise.resolve(agentCtx.plugin(nativeRootPlugin, options.pluginOptions))
        return { era: TOOL_REGISTRY_ERAS.ERA1, installed: true, source: '@deepseek-ai/dsh-tools/pipeline', pipeline }
      }
      const tools = agentCtx?.get?.('tools') ?? agentCtx?.tools
      if (typeof tools?.setRoot === 'function') {
        tools.setRoot(new pipeline.NativeToolRegistry())
        return { era: TOOL_REGISTRY_ERAS.ERA1, installed: true, source: '@deepseek-ai/dsh-tools/pipeline', pipeline }
      }
      return { era: TOOL_REGISTRY_ERAS.ERA1, installed: false, source: '@deepseek-ai/dsh-tools/pipeline', pipeline }
    }
  }
  if (era === TOOL_REGISTRY_ERAS.ERA1 || era === TOOL_REGISTRY_ERAS.ERA2) {
    try {
      const loadNative = typeof options.nativeExecutorLoader === 'function'
        ? options.nativeExecutorLoader
        : () => import('@deepseek-ai/dsh-tool-executor-native')
      const NativeExecutor = await loadNative()
      const plugin = NativeExecutor.apply ? NativeExecutor : (NativeExecutor.default ?? NativeExecutor)
      if (typeof agentCtx?.plugin === 'function') {
        await Promise.resolve(agentCtx.plugin(plugin, options.pluginOptions))
      }
      return { era: TOOL_REGISTRY_ERAS.ERA2, installed: true, source: '@deepseek-ai/dsh-tool-executor-native' }
    } catch {
      // Fall through to Era 3 presentation mode.
    }
  }
  // Era 3 (<= 0.2.1-rc.5): tools.presentAs('native') is ONLY legal on scoped child contexts
  // (agent.ctx); calling it on root ctx throws "tools.presentAs() requires a scoped context (agent.ctx)".
  // Root context presentation is configured via Tools plugin config `{ mode: 'native' }`.
  if (isRoot) {
    return { era: TOOL_REGISTRY_ERAS.ERA3, installed: true, mode: 'root-tools-config', source: 'root-tools-config' }
  }
  const tools = agentCtx?.get?.('tools') ?? agentCtx?.tools
  if (typeof tools?.presentAs === 'function') {
    tools.presentAs('native')
    return { era: TOOL_REGISTRY_ERAS.ERA3, installed: true, source: 'tools.presentAs' }
  }
  return { era: TOOL_REGISTRY_ERAS.ERA3, installed: false, source: 'none' }
}

export function listToolsInScope(ctx, agent) {
  const tools = ctx?.get?.('tools') ?? ctx?.tools
  const nativeTools = ctx?.get?.('nativeTools')
  const era = detectToolRegistryEra(ctx)
  if (era === TOOL_REGISTRY_ERAS.ERA1) {
    if (typeof tools?.getAll === 'function') return [...tools.getAll(agent)]
    if (typeof nativeTools?.getAll === 'function') return [...nativeTools.getAll(agent)]
    if (typeof tools?.definitions === 'function') return [...tools.definitions(agent)]
    if (typeof tools?.list === 'function') return [...tools.list(agent)]
  }
  if (typeof tools?.definitions === 'function') return [...tools.definitions(agent)]
  if (typeof tools?.list === 'function') return [...tools.list(agent)]
  if (typeof tools?.getAll === 'function') return [...tools.getAll(agent)]
  return []
}

export function toolSchemasInScope(ctx, agent) {
  const tools = ctx?.get?.('tools') ?? ctx?.tools
  if (!tools) return []
  if (typeof tools.getAll === 'function') {
    const all = [...tools.getAll(agent)]
    if (typeof DshTools.projectToolSchema === 'function') {
      return all.map(tool => DshTools.projectToolSchema(tool, false))
    }
    return all
  }
  if (typeof tools.schemas === 'function') return [...tools.schemas(agent)]
  return listToolsInScope(ctx, agent)
}

export function isToolExecutable(ctx, name, agent, step, options = {}) {
  const tools = ctx?.get?.('tools') ?? ctx?.tools
  if (!tools) return undefined
  const era = options.era ?? detectToolRegistryEra(ctx, options)
  if (era === TOOL_REGISTRY_ERAS.ERA1) {
    if (step && typeof step.declares === 'function') {
      const current = tools.get?.(name, agent)
      return current && step.declares(current) ? current : undefined
    }
    if (typeof step?.executable === 'function') {
      return step.executable(name)
    }
    const current = tools.get?.(name, agent)
    if (!step) return current
    if (step.byName instanceof Map) return step.byName.get(name) === current ? current : undefined
    return current
  }
  if (era === TOOL_REGISTRY_ERAS.ERA2 && typeof tools.executable === 'function') {
    return tools.executable(name, agent, step)
  }
  return tools.get?.(name, agent)
}

function normalizeToolList(raw) {
  if (!raw) return []
  if (Array.isArray(raw)) return raw
  if (Array.isArray(raw.tools)) return raw.tools
  if (Array.isArray(raw.definitions)) return raw.definitions
  if (raw instanceof Map) return [...raw.values()]
  if (typeof raw[Symbol.iterator] === 'function') return [...raw]
  return []
}

export async function resolveExecutableTools(ctx, agent, exec = null, options = {}) {
  const tools = ctx?.get?.('tools') ?? ctx?.tools
  const era = options.era ?? detectToolRegistryEra(ctx, options)
  if (era === TOOL_REGISTRY_ERAS.ERA1) {
    exec?.signal?.throwIfAborted?.()
    if (typeof tools?.toolStep === 'function') {
      const step = await Promise.resolve(tools.toolStep(agent, exec ?? undefined))
      const list = normalizeToolList(step?.tools ?? tools.getAll?.(agent) ?? listToolsInScope(ctx, agent))
      return {
        era: TOOL_REGISTRY_ERAS.ERA1,
        toolSet: step,
        toolStep: step,
        list,
        executable: name => isToolExecutable(ctx, name, agent, step, { era: TOOL_REGISTRY_ERAS.ERA1 }),
        dispose: () => step?.dispose?.(),
      }
    }
    const pipeline = options.pipeline ?? await loadToolsPipeline()
    if (pipeline?.ToolStep && typeof pipeline.ToolStep.capture === 'function') {
      const step = await Promise.resolve(pipeline.ToolStep.capture(tools, agent))
      const list = normalizeToolList(step?.tools ?? tools?.getAll?.(agent) ?? listToolsInScope(ctx, agent))
      return {
        era: TOOL_REGISTRY_ERAS.ERA1,
        toolSet: step,
        toolStep: step,
        list,
        executable: name => isToolExecutable(ctx, name, agent, step, { era: TOOL_REGISTRY_ERAS.ERA1, pipeline }),
        dispose: () => step?.dispose?.(),
      }
    }
    const list = normalizeToolList(tools?.getAll?.(agent) ?? ctx?.get?.('nativeTools')?.getAll?.(agent) ?? listToolsInScope(ctx, agent))
    const byName = new Map(list.map(item => [item.name, item]))
    const step = { tools: list, byName, declares: def => byName.get(def?.name) === def, dispose() {} }
    return {
      era: TOOL_REGISTRY_ERAS.ERA1,
      toolSet: step,
      toolStep: step,
      list,
      executable: name => isToolExecutable(ctx, name, agent, step, { era: TOOL_REGISTRY_ERAS.ERA1 }),
      dispose: () => {},
    }
  }
  if (era === TOOL_REGISTRY_ERAS.ERA2) {
    let toolSet
    if (typeof tools?.resolve === 'function') {
      const resolveSignal = exec?.signal ?? new AbortController().signal
      const contextArg = exec && typeof exec === 'object' && 'agent' in exec
        ? { signal: resolveSignal, ...exec }
        : { ...(exec && typeof exec === 'object' ? exec : {}), agent, signal: resolveSignal }
      toolSet = await Promise.resolve(
        tools.resolve.length >= 2 ? tools.resolve(agent, exec ?? undefined) : tools.resolve(contextArg),
      )
    }
    const list = normalizeToolList(toolSet?.tools ?? listToolsInScope(ctx, agent))
    return {
      era: TOOL_REGISTRY_ERAS.ERA2,
      toolSet,
      list,
      executable: name => (typeof tools?.executable === 'function'
        ? tools.executable(name, agent, toolSet)
        : tools?.get?.(name, agent)),
      dispose: () => toolSet?.dispose?.(),
    }
  }
  // Era 3 (<= 0.2.1-rc.5): NEVER invoke tools.presentAs() here (calling it on root ctx throws
  // "tools.presentAs() requires a scoped context (agent.ctx)"). Child agentCtx already installs
  // presentation via installNativeExecutor(agentCtx) inside setup().
  const list = normalizeToolList(listToolsInScope(ctx, agent))
  return {
    era: TOOL_REGISTRY_ERAS.ERA3,
    toolSet: undefined,
    list,
    executable: name => tools?.get?.(name, agent),
    dispose: () => {},
  }
}

export async function executeNativeToolCalls(ctx, { calls, agent, toolSet, toolStep, signal, exec, pipeline } = {}) {
  const tools = ctx?.get?.('tools') ?? ctx?.tools
  const era = detectToolRegistryEra(ctx, { pipeline })
  const batch = Array.isArray(calls) ? calls : [calls]
  if (!batch.length) return { results: [] }

  const normalizedCalls = batch.map(call => {
    const id = call.id ?? call.callId
    const name = call.name ?? call.function?.name
    const rawArgs = call.arguments !== undefined ? call.arguments : call.function?.arguments
    const argsObj = call.args !== undefined
      ? call.args
      : (typeof rawArgs === 'string' ? JSON.parse(rawArgs) : (rawArgs ?? {}))
    const argsStr = typeof rawArgs === 'string' ? rawArgs : JSON.stringify(argsObj)
    return { id, name, argsObj, argsStr }
  })

  if (era === TOOL_REGISTRY_ERAS.ERA1) {
    const step = toolStep ?? toolSet
    if (typeof step?.execute === 'function') {
      const settled = await step.execute({
        calls: normalizedCalls.map(c => ({ type: 'tool-call', id: ToolCallId(c.id), name: c.name, arguments: c.argsStr })),
        ...(agent ? { agent } : {}),
        ...(exec ? { exec } : {}),
        signal,
      })
      if (Array.isArray(settled?.results)) return settled
      if (Array.isArray(settled)) {
        return { results: settled.map((result, i) => ({ callId: normalizedCalls[i].id, result })) }
      }
      return { results: [{ callId: normalizedCalls[0].id, result: settled }] }
    }
    if (typeof tools?.execute === 'function') {
      const settled = await tools.execute({
        calls: normalizedCalls.map(c => ({ type: 'tool-call', id: ToolCallId(c.id), name: c.name, arguments: c.argsStr })),
        ...(agent ? { agent } : {}),
        ...(step !== undefined ? { toolStep: step } : {}),
        signal,
      })
      if (Array.isArray(settled?.results)) return settled
      if (Array.isArray(settled)) {
        return { results: settled.map((result, i) => ({ callId: normalizedCalls[i].id, result })) }
      }
      return { results: [{ callId: normalizedCalls[0].id, result: settled }] }
    }
    if (typeof tools?.toolStep === 'function') {
      const acquired = step ?? await Promise.resolve(tools.toolStep(agent, exec ?? undefined))
      try {
        if (typeof acquired?.run === 'function') {
          const settled = await acquired.run(
            normalizedCalls.map(c => ({ type: 'tool-call', id: ToolCallId(c.id), name: c.name, arguments: c.argsStr })),
            { agent, signal },
          )
          if (Array.isArray(settled?.results)) return settled
          if (Array.isArray(settled)) {
            return { results: settled.map((result, i) => ({ callId: normalizedCalls[i].id, result })) }
          }
          return { results: [{ callId: normalizedCalls[0].id, result: settled }] }
        }
      } finally {
        if (!step) acquired?.dispose?.()
      }
    }
  }

  if (era === TOOL_REGISTRY_ERAS.ERA2) {
    const settled = await tools.execute({
      calls: normalizedCalls.map(c => ({ type: 'tool-call', id: ToolCallId(c.id), name: c.name, arguments: c.argsStr })),
      ...(agent ? { agent } : {}),
      ...(toolSet !== undefined ? { toolSet } : {}),
      signal,
    })
    if (Array.isArray(settled?.results)) return settled
    if (Array.isArray(settled)) {
      return { results: settled.map((result, i) => ({ callId: normalizedCalls[i].id, result })) }
    }
    return { results: [{ callId: normalizedCalls[0].id, result: settled }] }
  }

  // Era 3 (<= 0.2.1-rc.5): single-call ctx.tools.execute({ callId, name, arguments, agent, signal })
  const results = []
  for (const c of normalizedCalls) {
    signal?.throwIfAborted?.()
    const result = await tools.execute({
      callId: ToolCallId(c.id),
      name: c.name,
      arguments: c.argsObj,
      ...(agent ? { agent } : {}),
      signal,
    })
    results.push({ callId: c.id, result })
  }
  return { results }
}

// ---------------------------------------------------------------------------
// 2. Office -> Document tool renames
// ---------------------------------------------------------------------------

export const TOOL_RENAMES = Object.freeze({
  office_render: 'document_render',
  office_convert: 'document_convert',
  office_recalculate: 'document_recalculate',
})

const TOOL_RENAMES_REVERSE = Object.freeze({
  document_render: 'office_render',
  document_convert: 'office_convert',
  document_recalculate: 'office_recalculate',
})

export const TOOL_ALIASES = Object.freeze({
  office_render: Object.freeze(['document_render']),
  document_render: Object.freeze(['office_render']),
  office_convert: Object.freeze(['document_convert']),
  document_convert: Object.freeze(['office_convert']),
  office_recalculate: Object.freeze(['document_recalculate']),
  document_recalculate: Object.freeze(['office_recalculate']),
})

export function canonicalToolName(name) {
  return TOOL_RENAMES[name] ?? name
}

/**
 * Expand a tool name (or iterable of tool names) to include both legacy
 * office_* and renamed document_* aliases while preserving order & uniqueness.
 */
export function normalizeToolAliases(nameOrList) {
  if (typeof nameOrList === 'string') {
    const counterpart = TOOL_RENAMES[nameOrList] ?? TOOL_RENAMES_REVERSE[nameOrList]
    return counterpart ? [nameOrList, counterpart] : [nameOrList]
  }
  if (!nameOrList || typeof nameOrList[Symbol.iterator] !== 'function') return []
  const seen = new Set()
  const out = []
  for (const name of nameOrList) {
    if (typeof name !== 'string' || !name) continue
    for (const candidate of normalizeToolAliases(name)) {
      if (!seen.has(candidate)) {
        seen.add(candidate)
        out.push(candidate)
      }
    }
  }
  return out
}

// ---------------------------------------------------------------------------
// 3. Account plugin package rename
// ---------------------------------------------------------------------------

const ACCOUNT_PACKAGE_MODERN = '@deepseek-ai/dsh-deepseek-account'
const ACCOUNT_PACKAGE_PLATFORM = '@deepseek-ai/dsh-deepseek-account-platform'

export function preferredAccountPackage({ packageRoot = PACKAGE_ROOT } = {}) {
  try {
    const compatPath = path.join(packageRoot, 'DSH-COMPATIBILITY.json')
    if (fs.existsSync(compatPath)) {
      const compat = JSON.parse(fs.readFileSync(compatPath, 'utf8'))
      if (compat?.accountPackage === ACCOUNT_PACKAGE_PLATFORM || compat?.accountPackage === ACCOUNT_PACKAGE_MODERN) {
        return compat.accountPackage
      }
    }
  } catch {
    // Fall through to package.json peerDependencies inspection.
  }
  try {
    const pkgPath = path.join(packageRoot, 'package.json')
    if (fs.existsSync(pkgPath)) {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'))
      const peers = pkg?.peerDependencies ?? {}
      if (Object.hasOwn(peers, ACCOUNT_PACKAGE_PLATFORM) && !Object.hasOwn(peers, ACCOUNT_PACKAGE_MODERN)) {
        return ACCOUNT_PACKAGE_PLATFORM
      }
      if (Object.hasOwn(peers, ACCOUNT_PACKAGE_MODERN)) {
        return ACCOUNT_PACKAGE_MODERN
      }
    }
  } catch {
    // Fall through to default modern package name.
  }
  return ACCOUNT_PACKAGE_MODERN
}

export async function importAccountPlugin({ packageRoot = PACKAGE_ROOT, loader } = {}) {
  const primary = preferredAccountPackage({ packageRoot })
  const fallback = primary === ACCOUNT_PACKAGE_PLATFORM ? ACCOUNT_PACKAGE_MODERN : ACCOUNT_PACKAGE_PLATFORM
  const load = typeof loader === 'function' ? loader : specifier => import(specifier)
  try {
    return await load(primary)
  } catch (primaryError) {
    try {
      return await load(fallback)
    } catch {
      throw primaryError
    }
  }
}

// ---------------------------------------------------------------------------
// 4. Controller agent enumeration
// ---------------------------------------------------------------------------

export function enumerateControllerAgents(ctx) {
  const agents = ctx?.get?.('agents') ?? ctx?.agents
  if (!agents) return []
  if (typeof agents.list === 'function') {
    const listed = agents.list()
    const byId = new Map(listed.filter(a => a?.id !== undefined).map(a => [a.id, a]))
    const controllers = listed.filter(agent => {
      try {
        const chain = scopeChainOf(agent)
        if (Array.isArray(chain) && chain.length > 1) {
          return !chain.slice(1).some(key => key?.id !== undefined && byId.get(key.id) === key)
        }
      } catch {
        // Fall back to parent-session check if scope chain is unavailable on mock/older agent.
      }
      return !agent?.session?.header?.parentSession && !agent?.parent
    })
    return controllers
  }
  if (typeof agents.roots === 'function') return [...agents.roots()]
  return []
}

// ---------------------------------------------------------------------------
// 5. Agent model / prepareRequest / send capability
// ---------------------------------------------------------------------------

export function currentAgentModel(agent) {
  if (!agent) return undefined
  if (typeof agent.model?.current === 'function') return agent.model.current()
  if (agent.model !== undefined && typeof agent.model !== 'function') return agent.model
  return agent.session?.requestHeader?.()?.config ?? agent.options
}

/**
 * Resolve an agent's effective prepared request across:
 * - >= 0.2.2: 4-arg agent.prepareRequest(turn, step, model, signal)
 * - <= 0.2.1: 3-arg agent.prepareRequest(turn, step, signal)
 * - fallback: ctx 'agent/request' middleware or session.requestHeader()
 */
export async function prepareLlmRequest(ctx, agent, turn, step, signal) {
  if (typeof agent?.prepareRequest === 'function') {
    const model = currentAgentModel(agent)
    if (agent.prepareRequest.length >= 4 || (typeof agent.model?.current === 'function' && model !== undefined)) {
      return agent.prepareRequest(turn, step, model, signal)
    }
    return agent.prepareRequest(turn, step, signal)
  }
  const header = agent?.session?.requestHeader?.()
  const basePayload = { agent, turn, step, signal, config: header?.config ?? agent?.options }
  if (typeof ctx?.waterfall === 'function') {
    return ctx.waterfall('agent/request', basePayload)
  }
  if (typeof ctx?.serial === 'function') {
    const result = await ctx.serial('agent/request', basePayload)
    if (result) return result
  }
  return basePayload
}

export function agentSupportsSend(agent) {
  return Boolean(agent && typeof agent === 'object' && 'send' in agent && typeof agent.send === 'function')
}

// ---------------------------------------------------------------------------
// 6. No-op edit error detection (Era 1/2 vs Era 3)
// ---------------------------------------------------------------------------

export function isNoopEditError(error) {
  const err = error?.error ?? error
  if (!err) return false
  const message = typeof err === 'string' ? err : err.message
  if (typeof message !== 'string') return false
  // Era 1/2 (>= 0.2.2-alpha.2): ToolArgsError with INVALID_ARGS prefix
  if (
    message === 'invalid arguments: old_string and new_string must differ'
    && err.info?.code === 'INVALID_ARGS'
    && err.info?.name === 'ToolArgsError'
  ) {
    return true
  }
  // Era 3 (<= 0.2.1-rc.5): bare message with no structured info
  if (message === 'old_string and new_string must differ' && !err.info) {
    return true
  }
  return false
}

// ---------------------------------------------------------------------------
// 7. Cordis 4.1 vs 4.0 dsh-llm-retry effect shim
// ---------------------------------------------------------------------------

export function createRetryPluginEffect(ctx, { session, projections, signal, onRecover, retryApply, isCordis41: explicit41 } = {}) {
  let isCordis41
  if (typeof explicit41 === 'boolean') {
    isCordis41 = explicit41
  } else if (typeof retryApply === 'function') {
    isCordis41 = retryApply.constructor?.name === 'AsyncFunction'
  } else if (ctx?.get?.('tools') || ctx?.tools) {
    isCordis41 = detectToolRegistryEra(ctx) !== TOOL_REGISTRY_ERAS.ERA3
  } else {
    isCordis41 = Boolean(ctx?.fiber)
  }

  const disposers = []
  const stateOf = (_s, key = 'llmRetry') => projections?.stateOf?.(session, key)
  const projectionHandle = { stateOf }

  const pluginCtx = {
    logger: ctx?.logger ?? (() => ({ debug() {}, info() {}, warn() {}, error() {} })),
    fiber: ctx?.fiber ?? { get uid() { return signal?.aborted ? null : 1 } },
    sessionProjections: {
      register: () => projectionHandle,
      stateOf,
    },
    effect: (setupOrCleanup, label) => {
      if (typeof setupOrCleanup !== 'function') return () => {}
      if (isCordis41 || label !== undefined) {
        const cleanup = setupOrCleanup()
        if (typeof cleanup === 'function') {
          disposers.push(cleanup)
          return cleanup
        }
        return () => {}
      }
      disposers.push(setupOrCleanup)
      return setupOrCleanup
    },
    on: (_event, listener) => {
      onRecover?.(listener)
      return () => {}
    },
  }
  return {
    isCordis41,
    pluginCtx,
    async dispose() {
      for (const cleanup of disposers.splice(0).reverse()) {
        await cleanup?.()
      }
    },
  }
}

// ---------------------------------------------------------------------------
// 8. File observation policy installation (per-agent vs root)
// ---------------------------------------------------------------------------

export async function installFileObservationsCompat(agentCtx, rootCtx, observationsMod = null) {
  const mod = observationsMod ?? await import('@deepseek-ai/dsh-fs-observation-policy')
  const plugin = mod?.apply ? mod : (mod?.default ?? mod)
  const era = detectToolRegistryEra(rootCtx ?? agentCtx)
  if (era === TOOL_REGISTRY_ERAS.ERA3) {
    const target = rootCtx ?? agentCtx
    if (target && !installedRootObservations.has(target)) {
      installedRootObservations.add(target)
      await Promise.resolve(target.plugin(plugin))
    }
    return { scope: 'root', era }
  }
  await Promise.resolve(agentCtx.plugin(plugin))
  return { scope: 'agent', era }
}

// ---------------------------------------------------------------------------
// 9. Persistence plugin default/named resolution (<= 0.2.1-alpha.2)
// ---------------------------------------------------------------------------

export function resolvePersistencePlugin(mod) {
  if (!mod) return mod
  return mod.default ?? mod
}

// ---------------------------------------------------------------------------
// 10. Synthetic audit image view (0.1.7-rc.2 .. 0.2.3-alpha.3)
// ---------------------------------------------------------------------------

export function createAuditImageView(ctx, headerCwd, services = {}, onRegister = null) {
  let definition
  const view = {
    get: name => ctx?.get?.(name) ?? undefined,
    workingDirectory: { ensure: () => headerCwd, get: () => headerCwd },
    fs: {},
    ...services,
    tools: {
      register(tool) {
        if (tool?.name === 'read_image' || !definition) definition = tool
        onRegister?.(tool)
      },
    },
    systemPrompt: {
      getSectionOrder: () => 0,
      section() {},
    },
    effect() { return () => {} },
    inject(deps, mount) {
      if (typeof mount !== 'function') return
      const required = Array.isArray(deps) ? deps : (deps && typeof deps === 'object' ? Object.keys(deps) : [])
      // DSH >= 0.3.0-rc.1 tool-fs registers an optional `execHosts` injection for remote
      // execution hosts; do not invoke it when no `execHosts` service is present on the view.
      if (required.includes('execHosts') && !view.execHosts && !ctx?.get?.('execHosts')) return
      mount(view)
    },
    header: { cwd: headerCwd },
  }
  return {
    view,
    getDefinition: () => definition,
    createAgent(modelConfig = {}) {
      return {
        session: {
          header: { cwd: headerCwd },
          requestHeader: () => ({
            config: {
              provider: modelConfig.provider,
              model: modelConfig.model,
            },
          }),
        },
      }
    },
  }
}

// ---------------------------------------------------------------------------
// 11. Typert RPC mode detection
// ---------------------------------------------------------------------------

export function typertRpcMode(ctx) {
  return Boolean(ctx?.get?.('typert')?.resources) ? 'resource' : 'lookup'
}

// ---------------------------------------------------------------------------
// 12. Session working directory & agents home path resolution
// ---------------------------------------------------------------------------

export function sessionWorkingDirectory(ctx, session) {
  const wd = ctx?.get?.('workingDirectory')
  if (typeof wd?.get === 'function') {
    const resolved = wd.get(session)
    if (resolved) return resolved
  }
  return session?.header?.cwd ?? session?.cwd ?? null
}

export function resolveAgentsHomeCompat(pathsMod = null) {
  if (typeof pathsMod?.resolveAgentsHome === 'function') {
    return pathsMod.resolveAgentsHome()
  }
  return process.env.DSH_AGENTS_HOME ?? path.join(os.homedir(), '.agents')
}

// ---------------------------------------------------------------------------
// 13. appendPluginRecord compatibility (<= 0.2.1-alpha.1 fallback)
// ---------------------------------------------------------------------------

export function appendPluginRecordCompat(session, type, data) {
  if (!session) throw new Error('SESSION_REQUIRED')
  if (
    typeof nativeAppendPluginRecord === 'function'
    && (typeof SessionClass !== 'function' || session instanceof SessionClass)
  ) {
    return nativeAppendPluginRecord(session, type, data)
  }
  if (typeof session.append === 'function') {
    try {
      return session.append(type, data)
    } catch {
      return session.append({ type, data })
    }
  }
  if (typeof session.appendEvent === 'function') {
    return session.appendEvent(type, data)
  }
  throw new Error(`SESSION_APPEND_PLUGIN_RECORD_UNSUPPORTED: ${type}`)
}

// ---------------------------------------------------------------------------
// 14. Raw wire tool arguments duplicate-key protection (checkedTool rawArgs)
// ---------------------------------------------------------------------------

/**
 * Locate the raw wire JSON arguments string for a tool invocation in the native
 * DSH session event log so checkedTool() can reject duplicate JSON keys before
 * they silently overwrite each other via JSON.parse().
 */
export function extractRawToolArgs(exec, expectedName) {
  const callId = exec?.callId
  if (!callId) return undefined
  const events = exec?.agent?.session?.snapshotEvents?.() ?? []
  const call = events
    .findLast(row =>
      row?.type === 'assistant/message'
      && row.data?.message?.content?.some(block => block?.type === 'tool-call' && block.id === callId),
    )
    ?.data?.message?.content?.find(block => block?.type === 'tool-call' && block.id === callId)
  if (!call) return undefined
  if (expectedName !== undefined && call.name !== expectedName) return undefined
  return typeof call.arguments === 'string' ? call.arguments : undefined
}

export function defineDshTool(nativeDefineTool, options) {
  return checkedTool(nativeDefineTool, options, { rawArgs: extractRawToolArgs })
}
