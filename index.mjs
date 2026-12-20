// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { z } from 'zod'
import { DEFAULT_MAX_TOKENS } from '@deepseek-ai/dsh-llm-deepseek'
import { canonical, digest } from 'unitflow-core/graph'
import { workflowScript } from 'unitflow-core/node-script-loader'
import { fail } from 'unitflow-core/engine/core.mjs'
import { deepFreeze } from 'unitflow-core/engine/execution/request-policy.mjs'
import { UnitFlowEngine, durableConfigHash as coreDurableConfigHash } from 'unitflow-core/engine/runtime/engine.mjs'
import { ROLE_DIRECTORY, UNITFLOW_ROLE_DIRECTORY } from 'unitflow-core/engine/workflow/roles.mjs'
import { FLOW_SERVICE, LEGACY_FLOW_SERVICE, flowSettings, createFlowRegistry } from 'unitflow-core/engine/workflow/runtime.mjs'
import { TOOL_ERROR_POLICY_SERVICE } from 'unitflow-core/engine/policies/tool-error-policy.mjs'
import { ROLE_PROMPTS_SERVICE, ROLE_TOOLS_SERVICE } from 'unitflow-core/engine/policies/role-policy.mjs'
import { ROLE_MODELS_SERVICE } from 'unitflow-core/engine/policies/role-models.mjs'
import {
  bindResolvedRolePolicy,
  createRolePolicies,
  getResolvedRolePolicy,
  hostExecutionConfig,
  inlineRolePolicySchema,
  resolveRolePolicy,
  toolPolicyInterface,
  TOOL_POLICIES_SERVICE,
} from 'unitflow-core/engine/policies/role-configuration.mjs'
import { revisionPolicySchema } from 'unitflow-core/engine/runtime/revision.mjs'
import { createDshHost } from './adapter/dsh-host.mjs'
import { registerSweUnitFlowTools } from './adapter/swe-unitflow.mjs'
import { createDshToolsAdapter } from './adapter/tools-adapter.mjs'
import { createDshLlmAdapter } from './adapter/llm-adapter.mjs'
import { createDshEnvAdapter } from './adapter/session-adapter.mjs'
import { directConnection, validateConnection } from './direct-connection.mjs'
import { directRuntimeSchema } from './direct-runtime.mjs'
import { workflowLimitsSchema, profileUnitLimitReader } from './unit-limits.mjs'
import { settingsConfig, readPreferences, deploymentConfig, validatedPolicyCache, validatedResolvedPolicy } from './settings.mjs'
import { readPluginVersions, readPluginVersionsSync } from './recovery-versions.mjs'
import { installHostServices } from './host/services.mjs'
import { installPanel } from './web/panel.mjs'
import { RequestPerformance } from './performance.mjs'
import { ExecutionOutput } from './execution-output.mjs'
import { registerControlTools } from './control-tools.mjs'
import { connectWorkflow, requireHostServices } from './interop.mjs'
import { SessionInteraction } from './interaction.mjs'

export const name = 'dsh-unitflow'
export const inject = ['agents', 'sessions', 'sessionProjections', 'tools', 'systemPrompt', 'llm', 'tokenMeter']

const currentConfig = z.object({
  storageFormat: z.enum(['auto', 'files', 'sqlite']).optional(),
  projectRoot: z.string(),
  storageRoot: z.string().optional(),
  directory: z.string(),
  enabled: z.boolean().default(true),
  workflowFlows: flowSettings.optional(),
  rolePolicyFile: z.string().trim().min(1).optional(),
  rolePolicy: inlineRolePolicySchema.optional(),
  workflowLimits: workflowLimitsSchema,
  hierarchy: z.object({ maxGroupDepth: z.number().int().positive() }).strict().optional(),
  provider: z.string().min(1),
  model: z.string().min(1),
  transport: z.enum(['native-guarded', 'direct']),
  direct: directConnection.extend({
    agentlessTools: z.array(z.string()).refine(values => new Set(values).size === values.length).default([]),
    runtime: directRuntimeSchema.optional(),
    durable: z.boolean().default(false),
    tracePayloads: z.enum(['inline', 'references']).default('inline'),
    maxJournalBytes: z.null().default(null),
    contextWindow: z.number().int().min(131072).max(1048576).optional(),
    compaction: z.union([
      z.object({ strategy: z.literal('dsh-native'), contextWindow: z.number().int().min(131072).max(1048576) }).strict(),
      z.object({
        triggerCharacters: z.number().int().min(1024).max(256000),
        retainRecentExchanges: z.number().int().min(0).max(4).default(0),
        maxCompactions: z.number().int().min(1).max(8).default(4),
        maxCheckpointCharacters: z.number().int().min(1024).max(64000).default(12000),
      }).strict(),
    ]).optional(),
    maxRequestBytes: z.number().int().positive().nullable().default(null),
    maxResponseBytes: z.number().int().positive().nullable().default(null),
    streamIdleTimeoutMs: z.number().int().min(1).max(2147483647).optional(),
    reserveFinalReport: z.boolean().default(false),
    transportRetry: z.union([
      z.literal(false),
      z.object({
        maxRetries: z.number().int().min(0).max(16).optional(),
        backoffMs: z.array(z.number().int().min(0).max(120000)).optional(),
        jitterMs: z.number().int().min(0).max(5000).optional(),
      }).strict(),
    ]).optional(),
  }).strict().superRefine(validateConnection).optional(),
  sweUnitFlow: z.boolean().optional(),
  codeAudit: z.boolean().optional(),
  systemPrompt: z.string().min(1),
  allowedTools: z.array(z.string()).default([]),
  exposeControlTools: z.boolean().default(true),
  interaction: z.object({
    mode: z.enum(['interactive', 'host']).default('interactive'),
    orchestration: z.boolean().default(true),
    commandMode: z.literal('full').optional(),
  }).strict().default({ mode: 'interactive', orchestration: true }),
  supervision: z.boolean().default(false),
  preplanningAcceptance: z.boolean().optional(),
  unitFinalReport: z.boolean().default(true),
  supervisionContext: z.enum(['reports', 'legacy']).default('reports'),
  revision: z.object({
    policy: revisionPolicySchema,
    maxOutputTokens: z.number().int().min(1).max(393216).default(DEFAULT_MAX_TOKENS),
  }).strict().optional(),
  interop: z.object({
    enabled: z.literal(true).default(true),
    workflowId: z.string().regex(/^[a-z][a-z0-9_-]{0,79}$/).optional(),
  }).strict().default({ enabled: true }),
  maxInputTokens: z.number().int().min(1).max(1000000).optional(),
  maxOutputTokens: z.number().int().min(1).max(393216).default(512),
  maxRequestsPerTask: z.number().int().min(1).max(256).nullable().default(4),
  timeoutMs: z.number().int().min(10).max(1800000).nullable().default(10000),
}).strict().superRefine((config, ctx) => {
  if (config.interaction.mode === 'interactive' && config.transport !== 'direct')
    ctx.addIssue({ code: 'custom', message: 'Interactive graph selection requires the direct route; native-guarded is a host-only development comparison' })
  if (config.transport !== 'direct' && [config.maxRequestsPerTask, config.timeoutMs].includes(null))
    ctx.addIssue({ code: 'custom', message: 'Explicitly disabled extra limits require the direct route' })
  if (config.direct?.reserveFinalReport && config.maxRequestsPerTask === null)
    ctx.addIssue({ code: 'custom', message: 'A reserved final request requires a finite request limit' })
  if (config.direct?.tracePayloads === 'references' && !config.direct.durable)
    ctx.addIssue({ code: 'custom', message: 'Referenced trace payloads require durable request storage' })
  if (config.transport === 'direct' && !config.direct)
    ctx.addIssue({ code: 'custom', message: 'Direct transport requires an explicit endpoint' })
  if (config.supervision && (config.transport !== 'direct' || !config.direct?.durable || !config.revision))
    ctx.addIssue({ code: 'custom', message: 'Supervision requires the durable direct route and a revision policy' })
  if (config.direct?.agentlessTools.some(name => !config.allowedTools.includes(name)))
    ctx.addIssue({ code: 'custom', message: 'Direct agentless tools must be a subset of host allowedTools' })
  if (config.exposeControlTools && config.transport !== 'direct')
    ctx.addIssue({ code: 'custom', message: 'Controller tools require the direct route' })
  if (config.direct?.compaction?.strategy === 'dsh-native' && !config.direct.durable)
    ctx.addIssue({ code: 'custom', message: 'Native compaction requires durable request and archive storage' })
  if (config.direct?.compaction && config.direct.compaction.strategy !== 'dsh-native'
    && (!config.direct.durable || !config.direct.runtime?.modules.includes('state') || !config.allowedTools.includes('dynamic_context_source_read')))
    ctx.addIssue({ code: 'custom', message: 'Compaction requires durability, the state module and an explicitly allowed source reader' })
  if (config.direct?.compaction && config.direct.compaction.maxCheckpointCharacters >= config.direct.compaction.triggerCharacters)
    ctx.addIssue({ code: 'custom', message: 'Checkpoint limit must be smaller than the history trigger' })
  if (config.maxInputTokens && config.transport !== 'direct')
    ctx.addIssue({ code: 'custom', message: 'Explicit input token budgets require the direct meter port' })
})

// Profiles from older packages may still contain retired quotas.
const configSchema = z.preprocess(input => {
  if (!input || typeof input !== 'object') return input
  const { maxLeafTasks, maxStateBytes, maxContextCharacters, maxReportCharacters, dynamicContextMaxBytes, ...config } = input
  const workflowLimits = {
    ...(config.hierarchy ? { maxDepth: config.hierarchy.maxGroupDepth } : {}),
    ...(dynamicContextMaxBytes === undefined ? {} : { dynamicMaterialBytes: dynamicContextMaxBytes }),
    ...config.workflowLimits,
  }
  const normalized = { ...config, workflowLimits }
  if (normalized.direct) {
    normalized.direct = { ...normalized.direct, maxJournalBytes: null }
    for (const key of ['runtime', 'compaction', 'thinking']) if (normalized.direct[key] === null) delete normalized.direct[key]
  } else if (normalized.direct === null) delete normalized.direct
  if (normalized.revision === null) delete normalized.revision
  return normalized
}, currentConfig)

export const validateConfig = input => configSchema.parse(input)
export const Config = settingsConfig(validateConfig, Object.keys(currentConfig.shape).filter(key => key !== 'hierarchy'))

export function durableConfigHash(config, meter, implementation = readPluginVersionsSync(), legacy = Array.isArray(implementation)) {
  return coreDurableConfigHash(config, meter, implementation, legacy)
}

export async function observeDurableConfigHash(config, meter) {
  return durableConfigHash(config, meter, await readPluginVersions())
}

function loadScript(specOrFile, expected, recovery, signal) {
  if (typeof specOrFile === 'string') {
    return workflowScript(specOrFile, expected, recovery, signal)
  }
  if (specOrFile && typeof specOrFile === 'object') {
    return workflowScript(
      specOrFile.file,
      specOrFile.expected ?? expected,
      specOrFile.recovery ?? recovery,
      specOrFile.signal ?? signal,
    )
  }
  return workflowScript(specOrFile, expected, recovery, signal)
}

function createSingleReadPolicyReader(initialCache = null) {
  const cache = initialCache instanceof Map ? initialCache : new Map()
  return filePath => {
    const resolved = path.resolve(filePath)
    if (!cache.has(resolved)) {
      cache.set(resolved, fs.readFileSync(resolved, 'utf8'))
    }
    return cache.get(resolved)
  }
}

/** Thin DSH adapter subclass binding Host Protocol v1 (`createDshHost`) to UnitFlowEngine. */
export class DynamicContextRuntime extends UnitFlowEngine {
  constructor(ctx, config, toolErrorPolicy, roleRegistries = {}, options = {}) {
    const readPolicyFile = typeof options?.readPolicyFile === 'function'
      ? options.readPolicyFile
      : createSingleReadPolicyReader()
    const preResolvedPolicy = options?.resolvedPolicy ?? getResolvedRolePolicy(config)
    const executionConfig = validateConfig(config)
    const resolvedPolicy = preResolvedPolicy ?? resolveRolePolicy(executionConfig, { readFile: readPolicyFile })
    if (executionConfig.rolePolicy && canonical(executionConfig.rolePolicy) === canonical(resolvedPolicy)) {
      executionConfig.rolePolicy = resolvedPolicy
    }
    bindResolvedRolePolicy(executionConfig, resolvedPolicy)
    if (config && typeof config === 'object' && !getResolvedRolePolicy(config)) {
      bindResolvedRolePolicy(config, resolvedPolicy)
    }
    const taskGraph = requireHostServices(ctx)
    const template = executionConfig.interaction.mode !== 'host' && !executionConfig.interop.workflowId
    const output = new ExecutionOutput(executionConfig.directory, code => ctx.logger?.warn?.(code))
    const service = key => ctx.get(key) ?? ctx[key]
    const resolvedRegistries = {
      directory: roleRegistries.directory ?? service(ROLE_DIRECTORY) ?? service(UNITFLOW_ROLE_DIRECTORY),
      prompts: roleRegistries.prompts ?? service(ROLE_PROMPTS_SERVICE),
      tools: roleRegistries.tools ?? service(ROLE_TOOLS_SERVICE),
      models: roleRegistries.models ?? service(ROLE_MODELS_SERVICE),
      errors: toolErrorPolicy ?? roleRegistries.errors ?? service(TOOL_ERROR_POLICY_SERVICE),
      flows: roleRegistries.flows ?? service(FLOW_SERVICE) ?? service(LEGACY_FLOW_SERVICE),
    }
    const workflowId = executionConfig.interop.workflowId ?? `workflow_${digest(executionConfig.directory).slice(0, 40)}`
    const holder = { self: null }
    const host = createDshHost({
      ctx,
      config: executionConfig,
      workflowId,
      ...(template ? { storage: null } : {}),
      output,
      performance: service('dynamicContextPerformance') ?? null,
      readPolicyFile,
      getRoleModels: () => holder.self?.roleModels ?? resolvedRegistries.models,
      getInputMeter: () => holder.self?.inputMeter ?? null,
      getRevisionAccounting: () => holder.self?.revisionAccounting ?? null,
      getReconciliationVerifier: () => holder.self?.reconciliationVerifier ?? null,
      isController: agent => (holder.self?.interaction ? holder.self.interaction.isController(agent) : true),
      onNotify: event => {
        const self = holder.self
        if (!self || event?.type !== 'workflow-control') return
        if (typeof self.interaction?.handleWorkflowControl === 'function') {
          self.interaction.handleWorkflowControl(self, event)
          return
        }
        const controller = self.controller
        const orchestrator = self.interaction?.orchestrator
        if (!controller || typeof orchestrator?.resumeWorkflowEvent !== 'function') return
        const { action, invocation, superseded } = event
        if (action !== 'wake' && action !== 'propose' && !superseded?.length) return
        const waiting = orchestrator.record?.(controller)?.waitingInvocation
        const replaced = Boolean(waiting && superseded?.includes(waiting))
        Promise.resolve(
          orchestrator.resumeWorkflowEvent(
            controller,
            action === 'propose' && !replaced ? 'WORKFLOW_PROPOSAL_RETURNED' : 'WORKFLOW_AWAITING_EVENT',
            action === 'wake' ? invocation : replaced ? waiting : undefined,
          ),
        ).catch(error => self.ctx.logger?.warn?.(error?.code ?? error?.message))
      },
    })
    super({
      host,
      config: executionConfig,
      roleRegistries: resolvedRegistries,
      toolErrorPolicy: resolvedRegistries.errors,
      workflowId,
      template,
    })
    holder.self = this
    this.ctx = ctx
    this.taskGraph = taskGraph
    this.storage = host.storage._storage ?? null
    if (executionConfig.sweUnitFlow === true || executionConfig.codeAudit === true) {
      this._unregisterSweUnitFlow = registerSweUnitFlowTools(this, { workspace: host.workspace, config: executionConfig })
    }
  }

  assertBase() {
    super.assertBase()
    return requireHostServices(this.ctx, this.taskGraph)
  }

  assertController(agent) {
    this.assertBase()
    if (this.config.interaction.mode !== 'host'
      && (!agent || agent !== this.controller || this.ctx.agents.get(agent.id) !== agent || this.interaction?.mode(agent) !== 'full')) {
      fail('DYNAMIC_CONTEXT_FULL_MODE_REQUIRED')
    }
  }
}

export { UnitFlowEngine, DynamicContextRuntime as DynamicContextPrototype }

export function apply(ctx, config = {}) {
  if (config?.enabled === false) return
  const { preferences, ...rawBaseConfig } = deploymentConfig(config)
  const baseConfigDraft = validateConfig(rawBaseConfig)
  const readPolicyFile = createSingleReadPolicyReader(validatedPolicyCache(config))
  const sharedPolicy = validatedResolvedPolicy(config)
    ?? resolveRolePolicy(baseConfigDraft, { readFile: readPolicyFile })
  if (baseConfigDraft.rolePolicy && canonical(baseConfigDraft.rolePolicy) === canonical(sharedPolicy)) {
    baseConfigDraft.rolePolicy = sharedPolicy
  }
  const baseConfig = deepFreeze(baseConfigDraft)
  bindResolvedRolePolicy(baseConfig, sharedPolicy)
  if (config && typeof config === 'object' && !getResolvedRolePolicy(config)) {
    bindResolvedRolePolicy(config, sharedPolicy)
  }
  hostExecutionConfig(baseConfig, false, { readFile: readPolicyFile, resolvedPolicy: sharedPolicy })
  installHostServices(ctx)
  installPanel(ctx)
  const maxUnits = config.workflowLimits?.maxUnits
  const liveLimits = () => (maxUnits?.get ? { ...baseConfig.workflowLimits, maxUnits: maxUnits.get() } : baseConfig.workflowLimits)
  const performance = new RequestPerformance(ctx)
  ctx.provide('dynamicContextPerformance', performance)
  performance.install()

  const bootstrapHost = {
    tools: createDshToolsAdapter({ ctx, config: baseConfig }),
    llm: createDshLlmAdapter({ ctx, config: baseConfig }),
    env: createDshEnvAdapter({ ctx, config: baseConfig, readPolicyFile }),
  }
  const roleRegistries = createRolePolicies(
    { ...baseConfig, host: bootstrapHost, readFile: readPolicyFile, resolvedPolicy: sharedPolicy },
    sharedPolicy,
  )
  roleRegistries.flows = createFlowRegistry(baseConfig, { loadScript })

  ctx.provide(ROLE_DIRECTORY, roleRegistries.directory)
  ctx.provide(UNITFLOW_ROLE_DIRECTORY, roleRegistries.directory)
  ctx.provide(FLOW_SERVICE, roleRegistries.flows)
  ctx.provide(LEGACY_FLOW_SERVICE, roleRegistries.flows)
  ctx.provide(TOOL_ERROR_POLICY_SERVICE, roleRegistries.errors)
  ctx.provide(ROLE_PROMPTS_SERVICE, roleRegistries.prompts)
  ctx.provide(ROLE_TOOLS_SERVICE, roleRegistries.tools)
  ctx.provide(ROLE_MODELS_SERVICE, roleRegistries.models)
  ctx.provide(TOOL_POLICIES_SERVICE, toolPolicyInterface(ctx.tools, roleRegistries))

  const readMaxUnits = profileUnitLimitReader(ctx, ctx.fiber?.entry?.options?.id ?? name)
  const canonicalPolicyFile = cfg => {
    if (!cfg?.rolePolicyFile) return null
    const full = path.resolve(cfg.projectRoot ?? '.', cfg.rolePolicyFile)
    try { return fs.realpathSync(full) } catch { return full }
  }
  const basePolicyFile = canonicalPolicyFile(baseConfig)
  const baseInlineRolePolicyCanonical = canonical(baseConfig.rolePolicy ?? null)
  const createRunner = options => {
    const runnerConfig = { ...options, workflowLimits: options.workflowLimits ?? liveLimits() }
    const samePolicySource = canonicalPolicyFile(options) === basePolicyFile
      && canonical(options.rolePolicy ?? null) === baseInlineRolePolicyCanonical
    const inheritedPolicy = getResolvedRolePolicy(options) ?? (samePolicySource ? sharedPolicy : undefined)
    if (inheritedPolicy) {
      bindResolvedRolePolicy(runnerConfig, inheritedPolicy)
      if (runnerConfig.rolePolicy && canonical(runnerConfig.rolePolicy) === canonical(inheritedPolicy)) {
        runnerConfig.rolePolicy = inheritedPolicy
      }
    }
    const runner = new DynamicContextRuntime(
      ctx,
      runnerConfig,
      roleRegistries.errors,
      roleRegistries,
      { readPolicyFile, ...(inheritedPolicy ? { resolvedPolicy: inheritedPolicy } : {}) },
    )
    runner.readConfiguredUnitLimit = readMaxUnits ?? (maxUnits?.get ? () => maxUnits.get() : undefined)
    return runner
  }

  const service = createRunner(baseConfig)
  service.preferences = () => readPreferences(preferences)
  service.currentWorkflowLimits = liveLimits
  ctx.provide('dynamicContext', service)
  ctx.provide('unitFlow', service)

  if (service.config.interaction.mode === 'interactive') {
    service.interaction = new SessionInteraction(ctx, service, createRunner)
    service.interaction.install()
  } else {
    if (service.config.exposeControlTools) registerControlTools(ctx, service)
    ctx.effect(() => connectWorkflow(ctx, service))
  }
  ctx.on('dispose', () => service.close())
}
