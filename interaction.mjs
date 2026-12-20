// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { defineTool as nativeDefineTool } from '@deepseek-ai/dsh-tools'
import { scopeParentOf, scopeChainOf } from '@deepseek-ai/dsh-scope'
import { createUserMessage } from '@deepseek-ai/dsh-llm'
import { located } from 'unitflow-core/validation'
import { canonical, digest } from 'unitflow-core/graph'
import { bindResolvedRolePolicy, getResolvedRolePolicy } from 'unitflow-core/engine/policies/role-configuration.mjs'
import { ROOT_SETUP } from 'unitflow-core/engine/unit-baseline.mjs'
import { UnitFlowOrchestrator, MANAGED_GUIDANCE } from 'unitflow-core/engine/runtime/orchestrator.mjs'
import { createControlToolSpecs } from 'unitflow-core/engine/runtime/control-tool-specs.mjs'
import { boundedSnapshot } from 'unitflow-core/engine/policies/context-budget.mjs'
import { assertPreloadBudget, rolePrompt, roleTools, roleScope } from 'unitflow-core/engine/policies/role-policy.mjs'
import { applyNativeRoute, followNativeCompaction, nativeRoleModel, nativeRouteFields } from 'unitflow-core/engine/policies/role-models.mjs'
import { operationRules } from 'unitflow-core/engine/policies/policy-selectors.mjs'
import { ruleSummary } from 'unitflow-core/engine/rules/rule-editor.mjs'
import { REVISION_CONTEXTS } from 'unitflow-core/engine/runtime/revision.mjs'
import { jsonExample } from 'unitflow-core/engine/evidence/format-examples.mjs'
import { installCommand } from './host/services.mjs'
import { withPreferences } from './settings.mjs'
import { installToolAdmission } from './tool-admission.mjs'
import { connectWorkflow } from './interop.mjs'
import { registerControlTools } from './control-tools.mjs'
import { GRAPH_COMMIT_RECORD } from './graph-presence.mjs'
import { appendPluginRecordCompat, defineDshTool, enumerateControllerAgents } from './compat/dsh-shims.mjs'

const defineTool = options => defineDshTool(nativeDefineTool, options)

export const ROUTE_RECORD = 'plugin:dsh-dynamic-context/route-v1'
export const MODE_RECORD = 'plugin:dsh-dynamic-context/mode-v1'
const CONTROLLER_MODEL = 'plugin:dsh-dynamic-context/controller-model-v1'

const MODE_OPTIONS = Object.freeze([
  { mode: 'full', label: '完整单元工作流' },
])

const ENTRY_TOOLS = new Set([
  'dynamic_context_graph_status', 'ask_user_question', 'get_goal', 'present', 'exit_plan_mode', 'read_image',
])
const MANAGED_TOOLS = new Set([
  ...ENTRY_TOOLS,
  'dynamic_context_workflow', 'dynamic_context_status', 'dynamic_context_recover_graphs',
  'dynamic_context_reconcile', 'dynamic_context_maintenance',
])
// Keep historical entry tool IDs recognizable so replays and guards reject them clearly.
const DISABLED_ENTRY_TOOLS = new Set(['dynamic_context_route_task', 'dynamic_context_select_mode'])
const DISABLED_ENTRY_CODE = 'DYNAMIC_CONTEXT_COMMAND_REQUIRED'
const DISABLED_ENTRY_NOTICE = '用户可输入 /task-graph 启用完整单元工作流。'
const CONTROLLER_TOOLS = new Set([
  'dynamic_context_graph_status',
  'read', 'read_image', 'glob', 'grep', 'web_search', 'web_fetch', 'skill',
  'ask_user_question', 'exit_plan_mode', 'get_goal', 'present',
])
const ADVANCE_TOOLS = new Set([
  'dynamic_context_run_next', 'dynamic_context_resume',
  'dynamic_context_continue_supervision', 'dynamic_context_revise',
])
const PLAN_MODE_DENIAL = 'DYNAMIC_CONTEXT_PLAN_MODE_ACTIVE: use exit_plan_mode or wait for the user to leave plan mode before advancing a leaf or supervision.'

const reject = code => { const error = new Error(code); error.code = code; throw error }
const textOf = message => (message.content ?? []).filter(row => row.type === 'text').map(row => row.text).join('\n')
const runtimeMessage = text => createUserMessage({
  source: { kind: 'dynamic-context', form: 'notice', summary: '联动流程状态' },
  content: [{ type: 'text', text }],
})

export const INITIAL_GUIDANCE = `单元工作流使用指引
本版本通过用户实际输入 /task-graph [任务说明] 统一进入完整单元工作流。模型不判断任务规模来启动插件，不自行询问执行模式，也不能代替用户发送指令。
未通过 /task-graph 启用时，按原生 DSH 处理当前请求，保留原生工具、任务清单和 Plan 模式。用户说先讨论、暂不规划或等确认后再开工时，先讨论与必要探查，不把未来的完整交付目标当成本轮规划或执行授权。自然语言提到希望使用任务图时，可说明 /task-graph 入口，等待用户实际输入；不要因此停止当前获准的讨论。
已核验的选择和既有图继续有效，重新打开会话不重置或自动重启。完整单元工作流由独立预规划角色探查和提交合同与双图，程序交接并串行调度，绑定上下文的独立单元执行者开展正式工作。原生清单不替代单元工作流。用户要求先规划、暂停或等待批准时，停在对应边界；原生 Plan 模式始终独立生效。
缺图时先用 dynamic_context_graph_status 核对历史。已提交后缺失或损坏时进入恢复流程，保留进度与活动尝试，不能重新建图、降级或重放。`

const UNSELECTED_GUIDANCE = '当前未通过 /task-graph 启用单元工作流，按原生流程处理用户当前请求。无需判断任务规模或询问插件模式。'
const CONTROLLER_GUIDANCE = `你当前是完整模式主会话控制器，负责规划、调度和向用户说明进度。提交双图、看到待执行单元或收到执行结果，都不会把你切换为执行者。图中的 instruction 是交给独立执行者的任务数据，legalNext 是可调度候选，不是已启动的单元。原生清单若已存在，只是历史记录。
用户已授权推进且有就绪单元时，按当前回执中的 nextTool 和 arguments 调用 dynamic_context_run_next。需要选择其他就绪单元时，使用 status.taskGraph.legalNext 对应的 choice。每次只调度一个单元，收到结果后依最新状态继续；先处理活动尝试、监督检查点或图恢复。只有联合账本中的执行与验收状态可以确认结果。
单元工具白名单仅声明执行者能力，不能据此调用主会话未提供的工具。dynamic_context_shared_read 与 dynamic_context_shared_update 在获准绑定的单元内使用；普通文件可以作为成果，但写文件不等于更新共享上下文。遇到工具不可见先核对角色、绑定和状态，不自行宣称机制已完成。`

export const BASIC_CONDITIONS_GUIDANCE = '规划前进行基础条件探查：核对任务开展所需的工作对象是否可访问、现有授权是否覆盖所需操作、工具与必要外部资源是否可用，以及对象有哪些影响规划的基本结构特征。按当前任务所需选择检查项，不逐项套用无关检查。访问范围与读写/执行授权、目录或资料的粗略结构、主要语言/格式、必要的终端或网络能力，都可按此类比；它们不是每个任务都必须检查的清单。区分已核验、仅由配置声明和未知；当前角色未开放某工具不等于整个执行环境缺少该能力。能说明任务能否开展、受哪些限制、缺什么条件，并足以划定叶边界、输入、依赖和验收标准时结束探查。未知且不阻止规划的条件可安排为调查叶；阻止继续的访问或权限缺口先说明并请求必要澄清，不擅自扩权。Bash 可用于终端、网络、工具及目录等基础条件检查，遵守原生权限和审批；选择只读或无副作用检查，不使用命令字符串白名单替代原生权限。不为验证权限而修改真实内容，不提前展开方案研究、批量处理、下载依赖、构建或实施。'
const PLANNING_GUIDANCE = '当前等待双图提交。' + BASIC_CONDITIONS_GUIDANCE + '随后用 dynamic_context_submit 提交双图。planningReport 区分已观察事实、设计选择和待验证假设；上下文按叶所需绑定，共享区承载可复用事实，局部执行指令留在对应 binding。'

/**
 * Thin Cordis interaction & hook binder delegating workflow lifecycle and
 * user-guidance orchestration to UnitFlowCore's UnitFlowOrchestrator.
 */
export class SessionInteraction {
  constructor(ctx, template, createRunner) {
    this.ctx = ctx
    this.template = template
    this.createRunner = createRunner
    this.controllerPolicies = new WeakMap()
    this.plannerModels = new WeakMap()
    this.controllerModels = new WeakMap()
    this.controllerSteps = new WeakMap()
    this.entries = new Map()
    this.filters = new Map()
    this.pending = new Set()
    this.closed = false
    this.closingRunners = new Map()
    this.basicConditionsGuidance = BASIC_CONDITIONS_GUIDANCE
    this.lifecycle = new UnitFlowOrchestrator({
      interaction: this,
      engineForSession: target => this.runnerFor(target),
      host: template.host,
    })
    this.lifecycle.ctx = ctx
    this.orchestrator = template.config.interaction.orchestration ? this.lifecycle : null
  }

  handleWorkflowControl(runner, event) {
    if (!runner?.controller || event?.type !== 'workflow-control') return
    const { action, invocation, superseded } = event
    if (action !== 'wake' && action !== 'propose' && !superseded?.length) return
    const orchestrator = this.orchestrator
    if (!orchestrator || typeof orchestrator.resumeWorkflowEvent !== 'function') return
    const waiting = orchestrator.record?.(runner.controller)?.waitingInvocation
    const replaced = Boolean(waiting && superseded?.includes(waiting))
    Promise.resolve(
      orchestrator.resumeWorkflowEvent(
        runner.controller,
        action === 'propose' && !replaced ? 'WORKFLOW_PROPOSAL_RETURNED' : 'WORKFLOW_AWAITING_EVENT',
        action === 'wake' ? invocation : replaced ? waiting : undefined,
      ),
    ).catch(error => this.ctx.logger?.warn?.(error?.code ?? error?.message))
  }

  runnerFor(target) {
    if (!target) return null
    if (typeof target === 'object') {
      const direct = this.entries.get(target)?.runner
      if (direct) return direct
    }
    const id = typeof target === 'string' ? target : (target.session?.id ?? target.id)
    if (!id) return null
    for (const [agent, entry] of this.entries) {
      if (agent.id === id || agent.session?.id === id) return entry.runner
    }
    return null
  }

  record(agent) {
    return agent?.session.snapshotEvents().findLast(event =>
      event.type === MODE_RECORD && event.ignorable === true && event.data.sessionId === agent.session.id,
    )?.data
  }

  route(agent) {
    return agent.session.snapshotEvents().findLast(row =>
      row.ignorable && row.type === ROUTE_RECORD && row.data.sessionId === agent.session.id,
    )?.data
  }

  controllerSnapshot(agent, data) {
    const runner = this.entries.get(agent)?.runner
    if (!runner) return data
    const view = boundedSnapshot(runner, 'controller', data, 'dynamic_context_status')
    if (view.materialSummary && !this.controllerPolicy(agent)?.allowed.includes('dynamic_context_status')) {
      reject('CONTROLLER_MATERIAL_READER_REQUIRED')
    }
    return view
  }

  controllerPrompt(agent, text, slot = 'role') {
    const runner = this.entries.get(agent)?.runner ?? this.template
    const snapshot = rolePrompt(runner, 'controller', text, { sessionId: agent.session.id }, slot)
    const slots = this.controllerPromptSlots ??= new WeakMap()
    const current = slots.get(agent) ?? {}
    current[slot] = snapshot
    slots.set(agent, current)
    assertPreloadBudget(...Object.values(current))
    return snapshot.content
  }

  controllerPolicy(agent) {
    if (!this.isController(agent) || this.mode(agent) !== 'full') return null
    const entry = this.entries.get(agent)
    const runner = entry?.runner ?? this.template
    const scope = { ...roleScope(runner), sessionId: agent.session.id }
    const registry = roleTools(runner)
    const parent = scopeParentOf(agent)
    const extra = registry.extensions('controller', scope, runner.config.projectRoot).map(row => row.toolId)
    const linked = registry.linkedIds('controller', scope).filter(id => this.ctx.tools.get(id, parent) || this.ctx.tools.get(id, agent))
    const candidates = this.orchestrator
      ? [...MANAGED_TOOLS].filter(name => name !== 'present')
      : [...CONTROLLER_TOOLS, ...(entry?.tools.names ?? [])]
    return registry.select('controller', [...candidates, ...extra, ...linked], scope, runner.config.projectRoot)
  }

  controllerRequest(agent, offered) {
    if (!this.isController(agent)) return offered
    const full = this.mode(agent) === 'full'
    const prior = agent.session.snapshotEvents().findLast(row => row.ignorable && row.type === CONTROLLER_MODEL)?.data
    if (!full && !prior?.selected) return offered
    const inherited = prior?.selected && offered.provider === prior.selected.provider && offered.model === prior.selected.model
      ? applyNativeRoute(offered, prior.fallback)
      : offered
    const runner = this.entries.get(agent)?.runner ?? this.template
    const choice = full && runner.roleModels.resolve('controller', { ...roleScope(runner), sessionId: agent.session.id })
    const selected = nativeRoleModel(inherited, choice)
    if (full) this.controllerModels.set(agent, nativeRouteFields(selected))
    else this.controllerModels.delete(agent)
    const changed = selected.provider !== inherited.provider || selected.model !== inherited.model
    const marker = changed ? { selected: nativeRouteFields(selected), fallback: nativeRouteFields(inherited) } : { selected: null }
    if ((changed || prior?.selected) && digest(marker) !== digest(prior ?? null)) {
      appendPluginRecordCompat(agent.session, CONTROLLER_MODEL, marker)
    }
    return selected
  }

  allowedNames(agent) {
    const policy = this.controllerPolicy(agent)
    return policy ? new Set(policy.allowed) : null
  }

  childActivity(agent, control) {
    const runner = this.entries.get(agent)?.runner
    const child = control?.planner ?? runner?.current?.agent
    if (!child || this.ctx.agents.get(child.id) !== child) return null
    const last = child.session.snapshotEvents().findLast(event =>
      ['step/start', 'tool/call', 'tool/result', 'assistant/message', 'step/end'].includes(event.type),
    )
    if (!last) return null
    return {
      stage: control?.planner ? 'PREPLANNING' : 'EXECUTING',
      kind: last.type === 'step/start' ? 'model' : last.type === 'tool/call' ? 'tool' : 'result',
      sessionId: child.session.id,
      step: last.data.step ?? 0,
      tool: last.type === 'tool/call' ? last.data.name : null,
      at: new Date(last.time).toISOString(),
    }
  }

  linkedPresence(agent) {
    const entry = this.entries.get(agent)
    if (entry) return entry.runner.graphPresence()
    const events = agent.session.snapshotEvents()
    const key = digest({ id: agent.session.id, createdAt: agent.session.header.createdAt, cwd: agent.session.header.cwd })
    const committed = events.some(event => event.ignorable && event.type === GRAPH_COMMIT_RECORD
      && event.data.workflowId === `workflow_${key.slice(0, 40)}`)
    const selected = events.some(event => event.ignorable && event.type === MODE_RECORD
      && event.data.sessionId === agent.session.id && event.data.mode === 'full')
    return committed || selected
      ? { state: 'INACTIVE_GRAPH_NOT_INSPECTED', previouslyCommitted: committed ? true : null }
      : { state: 'NEVER_CREATED', previouslyCommitted: false }
  }

  mode(agent) {
    const record = this.record(agent)
    if (!record || record.mode === 'task-graph') return 'native'
    if (!['native', 'full'].includes(record.mode)) reject('DYNAMIC_CONTEXT_MODE_RECORD_INVALID')
    return record.mode
  }

  isController(agent) {
    const registry = this.ctx.agents
    if (!agent || registry.get(agent.id) !== agent) return false
    const { header } = agent.session
    if (header.origin === 'subagent' || (header.delegationDepth ?? 0) > 0) return false
    if (scopeChainOf(agent).slice(1).some(key => key.id !== undefined && registry.get(key.id) === key)) return false
    return !agent.session.snapshotEvents(agent.session.inheritedEventCount).some(event =>
      event.ignorable === true && event.type === 'plugin:dynamic-context/execution-host-v1',
    )
  }

  exact(agent) {
    this.template.assertBase()
    if (this.closed || !agent || this.ctx.agents.get(agent.id) !== agent || !this.isController(agent)) {
      reject('DYNAMIC_CONTEXT_ROOT_CONTROLLER_REQUIRED')
    }
  }

  planOnly(agent) {
    const native = this.ctx.get('planMode')?.get(agent)
    if (native) return native.pending ?? native.active
    return this.ctx.sessionProjections.stateOf(agent.session, 'plan')?.active === true
  }

  readyLeafCall(status, planOnly) {
    const next = status.taskGraph?.legalNext[0]
    if (!next || status.busy || status.closed || status.revisionRecovery?.length || planOnly) return {}
    return { nextTool: 'dynamic_context_run_next', arguments: { expectedRevision: status.revision, choice: next.choice } }
  }

  install() {
    const ctx = this.ctx

    // Pin controller model selection per step so native compaction shares it.
    ctx.on('agent/pre-step', async ({ agent, turn, step, signal, modelSelection }, next) => {
      if (!this.entries.has(agent)) return next()
      this.controllerSteps.set(agent, { turn, step, signal, pinned: nativeRouteFields(modelSelection) })
      return next()
    }, { prepend: true })

    const interaction = this
    ctx.on('llm/stream', async function* (request, next) {
      if (request.purpose === 'compaction' && request.sessionId) {
        const agent = ctx.agents.get(request.sessionId)
        let route = agent && interaction.plannerModels.get(agent)
        if (!route && interaction.isController(agent) && interaction.mode(agent) === 'full') {
          const position = interaction.controllerSteps.get(agent)
          route = position?.pinned
            ?? interaction.controllerModels.get(agent)
            ?? interaction.controllerRequest(agent, agent.session.requestHeader()?.config ?? agent.options)
        }
        followNativeCompaction(request, route)
      }
      yield* next()
    }, { prepend: true })

    ctx.effect(() => roleTools(this.template).onPolicyChange(role => {
      if (role === 'controller') for (const agent of this.entries.keys()) this.refresh(agent)
    }))

    installCommand(ctx, this)
    ctx.tools.guard(exec => this.guardController(exec))
    ctx.effect(() => installToolAdmission(ctx, agent => {
      if (agent && this.isController(agent) && this.mode(agent) === 'full') this.syncControllerTools(agent)
      const policy = agent && this.controllerPolicy(agent)
      if (policy) this.controllerPolicies.set(agent, policy)
      return new Set(ctx.tools.definitions(agent).map(row => row.name).filter(name =>
        !DISABLED_ENTRY_TOOLS.has(name)
        && (!policy || policy.allowed.includes(name))
        && (name !== 'dynamic_context_workflow' || (agent && this.mode(agent) === 'full')),
      ))
    }))

    // Register dynamic_context_workflow from UnitFlowCore's declarative specs.
    if (this.orchestrator) {
      const wfSpec = createControlToolSpecs(this.template, this.orchestrator)
        .find(spec => spec.name === 'dynamic_context_workflow')
      if (wfSpec) {
        ctx.tools.register(defineTool({
          name: wfSpec.name,
          description: wfSpec.description,
          parameters: wfSpec.parameters,
          projectPlanCapability: wfSpec.projectPlanCapability,
          output: {
            schema: { type: 'object', additionalProperties: true },
            render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }],
          },
          execute: async (args, exec) => this.controllerSnapshot(
            exec.agent,
            await wfSpec.execute(args, { ...exec, sourceAgent: exec.agent, sessionId: exec.agent?.session?.id }),
          ),
        }))
      }
    }

    // Delegate lifecycle pre-step, tool-result, plan-exit, and inbox hooks to UnitFlowOrchestrator.
    ctx.on('agent/pre-step', async ({ agent, signal, turn, step }, next) => {
      const decision = await next()
      if (decision.kind !== 'enter') return decision
      const verdict = this.lifecycle.onControllerPreStep(agent)
      if (verdict.hold) return { kind: 'reject' }
      if (!this.orchestrator || !verdict.shouldDrive) return decision
      await this.orchestrator.drive(agent, signal, { turn, step })
      signal.throwIfAborted()
      if (this.orchestrator.shouldHoldStep(agent)) return { kind: 'reject' }
      return {
        ...decision,
        messages: [
          ...decision.messages,
          runtimeMessage(
            '程序已完成本次联动交接。以下状态晚于本步前面的状态快照，以此为准：\n'
            + JSON.stringify(this.controllerSnapshot(agent, {
              lifecycle: this.orchestrator.status(agent),
              status: this.entries.get(agent)?.runner.status(),
            }))
            + '\n' + this.controllerPrompt(agent, MANAGED_GUIDANCE),
          ),
        ],
      }
    })

    ctx.on('tools/result', (exec, result) =>
      this.lifecycle.onControllerToolResult(exec.agent, { name: exec.name, callId: exec.callId, result }),
    )

    if (this.orchestrator) {
      ctx.on('session/event', (session, event) => {
        if (event.type !== 'plan/mode' || event.data?.active !== false) return
        const agent = ctx.agents.get(session.id)
        if (agent) this.orchestrator.onPlanModeExit(agent)
      })
      ctx.on('agent/inbox/inserted', ({ agent, message }) => {
        this.orchestrator.onUserMessage(agent, message)
      })
    }

    ctx.systemPrompt.section({
      name: 'dynamic-context:initial-guidance',
      order: 45,
      text: ({ agent }) => !this.isController(agent) ? '' : this.controllerPrompt(agent, this.orchestrator
        ? INITIAL_GUIDANCE
        : INITIAL_GUIDANCE.replace(
          '完整单元工作流由独立预规划角色探查和提交合同与双图，程序交接并串行调度，绑定上下文的独立单元执行者开展正式工作。',
          '当前是手动控制器兼容模式：主会话提交双图并调用 dynamic_context_run_next，独立执行者开展正式工作。',
        ), 'entry'),
    })

    ctx.systemPrompt.context({
      name: 'dynamic-context:session-mode',
      order: 47,
      interpolate: false,
      text: ({ agent }) => {
        if (!agent || !this.isController(agent)) return ''
        const mode = this.mode(agent)
        const entry = this.entries.get(agent)
        const state = {
          mode,
          selected: Boolean(this.record(agent)),
          activation: 'human-command',
          route: this.route(agent)?.route ?? null,
        }
        if (mode !== 'full' || !entry) {
          return JSON.stringify(state)
            + (mode === 'native' && !state.selected && !state.route ? '\n' + this.controllerPrompt(agent, UNSELECTED_GUIDANCE) : '')
        }
        const runner = entry.runner
        const operations = operationRules(this.controllerPolicy(agent))
        if (operations.length) state.roleToolOperations = operations
        const status = runner.status()
        const planOnly = this.planOnly(agent)
        if (this.orchestrator) {
          return JSON.stringify(this.controllerSnapshot(agent, {
            ...state, role: 'controller', workflowId: runner.workflowId,
            lifecycle: this.orchestrator.status(agent), status, planOnly,
          })) + '\n' + this.controllerPrompt(agent, MANAGED_GUIDANCE)
        }
        return JSON.stringify(this.controllerSnapshot(agent, {
          ...state, role: 'controller', workflowId: runner.config.interop.workflowId,
          status, planOnly, ...this.readyLeafCall(status, planOnly),
        }))
          + '\n' + this.controllerPrompt(
            agent,
            CONTROLLER_GUIDANCE
            + (status.graphPresence.state === 'NEVER_CREATED' ? '\n' + (runner.unitWorkflowVersion === 2 ? ROOT_SETUP : PLANNING_GUIDANCE) : '')
            + (runner.config.revision ? '\n' + REVISION_CONTEXTS.trigger : '')
            + (runner.config.supervision ? '\n每个单元绑定 completion。执行者提交成果报告，监督与计划倒查由联动流程串行执行。有待办监督检查点时按状态调用 dynamic_context_continue_supervision。' : ''),
          )
          + (runner.config.revision ? '\n' + JSON.stringify({ policy: runner.config.revision.policy }) : '')
      },
    })

    ctx.tools.register(defineTool({
      name: 'dynamic_context_graph_status',
      description: 'Distinguish graphs never created from a previously committed graph that is missing or invalid. Recovery is required before continuing a damaged workflow.\n' + jsonExample('Read graph presence', {}),
      parameters: {},
      projectPlanCapability: 'read_or_protocol',
      output: { schema: { type: 'object', additionalProperties: true }, render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }] },
      execute: (_args, exec) => {
        this.exact(exec.agent)
        return {
          mode: this.mode(exec.agent),
          base: null,
          linked: this.linkedPresence(exec.agent),
          instruction: 'Missing historical graphs require restoration of verified state. Do not start a new graph or infer that previous work never happened.',
        }
      },
    }), { when: ({ agent }) => this.isController(agent) })

    ctx.on('agent/created', async ({ agent }) => {
      if (!this.isController(agent)) return
      if (this.mode(agent) === 'full') this.mount(agent, this.record(agent))
      this.refresh(agent)
    })
    ctx.on('agent/disposed', ({ agent }) => this.release(agent))
    for (const agent of enumerateControllerAgents(ctx).filter(a => this.isController(a))) {
      if (this.mode(agent) === 'full') this.mount(agent, this.record(agent))
      this.refresh(agent)
    }
  }

  refresh(agent) {
    this.unfilter(agent)
    const managedAllow = this.allowedNames(agent)
    if (managedAllow) {
      const parent = scopeParentOf(agent)
      const disposers = []
      disposers.push(agent.ctx.tools.restrict({
        allow: [...managedAllow].filter(name => this.ctx.tools.get(name, parent) !== undefined),
      }))
      this.filters.set(agent, () => disposers.reverse().forEach(dispose => dispose()))
      return
    }
    if (this.record(agent)?.mode === 'full') {
      const tools = this.ctx.tools
      const scoped = agent.ctx.tools
      const disposers = []
      this.filters.set(agent, () => { for (const dispose of disposers.reverse()) dispose() })
      const parent = scopeParentOf(agent)
      const allow = [...CONTROLLER_TOOLS].filter(name => tools.get(name, parent) !== undefined)
      disposers.push(scoped.restrict({ allow }))
    }
  }

  syncControllerTools(agent) {
    const runner = this.entries.get(agent)?.runner
    if (!runner) return
    this.roleExtensions ??= new Map()
    const previous = this.roleExtensions.get(agent)
    const scope = { ...roleScope(runner), sessionId: agent.session.id }
    const registry = roleTools(runner)
    const metadata = registry.list()
    const inherited = registry.linkedIds('controller', scope).filter(id => this.ctx.tools.get(id, scopeParentOf(agent)))
    const key = digest([metadata, scope, inherited])
    if (previous?.key === key) return
    previous?.disposers.forEach(dispose => dispose())
    const disposers = []
    for (const tool of roleTools(runner).nativeDefinitions('controller', scope, { runner, sourceAgent: agent })) {
      if (this.ctx.tools.get(tool.name, agent)) reject('ROLE_TOOL_SHADOW_FORBIDDEN')
      disposers.push(agent.ctx.tools.register({ ...tool, projectPlanCapability: 'read_or_protocol' }))
    }
    this.roleExtensions.set(agent, { key, disposers })
  }

  guardController({ agent, name, arguments: args }) {
    if (DISABLED_ENTRY_TOOLS.has(name)) return `${DISABLED_ENTRY_CODE}: ${DISABLED_ENTRY_NOTICE}`
    if (!agent) return
    const allow = this.allowedNames(agent)
    if (allow && !allow.has(name)) {
      return this.mode(agent) === 'full'
        ? `DYNAMIC_CONTEXT_CONTROLLER_TOOL_NOT_ALLOWED: ${name}. The program owns planning and dispatch; use dynamic_context_workflow and inspect lifecycle.`
        : `DYNAMIC_CONTEXT_ROUTE_REQUIRED: ${name}. The user can select the unit workflow mode with /task-graph.`
    }
    if (allow) {
      const key = agent.session?.id ?? agent.id
      if (this.lifecycle.nativeToolBlocks.has(key) || this.lifecycle.record(agent)?.toolErrorBlock) {
        return 'DIRECT_TOOL_ERROR_BLOCKED'
      }
      const runner = this.entries.get(agent)?.runner ?? this.template
      const policy = this.controllerPolicies.get(agent) ?? this.controllerPolicy(agent)
      if (!roleTools(runner).admits(policy, name, args, runner.config.projectRoot)) return 'ROLE_TOOL_DENIED'
    }
    if (allow && ADVANCE_TOOLS.has(name) && this.planOnly(agent)) return PLAN_MODE_DENIAL
    if (allow) return
    const entry = this.entries.get(agent)
    if (!entry && (!this.isController(agent) || this.record(agent)?.mode !== 'full')) return
    if (ADVANCE_TOOLS.has(name) && this.planOnly(agent)) return PLAN_MODE_DENIAL
    if (name === 'todo_write') {
      return 'DYNAMIC_CONTEXT_CONTROLLER_TOOL_NOT_ALLOWED: todo_write is the native list. Use dynamic_context_submit to submit the task graph and context graph.'
    }
    if (!CONTROLLER_TOOLS.has(name) && !entry?.tools.names.has(name)) {
      return `DYNAMIC_CONTEXT_CONTROLLER_TOOL_NOT_ALLOWED: ${name} is outside the controller tools. Use read-only planning tools, submit the joint graphs, and dispatch work through dynamic_context_run_next when ready.`
    }
  }

  unfilter(agent) {
    const dispose = this.filters.get(agent)
    this.filters.delete(agent)
    dispose?.()
  }

  async unmount(agent) {
    this.orchestrator?.cancel(agent)
    this.controllerSteps.delete(agent)
    this.controllerModels.delete(agent)
    this.roleExtensions?.get(agent)?.disposers.forEach(dispose => dispose())
    this.roleExtensions?.delete(agent)
    const entry = this.entries.get(agent)
    const previous = this.closingRunners.get(agent)
    if (!entry) return previous
    this.entries.delete(agent)
    const closing = Promise.withResolvers()
    this.closingRunners.set(agent, closing.promise)
    try {
      try {
        entry.restoreModel()
        entry.tools.dispose()
        entry.workflow()
      } finally {
        try { await entry.runner.close() } finally { await previous }
      }
      closing.resolve()
    } catch (error) {
      closing.reject(error)
    } finally {
      if (this.closingRunners.get(agent) === closing.promise) this.closingRunners.delete(agent)
    }
    return closing.promise
  }

  release(agent) {
    this.orchestrator?.cancel(agent)
    this.unfilter(agent)
    return this.unmount(agent)
  }

  ensureIdle(agent) {
    const key = agent?.session?.id ?? agent?.id
    if (this.orchestrator?.running.has(key) || this.orchestrator?.running.has(agent)) {
      reject('DYNAMIC_CONTEXT_MODE_CHANGE_REQUIRES_IDLE_BOUNDARY')
    }
    const runner = this.entries.get(agent)?.runner
    runner?.assertGraphEvidence()
    const state = runner?.graph.read()
    if (runner?.busy || state?.graph.state.active || (state?.supervision && state.supervision.phase !== 'READY')) {
      reject('DYNAMIC_CONTEXT_MODE_CHANGE_REQUIRES_IDLE_BOUNDARY')
    }
  }

  async ask(agent, question, options, signal, { id = 'dynamic-context-mode', header = '任务执行方式' } = {}) {
    const questions = this.ctx.get('userQuestions')
    if (!questions) reject('DYNAMIC_CONTEXT_USER_QUESTION_SERVICE_REQUIRED')
    const answer = await questions.ask({
      agent,
      signal,
      questions: [{
        id,
        header,
        question,
        options: options.map(({ label, description }) => ({ label, description })),
        multiSelect: false,
      }],
    })
    signal?.throwIfAborted()
    this.exact(agent)
    const row = answer.answers?.find(item => item.id === id)
    if (!row || row.selected?.length !== 1 || row.custom?.trim()) return null
    return options.find(option => option.label === row.selected[0])?.mode ?? null
  }

  policy(agent, evidence = {}) {
    const messages = agent.session.deriveMessages().filter(row => row.role === 'user' && row.source?.kind === 'user')
    const command = evidence.commandId && agent.session.snapshotEvents().find(row =>
      row.type === 'command/run' && row.data.commandId === evidence.commandId
      && row.data.name === 'task-graph' && row.data.source?.kind === 'user',
    )
    const requirements = messages.map((row, i) => ({
      id: `user_${i}`,
      text: textOf(row) || '[用户消息含非文本内容；必须回看原消息，不能自行推断或放宽约束。]',
    }))
    if (command) {
      requirements.push({
        id: 'task_graph_command',
        text: command.data.args?.trim() || '用户主动要求使用单元工作流；若尚无具体任务，先询问任务内容，不得自行虚构任务。',
      })
    }
    if (!requirements.length) reject('DYNAMIC_CONTEXT_USER_TASK_CONTRACT_REQUIRED')
    return { objective: '完成本会话用户授权的任务，保持原始约束与验收标准。', requirements }
  }

  async requestGraph({ agent, commandId, rawInput, signal }) {
    this.exact(agent)
    signal.throwIfAborted()
    const command = agent.session.snapshotEvents().find(row =>
      row.type === 'command/run' && row.data.commandId === commandId
      && row.data.name === 'task-graph' && row.data.args === rawInput && row.data.source?.kind === 'user',
    )
    if (!command) reject('DYNAMIC_CONTEXT_HUMAN_COMMAND_REQUIRED')
    if (this.pending.has(agent)) reject('UNITFLOW_ACTIVATION_PENDING')
    const prior = this.record(agent)
    this.pending.add(agent)
    let result
    try {
      if (prior?.mode === 'full') {
        this.mount(agent, prior).admitWorkflowRelease()
        result = { mode: 'full', alreadySelected: true }
      } else {
        result = await this.set(agent, 'full', { source: 'human-command', commandId }, signal)
      }
    } finally {
      this.pending.delete(agent)
    }
    signal.throwIfAborted()
    this.exact(agent)
    const message = createUserMessage({
      source: rawInput.trim() ? { kind: 'user' } : { kind: 'dynamic-context', form: 'notice', summary: '主动单元工作流入口' },
      content: [{ type: 'text', text: rawInput.trim() || '完整单元工作流已核验启用。沿用当前真实任务；尚无任务内容时先询问。' }],
    })
    if (result.mode === 'full' && this.record(agent)?.unitWorkflowVersion === 2) {
      const hasSystem = agent.session.deriveMessages().some(row => row.role === 'system' && row.source?.kind === 'system-prompt')
      appendPluginRecordCompat(agent.session, 'plugin:dynamic-context/command-delivery-v2', {
        commandId, messageId: message.id, contentHash: digest(message.content), hasSystem,
      })
    }
    agent.steer(message)
    const label = MODE_OPTIONS.find(row => row.mode === result.mode)?.label ?? '完整单元工作流'
    return { kind: 'success', text: `已选择${label}，要求已交给当前 Agent。` }
  }

  async set(agent, mode, evidence, signal) {
    this.exact(agent)
    signal?.throwIfAborted()
    this.ensureIdle(agent)
    if (mode !== 'native' && !this.template.taskGraph.inProject(agent.session)) {
      reject('DYNAMIC_CONTEXT_TASK_GRAPH_PROJECT_UNAVAILABLE')
    }
    if (mode !== 'full' || evidence?.source !== 'human-command' || !evidence.commandId) {
      reject('DYNAMIC_CONTEXT_HUMAN_COMMAND_REQUIRED')
    }
    const row = {
      version: 1,
      sessionId: agent.session.id,
      mode,
      evidence,
      ...(mode === 'full' ? { unitWorkflowVersion: 2, policy: this.policy(agent, evidence), preferences: this.template.preferences?.() ?? {} } : {}),
    }
    await this.unmount(agent)
    signal?.throwIfAborted()
    this.exact(agent)
    try {
      if (mode === 'full') this.mount(agent, row).admitWorkflowRelease()
      appendPluginRecordCompat(agent.session, MODE_RECORD, row)
      if (!(await this.ctx.sessions.flush(agent.session))) reject('DYNAMIC_CONTEXT_MODE_NOT_DURABLE')
      signal?.throwIfAborted()
      this.exact(agent)
    } catch (error) {
      if (mode === 'full') await this.unmount(agent)
      throw error
    }
    this.refresh(agent)
    const lifecycle = mode === 'full' && this.orchestrator ? await this.orchestrator.configure(agent, signal) : null
    const key = agent.session.id
    const isQueued = Boolean(this.orchestrator && (this.orchestrator.queued.has(key) || this.orchestrator.queued.has(agent)))
    return {
      mode,
      ...(this.orchestrator && mode === 'full'
        ? {
            lifecycle: lifecycle ?? { phase: 'NEEDS_EXECUTION_CHOICE' },
            instruction: isQueued
              ? 'Independent planning and program dispatch are scheduled. Do not plan or execute in the controller.'
              : lifecycle
                ? 'Existing workflow retained without automatic restart. Use dynamic_context_workflow(action:continue) to continue explicitly.'
                : 'Ask for execution preference with dynamic_context_workflow(action:start).',
          }
        : {}),
      ...(mode === 'full' && !this.orchestrator ? { nextTool: 'dynamic_context_submit', workflowId: this.entries.get(agent).runner.config.interop.workflowId } : {}),
    }
  }

  mount(agent, row) {
    if (this.closed) reject('DYNAMIC_CONTEXT_RUNNER_CLOSED')
    if (this.entries.has(agent)) return this.entries.get(agent).runner
    this.exact(agent)
    const key = digest({ id: agent.session.id, createdAt: agent.session.header.createdAt, cwd: agent.session.header.cwd })
    const base = withPreferences(this.template.config, row.preferences)
    const projectRoot = fs.realpathSync(agent.session.header.cwd)
    const config = {
      ...base,
      workflowLimits: this.template.currentWorkflowLimits?.() ?? base.workflowLimits,
      projectRoot,
      storageRoot: base.storageRoot ?? base.projectRoot,
      directory: path.join(base.directory, 'workflows', key),
      interop: { enabled: true, workflowId: `workflow_${key.slice(0, 40)}` },
      ...(base.revision ? { revision: { ...base.revision, policy: row.policy } } : {}),
      ...(base.direct?.runtime ? { direct: { ...base.direct, runtime: { ...base.direct.runtime, cwd: '.' } } } : {}),
    }
    if (row.unitWorkflowVersion === 2) {
      config.supervision = true
      config.supervisionContext = 'reports'
      config.revision = { maxOutputTokens: base.maxOutputTokens, ...base.revision, policy: row.policy }
      config.direct = { ...config.direct, durable: true }
    }
    const templatePolicy = getResolvedRolePolicy(this.template.config)
    const resolvePolicyPath = (rootDir, file) => {
      if (!file) return null
      const full = path.resolve(rootDir ?? '.', file)
      try { return fs.realpathSync(full) } catch { return full }
    }
    if (
      templatePolicy
      && resolvePolicyPath(projectRoot, config.rolePolicyFile) === resolvePolicyPath(base.projectRoot, base.rolePolicyFile)
      && canonical(config.rolePolicy ?? null) === canonical(base.rolePolicy ?? null)
    ) {
      bindResolvedRolePolicy(config, templatePolicy)
      if (config.rolePolicy && canonical(config.rolePolicy) === canonical(templatePolicy)) {
        config.rolePolicy = templatePolicy
      }
    }
    const runner = this.createRunner(config)
    runner.unitWorkflowVersion = 2
    runner.controller = agent
    runner.interaction = this
    const workflow = connectWorkflow(this.ctx, runner)
    const tools = registerControlTools(agent.ctx, runner, {
      submit: (proposal, exec) => this.submit(runner, proposal, exec),
      recover: (targetRunner, exec) => this.recover(targetRunner, exec),
    })
    const model = agent.model
    const descriptor = Object.getOwnPropertyDescriptor(model, 'current')
    const original = model.current
    const current = () => {
      const inherited = original.call(model)
      return inherited && this.controllerRequest(agent, inherited)
    }
    Object.defineProperty(model, 'current', { configurable: true, writable: true, value: current })
    const restoreModel = () => {
      if (model.current !== current) return
      if (descriptor) Object.defineProperty(model, 'current', descriptor)
      else delete model.current
    }
    this.entries.set(agent, { runner, workflow, tools, restoreModel })
    runner.output.bindConversation(runner)
    return runner
  }

  async submit(runner, proposal, exec) {
    const agent = exec.agent
    runner.assertController(agent)
    const presence = runner.graphPresence()
    if (presence.recoveryRequired) {
      return { status: 'ERROR', code: 'GRAPH_RECOVERY_REQUIRED', graphPresence: presence, nextTool: 'dynamic_context_recover_graphs' }
    }
    if (!proposal || typeof proposal !== 'object' || Array.isArray(proposal)) {
      reject('DYNAMIC_CONTEXT_INVALID_GRAPH_PROPOSAL')
    }
    const task = proposal.taskGraph != null
    const context = proposal.contextGraph != null
    if ((!task || !context) && presence.previouslyCommitted) {
      return {
        status: 'ERROR',
        code: 'PARTIAL_UPDATE_REQUIRES_REVISION',
        instruction: 'Both graphs were previously committed. An incomplete replacement proposal cannot discard either graph. Use the revision workflow.',
      }
    }
    if (Boolean(task) !== Boolean(context)) reject('UNITFLOW_COMPLETE_CONTRACT_REQUIRED')
    if (!task) reject('DYNAMIC_CONTEXT_TASK_GRAPH_REQUIRED')
    const state = runner.submit(proposal, { sourceAgent: agent })
    if (!(await this.ctx.sessions.flush(agent.session))) reject('DYNAMIC_CONTEXT_GRAPH_RECEIPT_NOT_DURABLE')
    const status = runner.status()
    return {
      revision: state.revision,
      contextVersion: state.contexts.version,
      ...ruleSummary(state.graph.state.plan),
      status,
      ...this.readyLeafCall(status, this.planOnly(agent)),
    }
  }

  async close() {
    this.closed = true
    const agents = new Set([...this.entries.keys(), ...this.closingRunners.keys()])
    try {
      const results = await Promise.allSettled([...agents].map(agent => this.release(agent)))
      const failure = results.find(result => result.status === 'rejected')
      if (failure) throw failure.reason
    } finally {
      for (const dispose of this.filters.values()) dispose()
      this.filters.clear()
    }
  }

  async recover(runner, exec) {
    runner.assertController(exec.agent)
    const plan = runner.graphPresence()
    if (!plan.recoveryRequired) return { status: plan.state, changed: false }
    if (!plan.canRestore) {
      await this.ask(exec.agent, '记录表明图曾存在，但当前没有可验证的完整恢复副本。暂停本流程，保留现场以核对原始记录？', [
        { mode: 'keep', label: '保留现场并核查（推荐）', description: '不新建图、不降级、不重放执行。' },
        { mode: 'wait', label: '等待提供恢复副本', description: '保持恢复状态，等待宿主核对可信资料。' },
      ], exec.signal)
      return { status: 'RECOVERY_REQUIRED', changed: false, plan }
    }
    const answer = await this.ask(
      exec.agent,
      `图曾经成功提交，现在缺失或损坏。是否恢复已核验的第 ${plan.restoreRevision} 版完整快照？恢复会保留活动尝试，不自动重新执行。`,
      [
        { mode: 'restore', label: '恢复已核验快照（推荐）', description: '原样恢复两张图、进度、报告和活动尝试。' },
        { mode: 'wait', label: '暂停并保留现场', description: '不恢复、不重新建图、不自动降级。' },
      ],
      exec.signal,
    )
    if (answer !== 'restore') return { status: 'RECOVERY_REQUIRED', changed: false, plan }
    return runner.restoreGraphs({
      sourceAgent: exec.agent,
      expectedWitnessChecksum: plan.expectedWitnessChecksum,
      signal: exec.signal,
    })
  }
}
