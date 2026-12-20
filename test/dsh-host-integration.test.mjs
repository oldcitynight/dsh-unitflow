// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { Context } from '@deepseek-ai/cordis'
import Llm from '@deepseek-ai/dsh-llm'
import { SessionsPlugin as Sessions, resolveAgentLoopPluginConfig } from '../compat/dsh-shims.mjs'
import Projections from '@deepseek-ai/dsh-session-projection'
import Prompts from '@deepseek-ai/dsh-system-prompt'
import Tools from '@deepseek-ai/dsh-tools'
import Agents from '@deepseek-ai/dsh-agent'
import AgentLoop from '@deepseek-ai/dsh-agent-loop'
import TokenMeter from '@deepseek-ai/dsh-token-meter'
import SandboxPolicy from '@deepseek-ai/dsh-sandbox-policy'
import Filesystem from '@deepseek-ai/dsh-fs-sandbox'
import WorkingDirectory from '@deepseek-ai/dsh-working-directory'
import Approval from '@deepseek-ai/dsh-user-approval'
import Subprocess from '@deepseek-ai/dsh-subprocess-local'
import Sandbox from '@deepseek-ai/dsh-sandbox-local'
import Shell from '@deepseek-ai/dsh-bash-sandbox'
import * as ShellEnv from '@deepseek-ai/dsh-shell-env'
import Skills from '@deepseek-ai/dsh-skill'
import * as PersistenceMod from '@deepseek-ai/dsh-session-persistence-jsonl'
import { REPORT_GENERATE } from 'unitflow-core/engine/evidence/report-draft.mjs'
import { prepareRuleSubmission } from 'unitflow-core/engine/rules/rule-audit.mjs'
import { directRevisionRole } from 'unitflow-core/engine/runtime/revision-runtime.mjs'
import { ToolErrorPolicy, toolErrorBlock, toolErrorBlocked } from 'unitflow-core/engine/policies/tool-error-policy.mjs'
import { FLOW_SERVICE, LEGACY_FLOW_SERVICE } from 'unitflow-core/engine/workflow/runtime.mjs'
import { createDirectHost } from '../host.mjs'
import * as UnitFlowPlugin from '../index.mjs'
import { createDshToolsAdapter } from '../adapter/tools-adapter.mjs'
import { installNativeExecutor, listToolsInScope, resolvePersistencePlugin } from '../compat/dsh-shims.mjs'
import { createTempWorkspace, startMockSseServer } from './helpers/mock-sse-server.mjs'

const EXPECTED_FLOW_TABLES = [
  'flow_binding',
  'flow_event',
  'flow_index',
  'flow_invocation',
  'flow_material',
  'flow_owner',
  'flow_script_archive',
  'flow_script_recovery',
  'flow_source',
  'flow_step',
]

function makeHierarchicalV2Proposal() {
  return {
    planningReport: {
      understanding: 'Write deliverable/out.txt using native DSH filesystem tools, verify its content via read, and produce an audited report.',
      assumptions: ['Project workspace is writable under workspace-write sandbox'],
      design: 'Single v2 root unit routed to direct execution using native write and read tools.',
      acceptanceStrategy: 'Verify deliverable/out.txt content and tool receipts match requirement req_deliver_file.',
      verification: {
        version: 1,
        requirements: [
          {
            id: 'req_deliver_file',
            origin: 'USER',
            statement: 'Create deliverable/out.txt containing UNITFLOW_DSH_VERIFIED and verify by reading it back.',
            source: 'Host test contract',
            verification: 'Check native read tool receipt for deliverable/out.txt contains UNITFLOW_DSH_VERIFIED.',
            required: true,
          },
        ],
        deliveryRequired: false,
      },
    },
    taskGraph: {
      title: 'DSH Host Integration Hierarchical v2 Workflow',
      ruleVersion: 1,
      hierarchy: { version: 2, maxGroupDepth: 3 },
      nodes: [{ key: 'root', kind: 'leaf', label: 'Deliver Output File' }],
      edges: [],
    },
    contextGraph: {
      nodes: [
        { key: 'target_spec', content: 'Write exact payload UNITFLOW_DSH_VERIFIED to deliverable/out.txt.', parents: [] },
      ],
      bindings: [
        {
          task: 'root',
          instruction: 'Use write to create deliverable/out.txt with UNITFLOW_DSH_VERIFIED, then read it back and submit the execution report.',
          baseline: {
            conditions: ['DSH direct runtime filesystem module active'],
            objective: 'Deliver and verify deliverable/out.txt',
            executionCriteria: ['Invoke write to create deliverable/out.txt', 'Invoke read to verify deliverable/out.txt'],
            acceptanceCriteria: ['deliverable/out.txt exists and reads back UNITFLOW_DSH_VERIFIED'],
            facts: ['target_spec bound'],
          },
          contexts: ['target_spec'],
          inheritReports: [],
          tools: ['write', 'read'],
          completion: { kind: 'artifact', path: 'deliverable/out.txt' },
        },
      ],
    },
  }
}

function makeDirectHostConfig(ws, endpoint, storageFormat) {
  return {
    storageFormat,
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    provider: 'mock-openai',
    model: 'mock-unitflow-model',
    transport: 'direct',
    systemPrompt: 'You are a deterministic DSH UnitFlow integration test worker.',
    allowedTools: ['write', 'read'],
    supervision: true,
    supervisionContext: 'reports',
    unitFinalReport: true,
    revision: {
      policy: {
        objective: 'Create and verify deliverable/out.txt containing UNITFLOW_DSH_VERIFIED.',
        requirements: [
          { id: 'req_deliver_file', text: 'Create deliverable/out.txt containing UNITFLOW_DSH_VERIFIED and verify by reading it back.' },
        ],
      },
      maxOutputTokens: 2048,
    },
    direct: {
      endpoint,
      api: 'openai-compatible',
      protocol: 'chat-completions',
      durable: true,
      runtime: {
        modules: ['filesystem', 'state'],
        sandboxMode: 'workspace-write',
        approvalPolicy: 'never',
        instructions: false,
      },
    },
    maxOutputTokens: 2048,
    maxRequestsPerTask: 8,
    timeoutMs: 30000,
  }
}

function createLifecycleMockHandler() {
  const stats = {
    executorCalls: 0,
    roles: [],
    executorMessagesSeen: [],
  }

  const handler = body => {
    const messages = body.messages ?? []
    const system = String(messages[0]?.content ?? '')
    const user = String(messages[1]?.content ?? '')

    // Executor turns have <direct_host_facts> in system prompt and native tool declarations
    if (system.includes('<direct_host_facts>')) {
      stats.executorCalls++
      stats.roles.push('executor')
      stats.executorMessagesSeen.push(messages.map(m => m.role))

      if (stats.executorCalls > 2) {
        throw new Error(`Unexpected executor turn ${stats.executorCalls}; last message: ${JSON.stringify(messages.at(-1))}`)
      }

      if (stats.executorCalls === 1) {
        return {
          id: 'resp_exec_turn_1',
          toolCalls: [
            {
              id: 'call_write_out',
              name: 'write',
              arguments: {
                file_path: 'deliverable/out.txt',
                content: 'UNITFLOW_DSH_VERIFIED\n',
              },
            },
            {
              id: 'call_read_out',
              name: 'read',
              arguments: {
                file_path: 'deliverable/out.txt',
              },
            },
          ],
        }
      }

      // Turn 2 (after durable close + reopen + resumeActive!):
      // Verify prior tool outputs are already in messages (NOT replayed!)
      const toolMsgs = messages.filter(m => m.role === 'tool')
      assert.ok(toolMsgs.some(m => m.tool_call_id === 'call_write_out'), 'prior write receipt must exist in resumed history')
      assert.ok(toolMsgs.some(m => m.tool_call_id === 'call_read_out'), 'prior read receipt must exist in resumed history')
      const readReceiptMsg = toolMsgs.find(m => m.tool_call_id === 'call_read_out')
      assert.ok(String(readReceiptMsg.content).includes('UNITFLOW_DSH_VERIFIED'), 'read receipt must contain written payload')

      const outSha256 = createHash('sha256').update('UNITFLOW_DSH_VERIFIED\n').digest('hex')
      const reportObj = {
        outcome: 'PASS',
        summary: 'Created deliverable/out.txt with UNITFLOW_DSH_VERIFIED and verified via native read.',
        artifacts: [{ kind: 'artifact', ref: 'deliverable/out.txt', sha256: outSha256 }],
        executionReport: {
          workHistory: [
            'Wrote UNITFLOW_DSH_VERIFIED to deliverable/out.txt via native write tool',
            'Read deliverable/out.txt via native read tool and observed UNITFLOW_DSH_VERIFIED',
          ],
          results: [
            {
              criterion: 'deliverable/out.txt exists and reads back UNITFLOW_DSH_VERIFIED',
              result: 'UNITFLOW_DSH_VERIFIED observed via native read tool',
              artifactRefs: ['deliverable/out.txt'],
              testIds: ['test_read_back'],
            },
          ],
          directories: [],
          tests: [
            {
              id: 'test_read_back',
              criterion: 'deliverable/out.txt exists and reads back UNITFLOW_DSH_VERIFIED',
              status: 'PASS',
              expected: 'UNITFLOW_DSH_VERIFIED',
              observed: 'UNITFLOW_DSH_VERIFIED',
              callId: 'call_read_out',
              quote: 'UNITFLOW_DSH_VERIFIED',
            },
          ],
          limitations: [],
          verification: [
            {
              requirementId: 'req_deliver_file',
              status: 'VERIFIED',
              method: 'REAL_INTERFACE',
              target: 'deliverable/out.txt',
              environment: 'dsh-direct-runtime-filesystem',
              testIds: ['test_read_back'],
              limits: [],
              conclusion: 'Native DSH write + read verified deliverable/out.txt contains UNITFLOW_DSH_VERIFIED.',
            },
          ],
        },
      }
      return {
        id: 'resp_exec_turn_2',
        toolCalls: [
          {
            id: 'call_report_generate',
            name: REPORT_GENERATE,
            arguments: { report: reportObj },
          },
        ],
      }
    }

    // Parse JSON user input for supervision / workflow roles
    let input = null
    try { input = JSON.parse(user) } catch {}

    // 1. Rule/submission independent reviewer
    if (input && (input.proposal || input.taskGraph) && !input.reports && !input.unit) {
      stats.roles.push('reviewer')
      return {
        id: 'resp_reviewer',
        text: JSON.stringify({
          verdict: 'APPROVE',
          reason: 'Hierarchical v2 submission and verification contract are valid.',
        }),
      }
    }

    // 2. unit_router -> EXECUTE root directly
    if (input?.unit && input?.scope) {
      stats.roles.push('unit_router')
      return {
        id: 'resp_unit_router',
        text: JSON.stringify({
          action: 'EXECUTE',
          reason: 'Root unit is directly executable with native write/read tools.',
        }),
      }
    }

    // 3. result_check -> ACCEPT
    if (input?.programValidation || (input?.contract && input?.task && !input?.reports) || system.includes('受理当前叶的处置请求')) {
      stats.roles.push('result_check')
      return {
        id: 'resp_result_check',
        text: JSON.stringify({
          verdict: 'ACCEPT',
          reason: 'Native DSH write and read tool receipts verify deliverable/out.txt.',
          issues: [],
        }),
      }
    }

    // 4. task_reporter -> final report citing child report
    if (Array.isArray(input?.reports) && input.reports.length > 0) {
      stats.roles.push('task_reporter')
      const rep = input.reports[0]
      const summaryQuote = rep.value?.result?.summary ?? rep.value?.summary ?? 'PASS'
      return {
        id: 'resp_task_reporter',
        text: JSON.stringify({
          title: 'DSH UnitFlow End-to-End Report',
          summary: 'Delivered and verified deliverable/out.txt across pause/reopen/resume.',
          achievements: ['Created deliverable/out.txt via native DSH write tool', 'Verified durable resume without replay'],
          limitations: [],
          verification: ['Native read receipt confirmed UNITFLOW_DSH_VERIFIED'],
          nextSteps: [],
          evidence: [
            {
              source: rep.source,
              sha256: rep.sha256,
              path: '/result/summary',
              quote: summaryQuote,
            },
          ],
        }),
      }
    }

    throw new Error(`Unexpected mock SSE request; system=${system.slice(0, 120)} user=${user.slice(0, 200)}`)
  }

  return { handler, stats }
}

for (const [storageFormat, defaultStorage] of [['files', false], ['sqlite', false], ['sqlite', true]]) {
  test(`createDirectHost end-to-end (${storageFormat}${defaultStorage ? ', default storageRoot' : ''} mode): v2 submit -> native write/read -> pauseAfterRequests:1 -> close -> reopen -> resumeActive -> CHECK_RESULT -> task_reporter -> COMPLETE`, process.platform === 'win32' ? { timeout: 120_000 } : {}, async () => {
    const ws = createTempWorkspace(`dsh-host-${storageFormat}-`)
    const mock = createLifecycleMockHandler()
    const server = await startMockSseServer(mock.handler)
    let host = null
    let reopened = null
    try {
      if (defaultStorage) ws.directory = path.join(ws.projectRoot, 'private-state')
      const config = makeDirectHostConfig(ws, server.endpoint, storageFormat)
      if (defaultStorage) delete config.storageRoot
      host = await createDirectHost(config)
      const runner = host.runner
      assert.ok(runner, 'host.runner (ctx.dynamicContext) must be available')
      assert.equal(host.unitFlow, runner, 'host.unitFlow alias must match host.runner')

      // Submit hierarchical v2 workflow with independent rule audit -> enables unitRoleVersion: 1
      const rawProposal = makeHierarchicalV2Proposal()
      const auditedProposal = await prepareRuleSubmission(
        runner,
        rawProposal,
        undefined,
        new AbortController().signal,
        directRevisionRole,
      )
      const submitted = runner.submit(auditedProposal)
      assert.equal(submitted.revision, 1)
      assert.equal(submitted.unitRoleVersion, 1)
      assert.equal(submitted.graph.state.plan.ruleVersion, 1)
      assert.equal(submitted.graph.state.plan.hierarchy.version, 2)

      // Run with pauseAfterRequests: 1 -> routes root to EXECUTE, runs executor turn 1 (native write + read), then pauses cleanly!
      const paused = await runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
      assert.equal(paused.paused, true, 'runNext must pause cleanly after 1 executor model request')
      assert.equal(paused.checkpoint.phase, 'PAUSED')
      assert.match(paused.checkpoint.checksum, /^[a-f0-9]{64}$/)
      assert.equal(mock.stats.executorCalls, 1)

      // Verify real native DSH write tool created deliverable/out.txt on disk!
      const deliverablePath = path.join(ws.projectRoot, 'deliverable', 'out.txt')
      assert.equal(fs.existsSync(deliverablePath), true, 'native DSH write tool must create deliverable/out.txt')
      assert.equal(fs.readFileSync(deliverablePath, 'utf8'), 'UNITFLOW_DSH_VERIFIED\n')
      const statBeforeResume = fs.statSync(deliverablePath)

      // Verify durable checkpoint persisted in expected backing store
      if (storageFormat === 'files') {
        const headPath = path.join(ws.directory, paused.runPrefix, 'continuation', 'head.json')
        assert.equal(fs.existsSync(headPath), true, 'files mode must persist continuation/head.json on disk')
        assert.equal(fs.existsSync(path.join(ws.directory, 'workflow.sqlite')), false, 'files mode must not create workflow.sqlite')
      } else {
        const sqlitePath = path.join(ws.directory, 'workflow.sqlite')
        assert.equal(fs.existsSync(sqlitePath), true, 'sqlite mode must create workflow.sqlite')
        assert.ok(runner.storage, 'sqlite mode must expose runner.storage')
        await runner.storage.flushBackup()
        const manifestFile = path.join(ws.directory, 'recovery', 'manifest.json')
        assert.equal(fs.existsSync(manifestFile), true, 'sqlite flushBackup() must emit recovery/manifest.json')
      }

      // Close host cleanly (simulating process restart)
      await host.close()
      host = null

      // Inspect SQLite tables while closed (or read-only) in sqlite mode
      if (storageFormat === 'sqlite') {
        const db = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'), { readOnly: true })
        try {
          const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'flow_%' ORDER BY name").all().map(r => r.name)
          assert.deepEqual(tables, EXPECTED_FLOW_TABLES, 'workflow.sqlite must contain the exact 10 flow_* tables')
          const headRow = db.prepare("SELECT name FROM files WHERE name LIKE '%/continuation/head.json'").all()
          assert.ok(headRow.length >= 1, 'continuation/head.json must be stored inside workflow.sqlite files table')
        } finally {
          db.close()
        }
      }

      // Reopen a fresh createDirectHost pointing to the same storage
      reopened = await createDirectHost(config)
      const resumedRunner = reopened.runner
      const statusBeforeResume = resumedRunner.status()
      assert.equal(statusBeforeResume.revision, paused.revision)
      assert.equal(statusBeforeResume.continuation.phase, 'PAUSED')
      assert.equal(statusBeforeResume.continuation.checksum, paused.checkpoint.checksum)
      assert.equal(statusBeforeResume.continuation.resumablePhase, true)

      const requestsBeforeResume = server.requests.length

      // Resume active attempt -> must NOT replay turn 1 or native write tool!
      const finished = await resumedRunner.resumeActive({
        expectedRevision: paused.revision,
        checkpointChecksum: paused.checkpoint.checksum,
      })
      assert.equal(finished.paused, undefined, 'resumed run must finish rather than pausing again')

      // Verify executor only executed ONE additional model request (turn 2 -> REPORT_GENERATE)
      assert.equal(mock.stats.executorCalls, 2, 'completed turn 1 must NOT be replayed on resume')
      assert.ok(server.requests.length > requestsBeforeResume)

      // Verify deliverable/out.txt was NOT rewritten (same inode & mtimeNs)
      const statAfterResume = fs.statSync(deliverablePath)
      assert.equal(statAfterResume.ino, statBeforeResume.ino)
      assert.equal(statAfterResume.mtimeMs, statBeforeResume.mtimeMs)

      // Verify supervision (result_check -> task_reporter) completed the workflow cleanly!
      assert.ok(mock.stats.roles.includes('result_check'), 'CHECK_RESULT supervision must run')
      assert.ok(mock.stats.roles.includes('task_reporter'), 'task_reporter must generate final report')

      const finalStatus = resumedRunner.status()
      assert.equal(finalStatus.taskGraph.goalReached, true)
      assert.equal(finalStatus.taskGraph.rootOutcome, 'PASS')
      assert.ok(finalStatus.supervision.finalReport)
      assert.equal(finalStatus.supervision.finalReport.title, 'DSH UnitFlow End-to-End Report')

      // In sqlite mode, flush boundary backup cleanly after terminal completion
      if (storageFormat === 'sqlite') {
        await resumedRunner.storage.flushBackup()
        const manifest = JSON.parse(fs.readFileSync(path.join(ws.directory, 'recovery', 'manifest.json'), 'utf8'))
        assert.ok(manifest.checksum && manifest.content, 'boundary backup manifest must be intact after completion')
      }
    } finally {
      if (reopened) await reopened.close()
      if (host) await host.close()
      await server.close()
      ws.cleanup()
    }
  })
}

test('Interactive Cordis plugin boot (apply with interaction.mode: interactive): registers /task-graph, services, dynamic_context_workflow, and ZERO transaction_graph_* tools', async () => {
  const ws = createTempWorkspace('dsh-interactive-boot-')
  const server = await startMockSseServer(() => ({ text: '{}' }))
  const ctx = new Context()
  const registeredCommands = []
  const registeredTypert = []
  try {
    for (const plugin of [Llm, Sessions, Projections, Prompts, Tools, Agents, TokenMeter]) {
      await ctx.plugin(plugin)
    }
    await installNativeExecutor(ctx)
    await ctx.plugin(AgentLoop, resolveAgentLoopPluginConfig(AgentLoop))
    await ctx.plugin(resolvePersistencePlugin(PersistenceMod), { root: path.join(ws.directory, 'native-sessions') })
    await ctx.plugin(SandboxPolicy, { mode: 'workspace-write', workspaceRoot: ws.projectRoot })
    await ctx.plugin(Filesystem, { cwd: ws.projectRoot })
    await ctx.plugin(WorkingDirectory, { defaultDirectory: ws.projectRoot })
    await ctx.plugin(Approval, { policy: 'never' })
    await ctx.plugin(Subprocess)
    await ctx.plugin(Sandbox)
    await ctx.plugin(ShellEnv, { dshHome: path.join(ws.base, '.dsh') })
    await ctx.plugin(Shell, { cwd: ws.projectRoot, timeoutMs: 30000, maxTimeoutMs: 60000 })
    await ctx.plugin(Skills)

    // Provide minimal Cordis services for interactive command + panel boot
    ctx.provide('commands', {
      register(def) {
        registeredCommands.push(def)
        return () => {}
      },
    })
    ctx.provide('typert', {
      resources: new Map([['session', {}]]),
      register(def) {
        registeredTypert.push(def)
        return () => {}
      },
      registerService() { return () => {} },
    })
    ctx.provide('sessionController', {
      async resolveAgent() {
        return { error: new Error('not-found') }
      },
    })

    const interactiveConfig = {
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      provider: 'mock-openai',
      model: 'mock-unitflow-model',
      transport: 'direct',
      systemPrompt: 'Interactive test prompt',
      allowedTools: ['read', 'write'],
      interaction: { mode: 'interactive', orchestration: true },
      direct: {
        endpoint: server.endpoint,
        api: 'openai-compatible',
        protocol: 'chat-completions',
        durable: true,
        runtime: {
          modules: ['filesystem', 'state'],
          sandboxMode: 'workspace-write',
          approvalPolicy: 'never',
          instructions: false,
        },
      },
    }

    await ctx.plugin(UnitFlowPlugin, interactiveConfig)
    // Allow nested Cordis inject() plugin forks (unitFlowPanel) to settle.
    await new Promise(resolve => setImmediate(resolve))

    // 1. /task-graph command registered
    const cmd = registeredCommands.find(c => c.name === 'task-graph')
    assert.ok(cmd, '/task-graph command must be registered')
    assert.equal(cmd.definitionId, 'dsh-unitflow:task-graph')

    // 2. All expected Cordis services provided
    assert.ok(ctx.get('unitFlowHost'), 'unitFlowHost service must be provided')
    assert.ok(ctx.get('unitFlowPanel'), 'unitFlowPanel service must be provided')
    assert.ok(ctx.get(FLOW_SERVICE), `${FLOW_SERVICE} (unitFlowWorkflows) service must be provided`)
    assert.ok(ctx.get(LEGACY_FLOW_SERVICE), `${LEGACY_FLOW_SERVICE} (dynamicContextWorkflows) service must be provided`)
    assert.equal(ctx.get(FLOW_SERVICE), ctx.get(LEGACY_FLOW_SERVICE), 'unitFlowWorkflows and dynamicContextWorkflows must reference same registry')
    assert.ok(ctx.get('dynamicContext'), 'dynamicContext service must be provided')
    assert.ok(ctx.get('unitFlow'), 'unitFlow service must be provided')
    assert.equal(ctx.get('dynamicContext'), ctx.get('unitFlow'))

    // 3. Panel Typert registration uses namespace transactionGraphView and service unitFlowPanel
    const panelContribution = registeredTypert.find(entry => entry.package === 'dsh-unitflow')
    assert.ok(panelContribution, 'unitFlowPanel must register its Typert contribution')
    assert.ok(panelContribution.invocations.every(inv => inv.service === 'unitFlowPanel' && inv.namespace === 'transactionGraphView'))

    // 4. dynamic_context_workflow registered, ZERO retired standalone transaction_graph_* tools!
    const allTools = listToolsInScope(ctx).map(t => t.name)
    assert.ok(allTools.includes('dynamic_context_workflow'), 'dynamic_context_workflow tool must be registered')
    assert.ok(allTools.includes('dynamic_context_graph_status'), 'dynamic_context_graph_status tool must be registered')
    const retired = allTools.filter(name => name.startsWith('transaction_graph_'))
    assert.deepEqual(retired, [], `Zero retired standalone transaction_graph_* tools allowed; found: ${retired.join(', ')}`)

    // 5. Default tool-errors.json policy is loaded automatically into runtime's ToolErrorPolicy
    const policySnap = ctx.get('dynamicContext').toolErrorPolicy.snapshot()
    assert.ok(
      policySnap.rules.some(r => r.ruleId === 'bash-sandbox-runner-failed'),
      'policies/tool-errors.json must be wired automatically into runtime toolErrorPolicy',
    )
  } finally {
    await ctx.fiber.dispose()
    await server.close()
    ws.cleanup()
  }
})

test('adapter/tools-adapter.mjs tools.catalog() exposes read_image, office_* <-> document_* aliases, and policies/tool-errors.json blocking rule', () => {
  const ws = createTempWorkspace('dsh-tools-catalog-')
  try {
    const adapter = createDshToolsAdapter({
      ctx: null,
      config: { projectRoot: ws.projectRoot, directory: ws.directory },
    })
    const catalog = adapter.catalog()

    assert.equal(catalog.visualEvidenceToolId, 'read_image')
    assert.deepEqual(catalog.toolAliases.office_render, ['document_render'])
    assert.deepEqual(catalog.toolAliases.document_render, ['office_render'])
    assert.deepEqual(catalog.toolAliases.office_convert, ['document_convert'])
    assert.deepEqual(catalog.toolAliases.document_convert, ['office_convert'])
    assert.deepEqual(catalog.toolAliases.office_recalculate, ['document_recalculate'])
    assert.deepEqual(catalog.toolAliases.document_recalculate, ['office_recalculate'])

    // Verify defaultToolErrorRules loaded from policies/tool-errors.json
    assert.ok(Array.isArray(catalog.defaultToolErrorRules) && catalog.defaultToolErrorRules.length >= 1)
    const runnerRule = catalog.defaultToolErrorRules.find(r => r.ruleId === 'bash-sandbox-runner-failed')
    assert.ok(runnerRule, 'policies/tool-errors.json bash-sandbox-runner-failed rule must be present')
    assert.equal(runnerRule.toolId, 'bash')
    assert.equal(runnerRule.nativeModule, 'shell')

    // Verify default rule triggers DIRECT_TOOL_ERROR_BLOCKED when evaluated via ToolErrorPolicy
    const policy = new ToolErrorPolicy({ defaultRules: catalog.defaultToolErrorRules })
    const snap = policy.snapshot()
    const match = toolErrorBlock(
      snap,
      {
        isError: true,
        content: [{ type: 'text', text: 'bwrap failed' }],
        value: { kind: 'foreground', sandbox: { runnerFailed: true } },
      },
      { role: 'executor', toolId: 'bash', callId: 'call_bash_1', nativeModules: ['shell'], legacy: true },
    )
    assert.ok(match, 'matching bash sandbox runnerFailed result must produce a tool error block')
    assert.equal(match.rules[0].ruleId, 'bash-sandbox-runner-failed')
    const err = toolErrorBlocked(match)
    assert.equal(err.code, 'DIRECT_TOOL_ERROR_BLOCKED')

    // Non-matching normal foreground bash result must NOT trigger a block
    const noMatch = toolErrorBlock(
      snap,
      {
        isError: false,
        content: [{ type: 'text', text: 'ok' }],
        value: { kind: 'foreground', exitCode: 0, sandbox: { runnerFailed: false } },
      },
      { role: 'executor', toolId: 'bash', callId: 'call_bash_2', nativeModules: ['shell'], legacy: true },
    )
    assert.equal(noMatch, null)
  } finally {
    ws.cleanup()
  }
})
