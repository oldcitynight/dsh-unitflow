// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import vm from 'node:vm'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { crc32 } from 'node:zlib'
import { z } from 'zod'
import { Context } from '@deepseek-ai/cordis'
import Llm, { createUserMessage, ToolCallId } from '@deepseek-ai/dsh-llm'
import { SessionsPlugin as Sessions, createSessionCompat, resolveAgentLoopPluginConfig } from '../compat/dsh-shims.mjs'
import Projections from '@deepseek-ai/dsh-session-projection'
import Prompts from '@deepseek-ai/dsh-system-prompt'
import Tools, { defineTool as nativeDefineTool } from '@deepseek-ai/dsh-tools'
import Agents from '@deepseek-ai/dsh-agent'
import AgentLoop from '@deepseek-ai/dsh-agent-loop'
import TokenMeter from '@deepseek-ai/dsh-token-meter'
import SandboxPolicy, { setSandboxMode } from '@deepseek-ai/dsh-sandbox-policy'
import Filesystem from '@deepseek-ai/dsh-fs-sandbox'
import Approval from '@deepseek-ai/dsh-user-approval'
import Subprocess from '@deepseek-ai/dsh-subprocess-local'
import Sandbox from '@deepseek-ai/dsh-sandbox-local'
import Shell from '@deepseek-ai/dsh-bash-sandbox'
import * as ShellEnv from '@deepseek-ai/dsh-shell-env'
import Skills from '@deepseek-ai/dsh-skill'
import * as PersistenceMod from '@deepseek-ai/dsh-session-persistence-jsonl'
import { RemoteError } from '@deepseek-ai/dsh-typert-protocol'
import { digest } from 'unitflow-core/graph'
import { createWorkflowScriptArchive, workflowScript } from 'unitflow-core/node-script-loader'
import { UnitFlowEngine, durableConfigHash as coreDurableConfigHash } from 'unitflow-core/engine/runtime/engine.mjs'
import { DirectJournal } from 'unitflow-core/engine/execution/direct-journal.mjs'
import { getResolvedRolePolicy } from 'unitflow-core/engine/policies/role-configuration.mjs'
import { UnitFlowOrchestrator, LIFECYCLE_RECORD } from 'unitflow-core/engine/runtime/orchestrator.mjs'
import { runPreplanning as runCorePreplanning, PLANNER_PROMPT_RECORD } from 'unitflow-core/engine/runtime/preplanning-core.mjs'
import { PLANNING_HISTORY_RECORD } from 'unitflow-core/engine/runtime/planning-history.mjs'
import { directContextWindow } from 'unitflow-core/engine/execution/compaction-policy.mjs'
import { inspectDelivery } from 'unitflow-core/engine/evidence/delivery-evidence.mjs'
import { REPORT_GENERATE } from 'unitflow-core/engine/evidence/report-draft.mjs'
import { createReferenceHost } from 'unitflow-core/testing/reference-host'
import { createFlowRegistry } from 'unitflow-core/engine/workflow/runtime.mjs'
import { createDshHost } from '../adapter/dsh-host.mjs'
import { DshBlobStore } from '../adapter/blob-store.mjs'
import { createDshEnvAdapter, createDshSessionAdapter, createDshUiAdapter } from '../adapter/session-adapter.mjs'
import { createDshLlmAdapter } from '../adapter/llm-adapter.mjs'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createDshToolsAdapter, createDshWorkspaceAdapter } from '../adapter/tools-adapter.mjs'
import { prepareDirectRuntime } from '../direct-runtime.mjs'
import { ExecutionOutput } from '../execution-output.mjs'
import { SessionInteraction } from '../interaction.mjs'
import { installHostServices } from '../host/services.mjs'
import { installPanel } from '../web/panel.mjs'
import {
  TOOL_REGISTRY_ERAS,
  createRetryPluginEffect,
  defineDshTool,
  detectToolRegistryEra,
  executeNativeToolCalls,
  importAccountPlugin,
  installNativeExecutor,
  isToolExecutable,
  preferredAccountPackage,
  resolveExecutableTools,
  resolvePersistencePlugin,
  resolveToolsPluginConfig,
} from '../compat/dsh-shims.mjs'
import { loadLines, packLines } from '../scripts/pack-line.mjs'
import {
  computeDurableConfigHash,
  convertAll,
  convertProfile,
  convertWorkflowInstance,
} from '../scripts/convert.mjs'
import { acquireFileLease } from '../platform/store.mjs'
import { createDirectHost } from '../host.mjs'
import { withPreferences } from '../settings.mjs'
import * as UnitFlowPlugin from '../index.mjs'
import { DynamicContextRuntime, validateConfig } from '../index.mjs'
import { storageBinding } from '../workflow-io.mjs'
import { WorkflowDatabase } from '../workflow-database.mjs'
import { createTempWorkspace, startMockSseServer } from './helpers/mock-sse-server.mjs'

const PACKAGE_ROOT = path.resolve(fileURLToPath(new URL('../', import.meta.url)))
const sha256 = value => createHash('sha256').update(value).digest('hex')
const seal = value => {
  const body = JSON.parse(JSON.stringify(value))
  return { ...body, checksum: digest(body) }
}

// ============================================================================
// 1. [P0] loadScript forwards all 4 positional args (FLOW_BOUND_SCRIPT_CHANGED + legacy archive recovery)
// ============================================================================

test('Audit #1: env.loadScript & createFlowRegistry forward all 4 positional args (FLOW_BOUND_SCRIPT_CHANGED + legacy archive recovery)', async () => {
  const ws = createTempWorkspace('audit-loadscript-')
  try {
    const scriptPath = path.join(ws.projectRoot, 'custom-flow.mjs')
    const originalCode = 'export async function betweenUnits() { return { ok: 1 } }\n'
    fs.writeFileSync(scriptPath, originalCode, 'utf8')

    const env = createDshEnvAdapter({ config: { projectRoot: ws.projectRoot, directory: ws.directory } })
    const registry = createFlowRegistry(
      { projectRoot: ws.projectRoot, workflowFlows: { scripts: { betweenUnits: 'custom-flow.mjs' } } },
      { loadScript: env.loadScript },
    )

    // Initial load captures exact script binding hash
    const first = await env.loadScript(scriptPath)
    assert.equal(typeof first.module.betweenUnits, 'function')
    const expected = { kind: 'script', hash: first.binding.hash, dependencies: first.binding.dependencies }

    // Mutate file on disk -> passing 4 positional args (file, expected, undefined, signal) MUST reject with FLOW_BOUND_SCRIPT_CHANGED!
    fs.writeFileSync(scriptPath, 'export async function betweenUnits() { return { ok: 2 } }\n', 'utf8')
    await assert.rejects(
      () => env.loadScript(scriptPath, expected, undefined, new AbortController().signal),
      err => err.code === 'FLOW_BOUND_SCRIPT_CHANGED',
    )
    // Also works through FlowRegistry.loadScript(file, expected, recovery, signal)
    await assert.rejects(
      () => registry.loadScript(scriptPath, expected, undefined, new AbortController().signal),
      err => err.code === 'FLOW_BOUND_SCRIPT_CHANGED',
    )

    // Legacy script archive recovery: restore original script from sealed archive even after file is deleted on disk!
    const archiveSrcRoot = path.join(ws.base, 'archive-src')
    fs.mkdirSync(archiveSrcRoot, { recursive: true })
    fs.writeFileSync(path.join(archiveSrcRoot, 'legacy-flow.mjs'), originalCode, 'utf8')
    const archive = await createWorkflowScriptArchive({
      sourceRoot: archiveSrcRoot,
      originalRoot: ws.projectRoot,
      entry: 'legacy-flow.mjs',
    })
    let verifiedFiles = 0
    const legacyExpected = { kind: 'script', hash: archive.entryHash }
    const recovered = await env.loadScript(
      archive.file,
      legacyExpected,
      {
        bytes: archive.bytes,
        sha256: archive.sha256,
        onVerified: count => { verifiedFiles = count },
      },
      new AbortController().signal,
    )
    assert.equal(verifiedFiles, 1, 'recovery.onVerified must fire when 4 positional args are forwarded')
    assert.deepEqual(await recovered.module.betweenUnits(), { ok: 1 })

    // Object spec form also forwards all 4 args cleanly
    await assert.rejects(
      () => env.loadScript({ file: scriptPath, expected, signal: new AbortController().signal }),
      err => err.code === 'FLOW_BOUND_SCRIPT_CHANGED',
    )
  } finally {
    ws.cleanup()
  }
})

// ============================================================================
// 2. [P0] llm-adapter: metering.estimateTools > 0, redirect: 'error', serializeRequest, httpStatus
// ============================================================================

test('Audit #2: llm-adapter estimateTools > 0, serializeRequest protocol override, redirect: error, and httpStatus propagation', async () => {
  const ws = createTempWorkspace('audit-llm-adapter-')
  const server = http.createServer((req, res) => {
    if (req.url === '/redirect') {
      res.writeHead(302, { location: '/target' })
      res.end()
      return
    }
    if (req.url === '/error-500') {
      res.writeHead(500, { 'content-type': 'application/json', 'x-request-id': 'req_err_500' })
      res.end(JSON.stringify({ error: { type: 'server_error', code: 'boom', message: 'internal failure' } }))
      return
    }
    res.writeHead(404)
    res.end()
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()

  try {
    const config = {
      projectRoot: ws.projectRoot,
      directory: ws.directory,
      provider: 'deepseek',
      model: 'deepseek-reasoner',
      direct: {
        endpoint: `http://127.0.0.1:${port}/error-500`,
        api: 'deepseek',
        protocol: 'chat-completions',
        responseModelAliases: [],
      },
    }
    const llm = createDshLlmAdapter({ ctx: null, config })

    // 1. metering.estimateTools(schemas) MUST return > 0 for both array and { tools } forms!
    const schemas = [
      {
        name: 'read',
        description: 'Read a file from disk',
        parameters: { type: 'object', properties: { file_path: { type: 'string' } }, required: ['file_path'] },
      },
    ]
    const arrayEstimate = llm.metering.estimateTools(schemas)
    const objEstimate = llm.metering.estimateTools({ tools: schemas })
    assert.ok(arrayEstimate > 0, `estimateTools(schemas) must be > 0, got ${arrayEstimate}`)
    assert.equal(arrayEstimate, objEstimate)
    assert.equal(llm.metering.estimateTools([]), 0)

    // 2. serializeRequest(payload, { protocol: 'messages' }) uses Messages wire format even when config.direct.protocol is chat-completions
    const payload = {
      model: 'deepseek-reasoner',
      max_tokens: 512,
      stream: true,
      messages: [
        { role: 'system', content: 'System prompt' },
        { role: 'user', content: 'Hello' },
      ],
    }
    const serializedMessages = llm.serializeRequest(payload, { protocol: 'messages' })
    assert.equal(serializedMessages.system, 'System prompt')
    assert.equal(serializedMessages.messages.length, 1)
    assert.equal(serializedMessages.messages[0].role, 'user')

    // 3. HTTP 500 error propagates httpStatus and serverRequestId to BOTH thrown error AND options.request receipt
    const reqReceipt = {}
    let caughtError = null
    try {
      await llm.complete(payload, {
        signal: new AbortController().signal,
        request: reqReceipt,
      })
    } catch (err) {
      caughtError = err
    }
    assert.ok(caughtError, 'HTTP 500 must throw')
    assert.equal(caughtError.httpStatus, 500)
    assert.equal(caughtError.serverRequestId, 'req_err_500')
    assert.equal(reqReceipt.httpStatus, 500)
    assert.equal(reqReceipt.serverRequestId, 'req_err_500')

    // 4. HTTP 302 redirect MUST fail with redirect: 'error' (never follow redirects!)
    const redirectLlm = createDshLlmAdapter({
      ctx: null,
      config: { ...config, direct: { ...config.direct, endpoint: `http://127.0.0.1:${port}/redirect` } },
    })
    await assert.rejects(
      () => redirectLlm.complete(payload, { signal: new AbortController().signal }),
      err => err.code === 'TRANSPORT' || /redirect|fetch failed/i.test(err.message),
    )
  } finally {
    await new Promise(resolve => server.close(resolve))
    ws.cleanup()
  }
})

// ============================================================================
// 3. [P0] storage-adapter unified .direct-execution.lock + codec + blob-store SQLite prefix safety
// ============================================================================

test('Audit #3: storage-adapter unified .direct-execution.lock mutual exclusion (DIRECT_EXECUTION_LEASE_HELD) & blob-store SQLite wildcard/case safety', async () => {
  const ws = createTempWorkspace('audit-storage-')
  let storage = null
  try {
    const workflowId = 'workflow_audit_unified_01'
    const config = {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      storageFormat: 'sqlite',
      interop: { enabled: true, workflowId },
    }
    storage = createDshStorageAdapter(config, { workflowId })

    // Acquiring 'workflow' MUST hold .direct-execution.lock and block acquiring workflowId (and vice versa!)
    const lease1 = await storage.acquireLease('workflow')
    try {
      assert.equal(fs.existsSync(path.join(ws.directory, '.direct-execution.lock')), true)
      await assert.rejects(
        () => storage.acquireLease(workflowId),
        err => err.code === 'DIRECT_EXECUTION_LEASE_HELD',
      )
      await assert.rejects(
        () => storage.acquireLease('workflow'),
        err => err.code === 'DIRECT_EXECUTION_LEASE_HELD',
      )
    } finally {
      lease1.release()
    }

    // Releasing allows acquiring via workflowId, which in turn blocks 'workflow'!
    const lease2 = await storage.acquireLease(workflowId)
    try {
      await assert.rejects(
        () => storage.acquireLease('workflow'),
        err => err.code === 'DIRECT_EXECUTION_LEASE_HELD',
      )
    } finally {
      lease2.release()
    }

    // Blob store SQLite prefix queries MUST NOT treat '_' or '%' as wildcards or fold ASCII case!
    storage.blobs.writeBytes('run_1/data.txt', Buffer.from('exact-underscore'))
    storage.blobs.writeBytes('runX1/data.txt', Buffer.from('false-match-underscore'))
    storage.blobs.writeBytes('RUN_1/data.txt', Buffer.from('false-match-uppercase'))
    storage.blobs.writeBytes('run%1/sub/item.txt', Buffer.from('exact-percent'))
    storage.blobs.writeBytes('runABC1/sub/item.txt', Buffer.from('false-match-percent'))

    assert.equal(storage.blobs.exists('run_1'), true)
    assert.deepEqual(storage.blobs.list('run_1'), ['data.txt'])
    assert.equal(storage.blobs.usageBytes('run_1'), Buffer.byteLength('exact-underscore'))
    assert.equal(storage.blobs.exists('run_2'), false)
    assert.deepEqual(storage.blobs.list('run%1'), ['sub'])
    assert.equal(storage.blobs.usageBytes('run%1'), Buffer.byteLength('exact-percent'))
  } finally {
    await storage?.close()
    ws.cleanup()
  }
})

// ============================================================================
// 4. [P1] ui.publishText real ExecutionOutput + onNotify external wake + protocol 1.0
// ============================================================================

test('Audit #4: ui.publishText writes real ExecutionOutput entries, onNotify resumes workflow wake, and host declares protocol 1.0', async () => {
  const ws = createTempWorkspace('audit-ui-notify-')
  try {
    // 1. ui.publishText writes real ExecutionOutput entries with exact title, body, and idempotency key
    const warnings = []
    const output = new ExecutionOutput(ws.directory, code => warnings.push(code))
    const ui = createDshUiAdapter({ ctx: null, output })

    await ui.publishText('sess_report_1', 'Final audited deliverable summary.', {
      stage: 'task_reporter',
      step: 0,
      taskId: 'node_root',
      title: '完整任务报告',
      key: 'hierarchy-final:run_42',
    })
    // Idempotent duplicate publish with same key & body must succeed cleanly without adding a second row
    await ui.publishText('sess_report_1', 'Final audited deliverable summary.', {
      stage: 'task_reporter',
      step: 0,
      taskId: 'node_root',
      title: '完整任务报告',
      key: 'hierarchy-final:run_42',
    })

    assert.deepEqual(warnings, [], 'ExecutionOutput must NOT emit EXECUTION_DISPLAY_WRITE_FAILED')
    const page = output.read()
    assert.equal(page.items.length, 1)
    assert.equal(page.items[0].title, '完整任务报告')
    assert.equal(page.items[0].stage, 'task_reporter')
    assert.equal(page.items[0].sessionId, 'sess_report_1')
    assert.equal(page.items[0].taskId, 'node_root')
    assert.equal(page.items[0].state, 'complete')
    assert.equal(page.items[0].preview, 'Final audited deliverable summary.')

    // 2. External workflow-control wake notification resumes via SessionInteraction.handleWorkflowControl -> orchestrator.resumeWorkflowEvent
    const resumedCalls = []
    const fakeController = { id: 'ctrl_1', session: { id: 'ctrl_1', snapshotEvents: () => [] } }
    const fakeRunner = {
      controller: fakeController,
      workflowId: 'workflow_notify_1',
    }
    const fakeCtx = { logger: { warn() {} } }
    const fakeInteraction = Object.create(SessionInteraction.prototype)
    fakeInteraction.ctx = fakeCtx
    fakeInteraction.orchestrator = {
      record: () => ({ waitingInvocation: 'inv_wait_1' }),
      resumeWorkflowEvent: async (agent, reason, invocation) => {
        resumedCalls.push({ agent, reason, invocation })
      },
    }
    const notifyUi = createDshUiAdapter({
      ctx: null,
      onNotify: event => fakeInteraction.handleWorkflowControl(fakeRunner, event),
    })

    notifyUi.notify({
      type: 'workflow-control',
      workflowId: 'workflow_notify_1',
      action: 'wake',
      invocation: 'inv_wake_99',
      superseded: [],
    })
    notifyUi.notify({
      type: 'workflow-control',
      workflowId: 'workflow_notify_1',
      action: 'propose',
      invocation: null,
      superseded: [],
    })
    notifyUi.notify({
      type: 'workflow-control',
      workflowId: 'workflow_notify_1',
      action: 'requestChange',
      invocation: null,
      superseded: ['inv_wait_1'],
    })
    await new Promise(resolve => setImmediate(resolve))

    assert.equal(resumedCalls.length, 3)
    assert.deepEqual(
      resumedCalls.map(({ reason, invocation }) => ({ reason, invocation })),
      [
        { reason: 'WORKFLOW_AWAITING_EVENT', invocation: 'inv_wake_99' },
        { reason: 'WORKFLOW_PROPOSAL_RETURNED', invocation: undefined },
        { reason: 'WORKFLOW_AWAITING_EVENT', invocation: 'inv_wait_1' },
      ],
    )

    // 3. createDshHost declares protocol { major: 1, minor: 0 } directly
    const host = createDshHost({
      ctx: null,
      config: { projectRoot: ws.projectRoot, directory: ws.directory, storageFormat: 'files' },
      storage: null,
    })
    assert.deepEqual(host.protocol, { major: 1, minor: 0 })
    assert.equal(Object.isFrozen(host.protocol), true)
  } finally {
    ws.cleanup()
  }
})

// ============================================================================
// 5. [P1] checkedTool rawArgs duplicate-key rejection in native wire calls
// ============================================================================

test('Audit #5: defineDshTool rejects duplicate JSON keys in native wire tool-call events', async () => {
  let executedCount = 0
  const tool = defineDshTool(nativeDefineTool, {
    name: 'audit_checked_tool',
    description: 'Duplicate-key test tool',
    parameters: {
      value: { type: 'integer', required: true },
    },
    output: {
      schema: { type: 'object', additionalProperties: true },
      render: (_args, res) => [{ type: 'text', text: JSON.stringify(res) }],
    },
    execute: args => {
      executedCount++
      return { ok: true, value: args.value }
    },
  })

  const makeExec = (callId, rawWireArgs) => ({
    callId,
    agent: {
      session: {
        snapshotEvents: () => [
          {
            type: 'assistant/message',
            data: {
              message: {
                role: 'assistant',
                content: [{ type: 'tool-call', id: callId, name: 'audit_checked_tool', arguments: rawWireArgs }],
              },
            },
          },
        ],
      },
    },
  })

  // Duplicate JSON key in raw wire string MUST reject even though JSON.parse already collapsed args to { value: 2 }!
  await assert.rejects(
    async () => tool.execute({ value: 2 }, makeExec('call_dup_1', '{"value":1,"value":2}')),
    err => err.code === 'MODEL_JSON_DUPLICATE_KEY',
  )
  assert.equal(executedCount, 0, 'tool body must NOT execute when duplicate JSON keys exist in wire args')

  // Unique JSON keys pass cleanly
  const okResult = await tool.execute({ value: 42 }, makeExec('call_ok_1', '{"value":42}'))
  assert.deepEqual(okResult, { ok: true, value: 42 })
  assert.equal(executedCount, 1)
})

// ============================================================================
// 6. [P1] tools-adapter toolBridge (nested token check, precheckTool, verifyTools) & workspace.resolvePublicPath ENOENT
// ============================================================================

test('Audit #6: tools-adapter precheckTool/verifyTools/nested-dispatch guards & workspace.resolvePublicPath symlink-safe ENOENT handling', async () => {
  const ws = createTempWorkspace('audit-tools-ws-')
  try {
    // 1. workspace.resolvePublicPath on non-existent file returns normalized path (NO raw ENOENT!)
    const workspace = createDshWorkspaceAdapter({
      ctx: null,
      config: { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory },
    })
    const missingResolved = workspace.resolvePublicPath('future/nested/output.txt')
    assert.equal(missingResolved, path.join(fs.realpathSync(ws.projectRoot), 'future', 'nested', 'output.txt'))

    // Symlinked parent directory MUST still reject with PROJECT_SYMLINK_REJECTED even if leaf does not exist
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-outside-'))
    try {
      fs.symlinkSync(outsideDir, path.join(ws.projectRoot, 'escape-link'), process.platform === 'win32' ? 'junction' : undefined)
      assert.throws(
        () => workspace.resolvePublicPath('escape-link/missing.txt'),
        err => err.code === 'PROJECT_SYMLINK_REJECTED',
      )
    } finally {
      fs.rmSync(outsideDir, { recursive: true, force: true })
    }

    // 2. toolBridge: precheckTool, verifyTools, and nested/repeated dispatch token check
    const toolAlpha = { name: 'alpha', description: 'Alpha', parameters: { type: 'object', properties: {} } }
    let currentToolAlpha = toolAlpha
    let executableToolAlpha = toolAlpha
    const registeredGuards = []
    let executeHandler = null

    const mockCtx = {
      get: key => {
        if (key === 'tools') {
          return {
            definitions: () => [currentToolAlpha],
            get: name => (name === 'alpha' ? currentToolAlpha : undefined),
            resolve: async () => ({ tools: [executableToolAlpha], dispose() {} }),
            executable: name => (name === 'alpha' ? executableToolAlpha : undefined),
            guard: fn => {
              registeredGuards.push(fn)
              return () => {}
            },
            execute: async ({ calls }) => executeHandler(calls),
          }
        }
        return undefined
      },
      on: () => () => {},
    }

    const toolsAdapter = createDshToolsAdapter({ ctx: mockCtx, config: { projectRoot: ws.projectRoot, directory: ws.directory } })
    const scope = await toolsAdapter.createExecutionScope({
      runtimeConfigured: false,
      allowedTools: ['alpha'],
      sessionId: 'sess_bridge_1',
    })

    try {
      // Healthy precheck & verifyTools pass
      scope.precheckTool('alpha')
      await scope.verifyTools(['alpha'])

      // Nested / repeated direct tool dispatch with a different exec.token MUST be denied
      executeHandler = async calls => {
        const firstExec = { token: 'tok_1', agent: null, parent: undefined, callId: calls[0].id, rootCallId: calls[0].id, name: 'alpha', arguments: {} }
        const nestedExec = { token: 'tok_2', agent: null, parent: undefined, callId: calls[0].id, rootCallId: calls[0].id, name: 'alpha', arguments: {} }
        assert.equal(registeredGuards[0](firstExec), undefined)
        const deniedMsg = registeredGuards[0](nestedExec)
        assert.match(String(deniedMsg), /Nested or repeated direct tool dispatch is not permitted/)
        return { results: [{ callId: calls[0].id, result: { isError: false, content: [{ type: 'text', text: 'ok' }] } }] }
      }
      await scope.executeTool({ callId: 'c_nest', name: 'alpha', args: {} })

      // Executable unavailability fails verifyTools with TASK_TOOL_NOT_AVAILABLE
      executableToolAlpha = undefined
      await assert.rejects(
        () => scope.verifyTools(['alpha']),
        err => err.code === 'TASK_TOOL_NOT_AVAILABLE',
      )
      executableToolAlpha = toolAlpha

      // Definition replacement fails precheckTool with DIRECT_TOOL_DEFINITION_CHANGED
      currentToolAlpha = { ...toolAlpha, description: 'Tampered' }
      assert.throws(
        () => scope.precheckTool('alpha'),
        err => err.code === 'DIRECT_TOOL_DEFINITION_CHANGED',
      )
    } finally {
      await scope.close()
    }
  } finally {
    ws.cleanup()
  }
})

// ============================================================================
// 7. [P1] Multi-version shims (Era 1 NativeToolRegistry/ToolStep.capture, importAccountPlugin, Cordis 4.0.5 retry effect)
// ============================================================================

test('Audit #7: Era 1 NativeToolRegistry/ToolStep.capture/toolStep, importAccountPlugin manifest priority, and Cordis 4.0.5 retry effect with ctx.fiber', async () => {
  // 7a. Era 1 (0.2.3-alpha.3) verbatim NativeToolRegistry + ToolStep.capture + declares + { toolStep }
  {
    const toolA = { name: 'read', description: 'Read file', parameters: { type: 'object', properties: {} } }
    let rootRegistryInstalled = null
    let capturedToolStep = null
    let executedBatchArg = null

    class MockNativeToolRegistry {}
    const mockPipeline = {
      NativeToolRegistry: MockNativeToolRegistry,
      ToolStep: {
        capture(_tools, _agent) {
          capturedToolStep = {
            tools: [toolA],
            declares: def => def === toolA,
            dispose() {},
          }
          return capturedToolStep
        },
      },
    }

    const toolsObj = {
      setRoot(reg) { rootRegistryInstalled = reg },
      getAll: () => [toolA],
      get: name => (name === 'read' ? toolA : undefined),
      execute: async arg => {
        executedBatchArg = arg
        return { results: arg.calls.map(c => ({ callId: c.id, result: { isError: false, content: [{ type: 'text', text: 'era1-step-ok' }] } })) }
      },
    }
    const era1Ctx = {
      tools: toolsObj,
      get: key => (key === 'tools' ? toolsObj : undefined),
      plugin: async pluginObj => {
        await pluginObj.apply(era1Ctx)
      },
    }

    assert.equal(detectToolRegistryEra(era1Ctx, { pipeline: mockPipeline }), TOOL_REGISTRY_ERAS.ERA1)
    const installed = await installNativeExecutor(era1Ctx, { pipeline: mockPipeline })
    assert.equal(installed.era, TOOL_REGISTRY_ERAS.ERA1)
    assert.equal(installed.installed, true)
    assert.ok(rootRegistryInstalled instanceof MockNativeToolRegistry, 'Era 1 must call ctx.tools.setRoot(new pipeline.NativeToolRegistry())')

    const resolved = await resolveExecutableTools(era1Ctx, { id: 'a1' }, null, { pipeline: mockPipeline })
    assert.equal(resolved.toolStep, capturedToolStep)
    assert.equal(isToolExecutable(era1Ctx, 'read', { id: 'a1' }, resolved.toolStep, { pipeline: mockPipeline }), toolA)
    assert.equal(isToolExecutable(era1Ctx, 'missing', { id: 'a1' }, resolved.toolStep, { pipeline: mockPipeline }), undefined)

    const out = await executeNativeToolCalls(era1Ctx, {
      calls: [{ id: 'c_e1', name: 'read', args: { file_path: 'a.txt' } }],
      agent: { id: 'a1' },
      toolSet: resolved.toolStep,
      pipeline: mockPipeline,
    })
    assert.equal(out.results[0].result.content[0].text, 'era1-step-ok')
    assert.equal(executedBatchArg.toolStep, capturedToolStep, 'Era 1 tools.execute must receive { toolStep } instead of { toolSet }')
    assert.equal(executedBatchArg.toolSet, undefined)
  }

  // 7b. importAccountPlugin() prefers @deepseek-ai/dsh-deepseek-account-platform on slots 2-9 even when BOTH packages exist
  {
    const tmpPkg = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-acct-'))
    try {
      fs.writeFileSync(
        path.join(tmpPkg, 'DSH-COMPATIBILITY.json'),
        JSON.stringify({ accountPackage: '@deepseek-ai/dsh-deepseek-account-platform' }),
        'utf8',
      )
      assert.equal(preferredAccountPackage({ packageRoot: tmpPkg }), '@deepseek-ai/dsh-deepseek-account-platform')
      const attempted = []
      const loaded = await importAccountPlugin({
        packageRoot: tmpPkg,
        loader: async specifier => {
          attempted.push(specifier)
          return { loaded: specifier }
        },
      })
      assert.deepEqual(attempted, ['@deepseek-ai/dsh-deepseek-account-platform'])
      assert.equal(loaded.loaded, '@deepseek-ai/dsh-deepseek-account-platform')

      // Without DSH-COMPATIBILITY.json, falls back to package.json peerDependencies
      fs.unlinkSync(path.join(tmpPkg, 'DSH-COMPATIBILITY.json'))
      fs.writeFileSync(
        path.join(tmpPkg, 'package.json'),
        JSON.stringify({ peerDependencies: { '@deepseek-ai/dsh-deepseek-account-platform': '0.2.1-rc.5' } }),
        'utf8',
      )
      assert.equal(preferredAccountPackage({ packageRoot: tmpPkg }), '@deepseek-ai/dsh-deepseek-account-platform')
    } finally {
      fs.rmSync(tmpPkg, { recursive: true, force: true })
    }
  }

  // 7c. createRetryPluginEffect on Cordis 4.0.5 (where ctx.fiber EXISTS!) + multiple disposer accumulation
  {
    const cordis405Ctx = {
      fiber: { uid: 7 }, // Exists on Cordis 4.0.5 too!
      get: k => (k === 'tools' ? { presentAs() {}, list: () => [] } : undefined),
    }
    const syncRetryApply = function apply() {} // Sync apply on <= 0.2.1-rc.5
    const eff = createRetryPluginEffect(cordis405Ctx, {
      session: { id: 's405' },
      projections: { stateOf: (_s, key) => ({ key, retry: 1 }) },
      retryApply: syncRetryApply,
    })
    assert.equal(eff.isCordis41, false, 'Cordis 4.0.5 with ctx.fiber must NOT be misclassified as Cordis 4.1')
    // BOTH register().stateOf() AND top-level stateOf() must exist and work!
    assert.deepEqual(eff.pluginCtx.sessionProjections.stateOf(null, 'llmRetry'), { key: 'llmRetry', retry: 1 })
    assert.deepEqual(eff.pluginCtx.sessionProjections.register().stateOf(null, 'llmRetry'), { key: 'llmRetry', retry: 1 })

    // Multiple effect() registrations must NOT invoke prematurely and MUST ALL run on dispose()!
    const disposedOrder = []
    eff.pluginCtx.effect(() => { disposedOrder.push('first') })
    eff.pluginCtx.effect(() => { disposedOrder.push('second') })
    assert.deepEqual(disposedOrder, [], 'Cordis 4.0.5 effect(cleanup) must not run before dispose()')
    await eff.dispose()
    assert.deepEqual(disposedOrder, ['second', 'first'])
  }
})

// ============================================================================
// 8. [P1] Lookup-era client bundle (--rpc-mode lookup), pack-line per-slot client + nodeRange, panel sessionId guard
// ============================================================================

test('Audit #8: build-client --rpc-mode lookup emits lookup bundle for real browsers, pack-line stamps per-slot rpcMode/nodeRange and fails --check if client.js missing', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-client-lookup-'))
  try {
    const lookupBundlePath = path.join(tmpDir, 'client-lookup.js')
    execFileSync(process.execPath, [
      path.join(PACKAGE_ROOT, 'scripts', 'build-client.mjs'),
      '--rpc-mode', 'lookup',
      '--out', lookupBundlePath,
    ], { cwd: PACKAGE_ROOT, encoding: 'utf8' })

    const bundleSource = fs.readFileSync(lookupBundlePath, 'utf8')
    assert.ok(bundleSource.includes('const __UNITFLOW_RPC_MODE__ = "lookup";'))

    // Execute lookup bundle inside browser VM sandbox WITHOUT ctx.typert (exact real browser shape!)
    let loaded = null
    const sandbox = {
      window: { __ModuleLoader__: { load(entry) { loaded = entry } } },
      console, AbortController, AbortSignal, URL, Date, Math, JSON, Map, Set, WeakMap, Symbol, Promise, setTimeout, clearTimeout,
    }
    sandbox.globalThis = sandbox
    vm.runInNewContext(bundleSource, sandbox, { filename: 'dsh-unitflow/client.js' })
    const plugin = loaded.factory(specifier => {
      if (specifier === 'react') return { Fragment: Symbol.for('react.fragment'), createElement: () => null, useState: v => [v, () => {}], useEffect() {}, useMemo: f => f(), useRef: v => ({ current: v }), useId: () => 'id' }
      if (specifier === 'zod') return { z }
      if (specifier === '@deepseek-ai/dsh-client-ui-primitives') return {
        DisclosureRow: () => null,
        CodeBlock: () => null,
        IconSparkleRegular: () => null,
        SettingsForm: () => null,
        SettingsFormModel: class {
          bind(fn) { return fn }
          shell() { return { writable: true } }
          field() { return { text: '', invalid: false, overridden: false } }
          actions() { return {} }
          dispose() {}
        },
        Button: () => null,
        writeClipboard() {},
      }
      throw new Error(`Unexpected require: ${specifier}`)
    })

    const mountedContributions = []
    const browserCtxWithoutTypert = {
      uiConversation: { events: { register: () => () => {} } },
      locale: { register: () => () => {}, bind: () => k => k },
      slots: { inject: (_n, fn) => fn(), register: () => () => {} },
      configForms: { get: () => ({ subscribe: () => () => {}, getSnapshot: () => ({ value: {}, base: {}, user: {} }), mutate: async () => {} }), whileServed: (_i, fn) => fn() },
      remote: {
        async $mount(contrib) { mountedContributions.push(contrib); return () => {} },
        transactionGraphView: { status: async () => ({ ok: true, value: null }), control: async () => ({ ok: true, value: null }) },
      },
      provide() {},
      get: key => (key === 'remote.transactionGraphView' ? browserCtxWithoutTypert.remote.transactionGraphView : undefined),
      effect: fn => fn(),
      inject: (_deps, fn) => fn(browserCtxWithoutTypert),
    }
    await plugin.apply(browserCtxWithoutTypert)
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(mountedContributions.length, 1)
    assert.equal(
      mountedContributions[0].descriptors[0].parameters[0].source,
      'lookup',
      'lookup-era client.js must mount lookup RPC descriptors in real browsers lacking ctx.typert',
    )

    // pack-line live pack of slot 0 (resource) and slot 9 (lookup) with client build enabled
    const outDir = path.join(tmpDir, 'packed')
    const packed = packLines({ slots: [0, 9], outDir })
    assert.equal(packed.ok, true)
    const lines = loadLines()
    for (const row of packed.lines) {
      const lineSpec = lines.find(l => l.slot === row.slot)
      const pkgJson = JSON.parse(execFileSync('tar', ['-xzOf', row.path, 'package/package.json'], { encoding: 'utf8' }))
      const clientJs = execFileSync('tar', ['-xzOf', row.path, 'package/client.js'], { encoding: 'utf8' })
      assert.equal(pkgJson.engines.node, lineSpec.nodeRange)
      assert.ok(clientJs.includes(`const __UNITFLOW_RPC_MODE__ = ${JSON.stringify(lineSpec.rpcMode)};`))
    }

    // pack-line --check MUST fail if client.js is missing!
    const missingClientRoot = path.join(tmpDir, 'missing-client-pkg')
    fs.mkdirSync(path.join(missingClientRoot, 'compat'), { recursive: true })
    fs.copyFileSync(path.join(PACKAGE_ROOT, 'package.json'), path.join(missingClientRoot, 'package.json'))
    fs.copyFileSync(path.join(PACKAGE_ROOT, 'compat', 'lines.json'), path.join(missingClientRoot, 'compat', 'lines.json'))
    assert.throws(
      () => packLines({ packageRoot: missingClientRoot, slots: [0], check: true }),
      err => err.code === 'CLIENT_BUNDLE_MISSING',
    )

    // web/panel.mjs resource mode rejects missing/empty sessionId with RemoteError('session/not-found')
    const ctx = new Context()
    try {
      ctx.provide('sessions', { get: () => undefined })
      ctx.provide('agents', { get: () => undefined, list: () => [] })
      ctx.provide('workingDirectory', { get: () => tmpDir })
      ctx.provide('typert', { resources: new Map([['session', {}]]), register: () => () => {} })
      ctx.provide('sessionController', { resolveAgent: async () => ({ error: new RemoteError('session/not-found', 'Not found') }) })
      installHostServices(ctx)
      installPanel(ctx)
      await new Promise(resolve => setImmediate(resolve))
      const panel = ctx.get('unitFlowPanel')
      await assert.rejects(
        () => panel.status({ sessionId: '' }, new AbortController().signal),
        err => err instanceof RemoteError && err.code === 'session/not-found',
      )
      await assert.rejects(
        () => panel.status({}, new AbortController().signal),
        err => err instanceof RemoteError && err.code === 'session/not-found',
      )
    } finally {
      await ctx.fiber.dispose()
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
})

// ============================================================================
// 9. [P1] scripts/convert.mjs: read-only --dry-run on SQLite, live lock rejection, release downgrade blocking,
//        pre-flight before Phase 1 writes, backup-dir/symlink safety, warnings, and hash parity
// ============================================================================

test('Audit #9: convert.mjs --dry-run leaves SQLite untouched, rejects live lock, blocks release downgrade, validates pre-flight before Phase 1, and preserves hash parity', async () => {
  const ws = createTempWorkspace('audit-convert-safety-')
  const server = await startMockSseServer(() => ({ text: 'ok' }))
  let host = null
  try {
    const baseCfg = {
      storageFormat: 'sqlite',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      provider: 'mock-openai',
      model: 'mock-model',
      transport: 'direct',
      systemPrompt: 'Convert safety test.',
      allowedTools: ['read'],
      supervision: false,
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

    // Hash parity between CLI computeDurableConfigHash (on RAW unvalidated config + Host Protocol v1 meter) and coreDurableConfigHash (on validateConfig)
    const v1Meter = { measureInput: async () => null, fingerprint: () => 'meter-fp-v1' }
    const validated = validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...baseCfg })
    const rawWithHostDefaults = { interaction: { mode: 'host' }, exposeControlTools: false, ...baseCfg }
    const installedDshVer = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'package.json'), 'utf8')).version
    const installedCoreVer = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'node_modules', 'unitflow-core', 'package.json'), 'utf8')).version
    assert.equal(
      computeDurableConfigHash(rawWithHostDefaults, v1Meter),
      coreDurableConfigHash(validated, v1Meter, { 'dsh-unitflow': installedDshVer, 'unitflow-core': installedCoreVer }),
    )

    // Create real SQLite workflow and close cleanly
    host = await createDirectHost(baseCfg)
    host.runner.submit({
      taskGraph: {
        title: 'Convert Safety Workflow',
        nodes: [
          { key: 'root', kind: 'container', label: 'Root' },
          { key: 'leaf', kind: 'leaf', label: 'Leaf', parent: 'root' },
        ],
        edges: [],
      },
      contextGraph: {
        nodes: [{ key: 'n1', content: 'spec', parents: [] }],
        bindings: [{ task: 'leaf', instruction: 'do work', contexts: ['n1'], inheritReports: [], tools: ['read'] }],
      },
    })
    await host.close()
    host = null

    const sqliteFile = path.join(ws.directory, 'workflow.sqlite')
    const beforeStat = fs.statSync(sqliteFile)
    const beforeBytes = fs.readFileSync(sqliteFile)
    const beforeDirEntries = fs.readdirSync(ws.directory).sort()

    // Wait briefly so any unintended write would visibly change mtimeMs
    await new Promise(resolve => setTimeout(resolve, 25))

    // 1. --dry-run MUST leave SQLite mtime, bytes, and directory entries (no -wal/-shm/lock) 100% UNCHANGED!
    const dryRes = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      dryRun: true,
    })
    assert.equal(dryRes.ok, true)
    assert.equal(dryRes.dryRun, true)
    assert.equal(fs.statSync(sqliteFile).mtimeMs, beforeStat.mtimeMs, '--dry-run must NOT change workflow.sqlite mtimeMs')
    assert.equal(fs.readFileSync(sqliteFile).equals(beforeBytes), true, '--dry-run must NOT mutate workflow.sqlite bytes')
    assert.deepEqual(fs.readdirSync(ws.directory).sort(), beforeDirEntries, '--dry-run must NOT create sidecars or lockfiles')

    // 2. Reject --backup-dir pointing inside workflowDir!
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.directory, 'nested-backup'),
      }),
      err => err.code === 'INVALID_BACKUP_DIRECTORY',
    )

    // 3. Reject live .direct-execution.lock AND leave profile.yml untouched in convertAll!
    const profilePath = path.join(ws.base, 'profile.yml')
    const legacyProfileText = 'plugins:\n  dsh-better-task-grapth:\n    storageRelative: .legacy-graphs\n'
    fs.writeFileSync(profilePath, legacyProfileText, 'utf8')

    const liveLease = acquireFileLease(path.join(ws.directory, '.direct-execution.lock'), {
      busy: 'DIRECT_EXECUTION_LEASE_HELD',
      invalid: 'LOCK_OWNERSHIP_CHANGED',
      unavailable: 'DIRECT_EXECUTION_LEASE_UNAVAILABLE',
    })
    try {
      assert.throws(
        () => convertWorkflowInstance(ws.directory, { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot }),
        err => err.code === 'DIRECT_EXECUTION_LEASE_HELD',
      )
      assert.throws(
        () => convertAll({ profile: profilePath, workflowDir: ws.directory, projectRoot: ws.projectRoot, storageRoot: ws.storageRoot }),
        err => err.code === 'DIRECT_EXECUTION_LEASE_HELD',
      )
      assert.equal(fs.readFileSync(profilePath, 'utf8'), legacyProfileText, 'Phase 1 profile.yml must remain untouched when workflow lease fails')
    } finally {
      liveLease.release()
    }

    // 4. Block release downgrade (dsh-unitflow 99.0.0 -> 1.0.0-rc.1) BEFORE writing Phase 1 profile.yml!
    const wdb = new WorkflowDatabase(
      ws.directory,
      storageBinding(fs.realpathSync(ws.storageRoot), fs.realpathSync(ws.directory)),
    )
    try {
      wdb.q('UPDATE instance SET workflow_release = ? WHERE id = 1').run(JSON.stringify({
        workflowCompatibilityEpoch: 1,
        pluginVersions: { 'dsh-unitflow': '99.0.0', 'unitflow-core': '1.0.0' },
      }))
    } finally {
      wdb.close()
    }
    assert.throws(
      () => convertWorkflowInstance(ws.directory, { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, dryRun: true }),
      err => err.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
    )
    assert.throws(
      () => convertAll({ profile: profilePath, workflowDir: ws.directory, projectRoot: ws.projectRoot, storageRoot: ws.storageRoot }),
      err => err.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
    )
    assert.equal(fs.readFileSync(profilePath, 'utf8'), legacyProfileText, 'Phase 1 profile.yml must remain untouched when Phase 2 downgrade check fails')

    // 5. Phase 1 warning when dsh-better-task-grapth-only profile drops storageRelative
    const warnRes = convertProfile(profilePath, { dryRun: true })
    assert.equal(warnRes.changed, true)
    assert.ok(warnRes.warnings.some(w => w.includes('storageRelative') && w.includes('transaction-graph.json')))

    // 6. Files mode: symlinked continuation dir rejected + BLOCKED head with toolErrorBlock warning + lock excluded from backup
    const filesDir = path.join(ws.base, 'files-wf')
    fs.mkdirSync(filesDir, { recursive: true, mode: 0o700 })
    const extCont = path.join(ws.base, 'external-cont')
    fs.mkdirSync(extCont, { recursive: true, mode: 0o700 })
    fs.mkdirSync(path.join(filesDir, 'attempt_sym'), { recursive: true, mode: 0o700 })
    fs.symlinkSync(extCont, path.join(filesDir, 'attempt_sym', 'continuation'))
    assert.throws(
      () => convertWorkflowInstance(filesDir, { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, dryRun: true }),
      err => err.code === 'WORKFLOW_STORAGE_UNSAFE_FILE',
    )
    fs.rmSync(path.join(filesDir, 'attempt_sym'), { recursive: true, force: true })

    // Create a BLOCKED files journal with toolErrorBlock + stale .workflow.lease to verify warning & backup lock exclusion
    const contDir = path.join(filesDir, 'attempt_blocked', 'continuation')
    fs.mkdirSync(contDir, { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(filesDir, '.workflow.lease'), '', { mode: 0o600 })
    const identity = { taskId: 'n1', attemptId: 'attempt_blocked', contextVersion: sha256('c'), owner: 'o', graphRevision: 1, sessionId: 's' }
    const snapFile = path.join(contDir, 'snapshot-1.json')
    const legacyPluginVersions = { 'dsh-better-task-grapth': '0.3.1-rc.62', 'dsh-dynamic-context': '0.1.1-rc.62' }
    const snapBytes = Buffer.from(JSON.stringify(seal({
      schema: 1,
      identity,
      state: {
        workflowCompatibilityEpoch: 1,
        pluginVersions: legacyPluginVersions,
        configHash: computeDurableConfigHash(validated, null, legacyPluginVersions),
        trace: { events: [], requests: [] },
        history: [],
        nextStep: 0,
      },
    })) + '\n', 'utf8')
    fs.writeFileSync(snapFile, snapBytes, { mode: 0o600 })
    const rec1 = seal({
      schema: 1, sequence: 1, previous: null, identity, phase: 'READY',
      data: { snapshot: { kind: 'artifact', ref: snapFile, sha256: sha256(snapBytes), bytes: snapBytes.length } },
    })
    const rec2 = seal({
      schema: 1, sequence: 2, previous: rec1.checksum, identity, phase: 'BLOCKED',
      data: { code: 'DIRECT_TOOL_ERROR_BLOCKED', toolErrorBlock: { id: 'blk_1', action: 'BLOCKED', requiresHumanResume: true } },
    })
    fs.writeFileSync(path.join(contDir, 'record-1.json'), JSON.stringify(rec1) + '\n', { mode: 0o600 })
    fs.writeFileSync(path.join(contDir, 'record-2.json'), JSON.stringify(rec2) + '\n', { mode: 0o600 })
    fs.writeFileSync(path.join(contDir, 'head.json'), JSON.stringify(seal({ schema: 1, sequence: 2, record: rec2.checksum })) + '\n', { mode: 0o600 })

    const blockedRes = convertWorkflowInstance(filesDir, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir: path.join(ws.base, 'files-backups'),
      executionConfig: validated,
    })
    assert.equal(blockedRes.ok, true)
    assert.ok(blockedRes.warnings.some(w => w.includes('toolErrorBlock') && w.includes('re-acknowledge')))
    assert.equal(fs.existsSync(path.join(blockedRes.backup.backupPath, 'files-wf', '.workflow.lease')), false, 'backup must exclude .workflow.lease')
    assert.equal(fs.existsSync(path.join(blockedRes.backup.backupPath, 'files-wf', '.direct-execution.lock')), false, 'backup must exclude .direct-execution.lock')
  } finally {
    if (host) await host.close()
    await server.close()
    ws.cleanup()
  }
})

// ============================================================================
// 10. [P1 #4] Slots 7/8/9: preplanning & prepareDirectRuntime succeed with NO workingDirectory service
// ============================================================================

async function createSlot789ContextWithoutWorkingDirectory(ws, { proposalToSubmit = null, serverEndpoint = 'http://127.0.0.1:18080/v1/chat/completions' } = {}) {
  const ctx = new Context()
  for (const plugin of [Llm, Sessions, Projections, Prompts, Tools, Agents, TokenMeter]) await ctx.plugin(plugin)
  await installNativeExecutor(ctx)
  await ctx.plugin(AgentLoop, resolveAgentLoopPluginConfig(AgentLoop))
  await ctx.plugin(resolvePersistencePlugin(PersistenceMod), { root: path.join(ws.directory, 'native-sessions') })
  await ctx.plugin(SandboxPolicy, { mode: 'workspace-write', workspaceRoot: ws.projectRoot })
  await ctx.plugin(Filesystem, { cwd: ws.projectRoot })
  // Deliberately DO NOT install @deepseek-ai/dsh-working-directory (slots 7, 8, 9 have no workingDirectory service!)
  await ctx.plugin(Approval, { policy: 'never' })
  await ctx.plugin(Subprocess)
  await ctx.plugin(Sandbox)
  await ctx.plugin(ShellEnv, { dshHome: path.join(ws.base, '.dsh') })
  await ctx.plugin(Shell, { cwd: ws.projectRoot, timeoutMs: 30000, maxTimeoutMs: 60000 })
  await ctx.plugin(Skills)

  if (proposalToSubmit) {
    let planTurn = 0
    const streamFn = async function* (_request) {
      planTurn++
      if (planTurn === 1) {
        const argsJson = JSON.stringify({ proposal: proposalToSubmit })
        yield { type: 'block-start', index: 0, blockType: 'tool-call' }
        yield { type: 'tool-call-delta', index: 0, id: ToolCallId('call_plan_submit_1'), name: 'dynamic_context_submit', argumentsDelta: argsJson }
        yield { type: 'block-end', index: 0, block: { type: 'tool-call', id: ToolCallId('call_plan_submit_1'), name: 'dynamic_context_submit', arguments: argsJson } }
        yield { type: 'finish', reason: { kind: 'tool-calls' } }
        return
      }
      yield { type: 'block-start', index: 0, blockType: 'text' }
      yield { type: 'text-delta', index: 0, text: 'Planning committed.' }
      yield { type: 'block-end', index: 0, block: { type: 'text', text: 'Planning committed.' } }
      yield { type: 'finish', reason: { kind: 'stop' } }
    }
    const modelMeta = (provider, model) => ({
      provider,
      id: model,
      name: model,
      context: { contextWindow: 65536 },
      defaultMaxTokens: 4096,
    })
    ctx.llm.registerAdapter(['mock-native'], {
      providerInfo: provider => ({ id: provider, name: 'Mock Native' }),
      providerRetryPolicy: () => undefined,
      listModels: async () => [modelMeta('mock-native', 'mock-planner-model')],
      resolveModel: async (provider, model) => modelMeta(provider, model),
      prepareCall: async (provider, model) => ({ model: modelMeta(provider, model), stream: streamFn }),
      stream: streamFn,
    })
  }

  const config = validateConfig({
    storageFormat: 'files',
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    provider: 'mock-native',
    model: 'mock-planner-model',
    transport: 'direct',
    systemPrompt: 'Slot 7/8/9 test worker.',
    allowedTools: ['read', 'write'],
    exposeControlTools: true,
    interaction: { mode: 'host', orchestration: true },
    supervision: false,
    preplanningAcceptance: false,
    direct: {
      endpoint: serverEndpoint,
      api: 'openai-compatible',
      protocol: 'chat-completions',
      durable: true,
      runtime: {
        modules: ['filesystem', 'search', 'shell', 'state'],
        sandboxMode: 'workspace-write',
        approvalPolicy: 'never',
        instructions: false,
      },
    },
    maxOutputTokens: 1024,
    maxRequestsPerTask: 8,
    timeoutMs: 30000,
  })
  await ctx.plugin(UnitFlowPlugin, config)
  return { ctx, config, runner: ctx.dynamicContext }
}

function makeMinimalPlanningProposal() {
  return {
    taskGraph: {
      title: 'Slot 7/8/9 & Parity Planning Graph',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Execute Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [{ key: 'spec', content: 'Task specification fact.', parents: [] }],
      bindings: [
        {
          task: 'leaf',
          instruction: 'Read spec and produce deliverable.',
          contexts: ['spec'],
          inheritReports: [],
          tools: ['read', 'write'],
        },
      ],
    },
  }
}

for (const projectStorage of [false, true]) test(projectStorage
  ? 'fresh project-root storage supports native read-only preplanning and a subsequent writable leaf'
  : 'Audit #10 [P1 #4]: host.mjs has no static dsh-working-directory import, boots with omitWorkingDirectory, runs FULL root preplanning + FULL first-leaf native write/read -> REPORT_GENERATE -> CHECK_RESULT -> PASS without workingDirectory service',
  { skip: projectStorage && process.platform === 'win32' ? 'Windows ACL recovery requires private storage outside the workspace (covered on ubuntu-latest & macos-latest)' : false }, async () => {
  // Verify host.mjs has ZERO static import of @deepseek-ai/dsh-working-directory (slots 7/8/9 safety)
  const hostSource = fs.readFileSync(path.join(PACKAGE_ROOT, 'host.mjs'), 'utf8')
  assert.equal(
    /^import\s+.*@deepseek-ai\/dsh-working-directory/m.test(hostSource),
    false,
    'host.mjs must NOT statically import @deepseek-ai/dsh-working-directory',
  )

  const ws = createTempWorkspace('audit-no-wd-service-')
  let executorCalls = 0
  const rolesVisited = []
  const deliverableContent = 'NO_WD_END_TO_END_VERIFIED\n'
  const deliverableSha = sha256(deliverableContent)

  const server = await startMockSseServer(body => {
    const messages = body.messages ?? []
    const system = String(messages[0]?.content ?? '')
    const user = String(messages[1]?.content ?? '')

    if (system.includes('<direct_host_facts>')) {
      executorCalls++
      rolesVisited.push('executor')
      if (executorCalls === 1) {
        return {
          id: 'resp_nowd_exec_1',
          toolCalls: [
            {
              id: 'call_nowd_write',
              name: 'write',
              arguments: { file_path: 'deliverable/no-wd.txt', content: deliverableContent },
            },
            {
              id: 'call_nowd_read',
              name: 'read',
              arguments: { file_path: 'deliverable/no-wd.txt' },
            },
          ],
        }
      }
      const toolMsgs = messages.filter(m => m.role === 'tool')
      const readReceipt = toolMsgs.find(m => m.tool_call_id === 'call_nowd_read')
      assert.ok(readReceipt && String(readReceipt.content).includes('NO_WD_END_TO_END_VERIFIED'))
      return {
        id: 'resp_nowd_exec_2',
        toolCalls: [
          {
            id: 'call_nowd_report',
            name: REPORT_GENERATE,
            arguments: {
              report: {
                outcome: 'PASS',
                summary: 'Wrote and verified deliverable/no-wd.txt without workingDirectory service.',
                artifacts: [{ kind: 'artifact', ref: 'deliverable/no-wd.txt', sha256: deliverableSha }],
                executionReport: {
                  workHistory: [
                    'Wrote deliverable/no-wd.txt via native write tool',
                    'Read deliverable/no-wd.txt via native read tool',
                  ],
                  results: [
                    {
                      criterion: 'deliverable/no-wd.txt exists with NO_WD_END_TO_END_VERIFIED',
                      result: 'Observed NO_WD_END_TO_END_VERIFIED via native read tool',
                      artifactRefs: ['deliverable/no-wd.txt'],
                      testIds: ['test_nowd_read'],
                    },
                  ],
                  directories: [],
                  tests: [
                    {
                      id: 'test_nowd_read',
                      criterion: 'deliverable/no-wd.txt exists with NO_WD_END_TO_END_VERIFIED',
                      status: 'PASS',
                      expected: 'NO_WD_END_TO_END_VERIFIED',
                      observed: 'NO_WD_END_TO_END_VERIFIED',
                      callId: 'call_nowd_read',
                      quote: 'NO_WD_END_TO_END_VERIFIED',
                    },
                  ],
                  limitations: [],
                  verification: [
                    {
                      requirementId: 'req_nowd_file',
                      status: 'VERIFIED',
                      method: 'REAL_INTERFACE',
                      target: 'deliverable/no-wd.txt',
                      environment: 'dsh-direct-runtime-no-wd',
                      testIds: ['test_nowd_read'],
                      limits: [],
                      conclusion: 'Native write + read verified deliverable/no-wd.txt without workingDirectory service.',
                    },
                  ],
                },
              },
            },
          },
        ],
      }
    }

    let input = null
    try { input = JSON.parse(user) } catch {}

    // Rule/submission reviewer
    if (input && (input.proposal || input.taskGraph) && !input.reports && !input.unit) {
      rolesVisited.push('reviewer')
      return {
        id: 'resp_nowd_review',
        text: JSON.stringify({ verdict: 'APPROVE', reason: 'Supervised leaf plan valid.' }),
      }
    }
    // unit_router -> EXECUTE leaf directly
    if (input?.unit && input?.scope) {
      rolesVisited.push('unit_router')
      return {
        id: 'resp_nowd_router',
        text: JSON.stringify({
          action: 'EXECUTE',
          reason: 'Leaf is directly executable with native write/read tools.',
        }),
      }
    }
    // CHECK_RESULT supervision
    if (input?.programValidation || (input?.contract && input?.task && !input?.reports) || system.includes('受理当前叶的处置请求')) {
      rolesVisited.push('result_check')
      return {
        id: 'resp_nowd_check',
        text: JSON.stringify({
          verdict: 'ACCEPT',
          reason: 'Native write + read receipts verify deliverable/no-wd.txt.',
          issues: [],
        }),
      }
    }
    // Task reporter (if triggered)
    if (Array.isArray(input?.reports) && input.reports.length > 0) {
      rolesVisited.push('task_reporter')
      const rep = input.reports[0]
      const quote = rep.value?.result?.summary ?? rep.value?.summary ?? 'PASS'
      return {
        id: 'resp_nowd_reporter',
        text: JSON.stringify({
          title: 'No-WD End-to-End Report',
          summary: 'Completed full preplanning and leaf execution without workingDirectory service.',
          achievements: ['Verified deliverable/no-wd.txt'],
          limitations: [],
          verification: ['Native read receipt confirmed'],
          nextSteps: [],
          evidence: [{ source: rep.source, sha256: rep.sha256, path: '/result/summary', quote }],
        }),
      }
    }
    throw new Error(`Unexpected mock SSE call: system=${system.slice(0, 120)}`)
  })

  let host = null
  let ownerHandle = null
  try {
    const proposal = {
      planningReport: {
        understanding: 'Create and verify deliverable/no-wd.txt without workingDirectory service.',
        assumptions: ['Workspace is writable without dsh-working-directory service'],
        design: 'Single supervised leaf executing native write and read tools.',
        acceptanceStrategy: 'Use native write + read tools and verify via CHECK_RESULT supervision.',
        verification: {
          version: 1,
          requirements: [
            {
              id: 'req_nowd_file',
              origin: 'USER',
              statement: 'Create deliverable/no-wd.txt containing NO_WD_END_TO_END_VERIFIED and verify by reading it back.',
              source: 'Slot 7/8/9 host test contract',
              verification: 'Check native read tool receipt for deliverable/no-wd.txt contains NO_WD_END_TO_END_VERIFIED.',
              required: true,
            },
          ],
          deliveryRequired: false,
        },
      },
      taskGraph: {
        title: 'Slot 7/8/9 Supervised End-to-End Graph',
        ruleVersion: 1,
        hierarchy: { version: 2, maxGroupDepth: 3 },
        nodes: [
          {
            key: 'root',
            kind: 'leaf',
            label: 'Deliver no-wd.txt',
          },
        ],
        edges: [],
      },
      contextGraph: {
        nodes: [{ key: 'spec', content: 'Write NO_WD_END_TO_END_VERIFIED to deliverable/no-wd.txt and verify.', parents: [] }],
        bindings: [
          {
            task: 'root',
            instruction: 'Write deliverable/no-wd.txt, read it back, and submit execution report.',
            baseline: {
              conditions: ['DSH direct runtime filesystem module active without workingDirectory service'],
              objective: 'Deliver and verify deliverable/no-wd.txt',
              executionCriteria: ['Invoke write to create deliverable/no-wd.txt', 'Invoke read to verify deliverable/no-wd.txt'],
              acceptanceCriteria: ['deliverable/no-wd.txt exists and reads back NO_WD_END_TO_END_VERIFIED'],
              facts: ['spec bound'],
            },
            contexts: ['spec'],
            inheritReports: [],
            tools: ['read', 'write'],
            completion: { kind: 'artifact', path: 'deliverable/no-wd.txt' },
          },
        ],
      },
    }

    // Boot real createDirectHost with omitWorkingDirectory: true!
    host = await createDirectHost({
      omitWorkingDirectory: true,
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: projectStorage ? ws.projectRoot : ws.storageRoot,
      directory: projectStorage ? path.join(ws.projectRoot, 'private-state') : ws.directory,
      provider: 'mock-native',
      model: 'mock-planner-model',
      transport: 'direct',
      systemPrompt: 'Slot 7/8/9 full E2E worker.',
      allowedTools: ['read', 'write'],
      supervision: true,
      preplanningAcceptance: false,
      revision: {
        policy: {
          objective: 'Create and verify deliverable/no-wd.txt without workingDirectory service.',
          requirements: [
            { id: 'req_nowd_file', text: 'Create deliverable/no-wd.txt containing NO_WD_END_TO_END_VERIFIED and verify by reading it back.' },
          ],
        },
        maxOutputTokens: 2048,
      },
      direct: {
        endpoint: server.endpoint,
        api: 'openai-compatible',
        protocol: 'chat-completions',
        durable: true,
        runtime: {
          modules: ['filesystem', 'search', 'shell', 'state'],
          sandboxMode: 'workspace-write',
          approvalPolicy: 'never',
          instructions: false,
        },
      },
      maxOutputTokens: 2048,
      maxRequestsPerTask: 8,
      timeoutMs: 60000,
    })

    const { ctx, runner } = host
    assert.equal(ctx.get('workingDirectory'), undefined, 'createDirectHost({ omitWorkingDirectory: true }) must NOT install workingDirectory')

    // Register mock-native adapter for preplanner child subagent
    let planTurn = 0
    const streamFn = async function* () {
      planTurn++
      if (planTurn === 1) {
        const argsJson = JSON.stringify({ proposal })
        yield { type: 'block-start', index: 0, blockType: 'tool-call' }
        yield { type: 'tool-call-delta', index: 0, id: ToolCallId('call_nowd_plan_1'), name: 'dynamic_context_submit', argumentsDelta: argsJson }
        yield { type: 'block-end', index: 0, block: { type: 'tool-call', id: ToolCallId('call_nowd_plan_1'), name: 'dynamic_context_submit', arguments: argsJson } }
        yield { type: 'finish', reason: { kind: 'tool-calls' } }
        return
      }
      yield { type: 'block-start', index: 0, blockType: 'text' }
      yield { type: 'text-delta', index: 0, text: 'Planning committed.' }
      yield { type: 'block-end', index: 0, block: { type: 'text', text: 'Planning committed.' } }
      yield { type: 'finish', reason: { kind: 'stop' } }
    }
    const modelMeta = (provider, model) => ({ provider, id: model, name: model, context: { contextWindow: 65536 }, defaultMaxTokens: 4096 })
    ctx.llm.registerAdapter(['mock-native'], {
      providerInfo: provider => ({ id: provider, name: 'Mock Native' }),
      providerRetryPolicy: () => undefined,
      listModels: async () => [modelMeta('mock-native', 'mock-planner-model')],
      resolveModel: async (provider, model) => modelMeta(provider, model),
      prepareCall: async (provider, model) => ({ model: modelMeta(provider, model), stream: streamFn }),
      stream: streamFn,
    })

    // Create owner agent with valid session.header.cwd === ws.projectRoot
    ownerHandle = await ctx.agents.create({
      sessionId: 'owner_no_wd_e2e',
      meta: { cwd: ws.projectRoot },
      agentOptions: { provider: 'mock-native', model: 'mock-planner-model' },
    })
    const owner = ownerHandle.agent
    if (projectStorage) setSandboxMode(owner.session, 'read-only')
    owner.session.append('user/message', createUserMessage({
      source: { kind: 'user' },
      content: [{ type: 'text', text: 'Plan and execute deliverable/no-wd.txt without workingDirectory service.' }],
    }), { surfaceOp: 'append' })

    // 1. FULL initial root preplanning -> commits revision 1 to ledger!
    const orchestrator = new UnitFlowOrchestrator({ engine: runner, host: runner.host })
    orchestrator.ctx = ctx
    await orchestrator.save(owner, { phase: 'PREPLANNING_QUEUED', afterPlanning: 'auto_start' })

    const planResult = await runCorePreplanning({
      orchestrator,
      agent: owner,
      owner,
      runner,
      signal: new AbortController().signal,
    })
    assert.equal(planResult.committed, true, 'initial root preplanning must commit without workingDirectory service')
    assert.ok(planResult.receipt?.sessionId)
    const committed = runner.graph.read()
    assert.equal(committed.revision, 1, 'initial preplanning must commit revision 1 to ledger')
    assert.equal(ctx.get('workingDirectory'), undefined, 'root ctx must remain free of workingDirectory after preplanning')

    // 2. FULL first-leaf execution: runner.runNext() -> native DSH write + read -> REPORT_GENERATE -> CHECK_RESULT -> PASS!
    if (projectStorage) setSandboxMode(owner.session, 'workspace-write')
    const runResult = await runner.runNext({
      expectedRevision: committed.revision,
      choice: 0,
      sourceAgent: owner,
    })
    assert.equal(runResult.paused, undefined, 'first-leaf execution must finish without pausing')
    const finalStatus = runner.status()
    assert.equal(finalStatus.taskGraph.goalReached, true, 'first-leaf execution must reach workflow goal')
    assert.equal(finalStatus.taskGraph.rootOutcome, 'PASS', 'first-leaf execution must finish with rootOutcome PASS')
    assert.equal(fs.readFileSync(path.join(ws.projectRoot, 'deliverable/no-wd.txt'), 'utf8'), deliverableContent)
    assert.ok(rolesVisited.includes('executor'), 'executor must have run')
    assert.ok(rolesVisited.includes('result_check'), 'CHECK_RESULT supervision must have run')
    assert.ok(rolesVisited.includes('task_reporter'), 'task_reporter must have run')
    assert.equal(executorCalls, 2, 'executor must run write+read turn and REPORT_GENERATE turn')
    assert.equal(ctx.get('workingDirectory'), undefined, 'root ctx must STILL have no workingDirectory service after full leaf execution')
  } finally {
    await ownerHandle?.dispose?.()
    if (host) await host.close()
    await server.close()
    ws.cleanup()
  }
})

// ============================================================================
// 11. [P1 #7 DSH half] Preplanning parity between DSH runPreplanner and ReferenceHost
// ============================================================================

test('Audit #11 [P1 #7]: persisted planner state parity (single plannerSessionId, single history/prompt/lifecycle record, canonical receipt) between DSH runPreplanner and ReferenceHost', async () => {
  const ws = createTempWorkspace('audit-preplanning-parity-')
  let ctx = null
  let ownerHandle = null
  try {
    const proposal = makeMinimalPlanningProposal()

    // --- Path A: DSH adapter host (nativePreplanner: true -> tools.runPreplanner) ---
    const env = await createSlot789ContextWithoutWorkingDirectory(ws, { proposalToSubmit: proposal })
    ctx = env.ctx
    const dshRunner = env.runner
    ownerHandle = await ctx.agents.create({
      sessionId: 'owner_parity_dsh',
      meta: { cwd: ws.projectRoot },
      agentOptions: { provider: 'mock-native', model: 'mock-planner-model' },
    })
    const dshOwner = ownerHandle.agent
    dshOwner.session.append('user/message', createUserMessage({
      source: { kind: 'user' },
      content: [{ type: 'text', text: 'Build parity feature A.' }],
    }), { surfaceOp: 'append' })

    const dshOrch = new UnitFlowOrchestrator({ engine: dshRunner, host: dshRunner.host })
    dshOrch.ctx = ctx
    await dshOrch.save(dshOwner, { phase: 'PREPLANNING_QUEUED', afterPlanning: 'auto_start' })

    // Verify DSH preplanning.mjs receives ONLY read-only preplanningContext (NO mutable runner.submit / orchestrator.save)
    // and NEVER calls runner.submit in coreManaged mode — ONLY Core does!
    let observedRunPreplannerSpec = null
    const origHost = dshRunner.host
    const origRunPreplanner = origHost.tools.runPreplanner
    dshRunner.host = {
      ...origHost,
      tools: {
        ...origHost.tools,
        runPreplanner: async spec => {
          observedRunPreplannerSpec = spec
          return origRunPreplanner.call(origHost.tools, spec)
        },
      },
    }

    let submitCallsTotal = 0
    const submitStacks = []
    let livePlannerAgentsDuringSubmit = -1
    const origSubmit = dshRunner.submit.bind(dshRunner)
    dshRunner.submit = (...args) => {
      submitCallsTotal++
      submitStacks.push(new Error().stack ?? '')
      livePlannerAgentsDuringSubmit = ctx.agents.list().filter(a => a.id !== dshOwner.id).length
      return origSubmit(...args)
    }

    const dshResult = await runCorePreplanning({
      orchestrator: dshOrch,
      agent: dshOwner,
      owner: dshOwner,
      runner: dshRunner,
      signal: new AbortController().signal,
    })

    assert.ok(observedRunPreplannerSpec, 'Core must invoke host.tools.runPreplanner')
    assert.equal(observedRunPreplannerSpec.runner, undefined, 'Core must NOT expose mutable runner to host.tools.runPreplanner')
    assert.equal(observedRunPreplannerSpec.orchestrator, undefined, 'Core must NOT expose mutable orchestrator to host.tools.runPreplanner')
    assert.ok(observedRunPreplannerSpec.preplanningContext, 'Core must supply read-only preplanningContext')
    assert.equal(Object.isFrozen(observedRunPreplannerSpec.preplanningContext), true, 'preplanningContext must be frozen')
    assert.equal(observedRunPreplannerSpec.preplanningContext.submit, undefined)
    assert.equal(observedRunPreplannerSpec.preplanningContext.save, undefined)

    assert.equal(submitCallsTotal, 1, 'Core preplanning-core.mjs must uniquely invoke runner.submit exactly once')
    assert.equal(livePlannerAgentsDuringSubmit, 0, 'Planner child subagent must ALREADY be disposed before Core calls runner.submit')
    assert.match(submitStacks[0], /preplanning-core\.mjs/, 'runner.submit must be called from Core preplanning-core.mjs')
    assert.doesNotMatch(submitStacks[0], /dsh-unitflow\/preplanning\.mjs/, 'DSH preplanning.mjs MUST NOT call runner.submit directly in coreManaged mode')
    assert.doesNotMatch(submitStacks[0], /dsh-unitflow\/control-tools\.mjs/, 'DSH control-tools.mjs MUST NOT call runner.submit during coreManaged preplanning')

    const dshOwnerEvents = dshOwner.session.snapshotEvents()
    const dshLifecycles = dshOwnerEvents.filter(e => e.type === LIFECYCLE_RECORD && e.data?.phase === 'PREPLANNING')
    const dshHistories = dshOwnerEvents.filter(e => e.type === PLANNING_HISTORY_RECORD)
    const dshPrompts = dshOwnerEvents.filter(e => e.type === PLANNER_PROMPT_RECORD)

    assert.equal(dshResult.committed, true)
    assert.equal(dshLifecycles.length, 1, 'DSH path must persist exactly ONE PREPLANNING lifecycle record')
    assert.equal(dshHistories.length, 1, 'DSH path must persist exactly ONE PLANNING_HISTORY_RECORD')
    assert.equal(dshPrompts.length, 1, 'DSH path must persist exactly ONE PLANNER_PROMPT_RECORD')

    const dshPlannerId = dshResult.receipt.sessionId
    assert.equal(dshLifecycles[0].data.plannerSessionId, dshPlannerId, 'DSH lifecycle plannerSessionId must match receipt.sessionId')
    assert.equal(dshHistories[0].data.plannerSessionId, dshPlannerId, 'DSH history plannerSessionId must match receipt.sessionId')
    assert.equal(dshPrompts[0].data.sessionId, dshPlannerId, 'DSH prompt record sessionId must match receipt.sessionId')

    // --- Path B: ReferenceHost (Core fallback preplanning loop) ---
    let refLlmStep = 0
    const refBundle = createReferenceHost({
      sessionUserMessages: [{ id: 'u1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Build parity feature A.' }] }],
      sessionHistory: [{ seq: 0, type: 'user/message', data: { id: 'u1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Build parity feature A.' }] } }],
      llmComplete: async () => {
        refLlmStep++
        if (refLlmStep === 1) {
          return {
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{
                id: 'call_ref_submit_1',
                type: 'function',
                function: { name: 'dynamic_context_submit', arguments: JSON.stringify({ proposal }) },
              }],
            },
          }
        }
        return { finish: 'stop', text: 'Done.', message: { role: 'assistant', content: 'Done.' } }
      },
    })
    const refEngine = new UnitFlowEngine({
      host: refBundle.host,
      config: {
        projectRoot: '/ref-project',
        directory: '/ref-state',
        provider: 'reference',
        model: 'reference-model',
        transport: 'direct',
        direct: { durable: false, agentlessTools: ['read', 'write'] },
        allowedTools: ['read', 'write'],
        supervision: false,
        preplanningAcceptance: false,
      },
    })
    const refOrch = new UnitFlowOrchestrator({ engine: refEngine, host: refBundle.host })
    const refOwner = 'owner_parity_ref'
    await refOrch.save(refOwner, { phase: 'PREPLANNING_QUEUED', afterPlanning: 'auto_start' })

    const refResult = await runCorePreplanning({
      orchestrator: refOrch,
      agent: refOwner,
      owner: refOwner,
      runner: refEngine,
      signal: new AbortController().signal,
    })

    const refLifecycles = refBundle.host.session.listRecords(refOwner, LIFECYCLE_RECORD).filter(e => e.data?.phase === 'PREPLANNING')
    const refHistories = refBundle.host.session.listRecords(refOwner, PLANNING_HISTORY_RECORD)
    const refPrompts = refBundle.host.session.listRecords(refOwner, PLANNER_PROMPT_RECORD)

    assert.equal(refResult.committed, true)
    assert.equal(refLifecycles.length, 1, 'ReferenceHost path must persist exactly ONE PREPLANNING lifecycle record')
    assert.equal(refHistories.length, 1, 'ReferenceHost path must persist exactly ONE PLANNING_HISTORY_RECORD')
    assert.equal(refPrompts.length, 1, 'ReferenceHost path must persist exactly ONE PLANNER_PROMPT_RECORD')

    const refPlannerId = refResult.receipt.sessionId
    assert.equal(refLifecycles[0].data.plannerSessionId, refPlannerId)
    assert.equal(refHistories[0].data.plannerSessionId, refPlannerId)
    assert.equal(refPrompts[0].data.sessionId, refPlannerId)

    // Parity assertions comparing persisted planner state & canonical receipt shape!
    assert.deepEqual(Object.keys(dshResult.receipt).sort(), Object.keys(refResult.receipt).sort())
    assert.equal(typeof dshResult.receipt.eventsChecksum, 'string')
    assert.equal(typeof refResult.receipt.eventsChecksum, 'string')
    assert.equal(Number.isSafeInteger(dshResult.receipt.submitResultSeq), true)
    assert.equal(Number.isSafeInteger(refResult.receipt.submitResultSeq), true)
    assert.equal(dshLifecycles.length, refLifecycles.length)
    assert.equal(dshHistories.length, refHistories.length)
    assert.equal(dshPrompts.length, refPrompts.length)
  } finally {
    await ownerHandle?.dispose?.()
    if (ctx) {
      await ctx.dynamicContext?.close?.()
      await ctx.fiber.dispose()
    }
    ws.cleanup()
  }
})

// ============================================================================
// 12. [P1 #8 DSH half] llm-adapter resolveRoute provides contextWindow & node-script-loader export
// ============================================================================

test('Audit #12 [P1 #8]: llm-adapter resolveRoute provides DeepSeek 1M default contextWindow (and explicit/compaction overrides) while unitflow-core/node-script-loader loads cleanly', async () => {
  const ws = createTempWorkspace('audit-route-window-')
  try {
    const deepseekCfg = {
      projectRoot: ws.projectRoot,
      directory: ws.directory,
      provider: 'deepseek',
      model: 'deepseek-chat',
      direct: {
        endpoint: 'http://127.0.0.1:18080/v1/chat/completions',
        api: 'deepseek',
        protocol: 'chat-completions',
        responseModelAliases: [],
      },
    }
    const llmDeepseek = createDshLlmAdapter({ ctx: null, config: deepseekCfg })
    const dsRoute = await llmDeepseek.resolveRoute({ baseConfig: deepseekCfg })
    assert.equal(dsRoute.contextWindow, 1048576, 'DSH adapter must supply 1M contextWindow for DeepSeek API')
    assert.equal(directContextWindow(deepseekCfg), null, 'Core directContextWindow must no longer hardcode DeepSeek 1M window')
    assert.equal(directContextWindow(deepseekCfg, dsRoute), 1048576, 'Core directContextWindow(config, route) must adopt route.contextWindow')

    // Explicit direct.contextWindow override
    const explicitCfg = { ...deepseekCfg, direct: { ...deepseekCfg.direct, contextWindow: 262144 } }
    const explicitRoute = await llmDeepseek.resolveRoute({ baseConfig: explicitCfg })
    assert.equal(explicitRoute.contextWindow, 262144)

    // Explicit direct.compaction.contextWindow takes precedence
    const compactCfg = {
      ...deepseekCfg,
      direct: { ...deepseekCfg.direct, contextWindow: 262144, compaction: { strategy: 'dsh-native', contextWindow: 131072 } },
    }
    const compactRoute = await llmDeepseek.resolveRoute({ baseConfig: compactCfg })
    assert.equal(compactRoute.contextWindow, 131072)

    // Unknown third-party openai-compatible provider without explicit window stays null
    const unknownCfg = {
      ...deepseekCfg,
      provider: 'custom-openai',
      direct: { ...deepseekCfg.direct, api: 'openai-compatible' },
    }
    const unknownRoute = await llmDeepseek.resolveRoute({ baseConfig: unknownCfg })
    assert.equal(unknownRoute.contextWindow, null)

    // Explicit unitflow-core/node-script-loader export works cleanly
    assert.equal(typeof workflowScript, 'function')
  } finally {
    ws.cleanup()
  }
})

// ============================================================================
// 13. [P2 #1] session.userMessages excludes non-user-source messages (runtime-context) -> contractChecksum unchanged
// ============================================================================

test('Audit #13 [P2 #1]: session.userMessages filters to role===user && source.kind===user so runtime-context messages never alter orchestrator.contractChecksum', () => {
  const sessionId = 'sess_p2_1_contract'
  const session = createSessionCompat(sessionId)
  session.append('user/message', createUserMessage({
    source: { kind: 'user' },
    content: [{ type: 'text', text: 'Original user contract requirement.' }],
  }), { surfaceOp: 'append' })

  const agent = { id: sessionId, session }
  const sessionAdapter = createDshSessionAdapter({
    resolveAgent: id => (id === sessionId ? agent : null),
    resolveSession: id => (id === sessionId ? session : null),
  })
  const orchestrator = new UnitFlowOrchestrator({
    host: { session: sessionAdapter },
  })

  const checksumBefore = orchestrator.contractChecksum(agent)
  assert.equal(sessionAdapter.userMessages(sessionId).length, 1)

  // Append Codex's exact counterexample: role === 'user' with source.kind === 'runtime-context'
  session.append('user/message', createUserMessage({
    source: { kind: 'runtime-context', form: 'snapshot' },
    content: [{ type: 'text', text: 'Runtime snapshot injected during plan approval.' }],
  }), { surfaceOp: 'append' })

  // Also append a dynamic-context notice user message
  session.append('user/message', createUserMessage({
    source: { kind: 'dynamic-context', form: 'notice', summary: 'status' },
    content: [{ type: 'text', text: 'Internal dynamic-context notice.' }],
  }), { surfaceOp: 'append' })

  assert.equal(sessionAdapter.userMessages(sessionId).length, 1, 'non-user-source messages must be excluded from session.userMessages')
  assert.equal(
    orchestrator.contractChecksum(agent),
    checksumBefore,
    'orchestrator.contractChecksum(agent) must remain 100% unchanged after runtime-context and notice messages',
  )

  // Appending a genuine user message MUST update contractChecksum!
  session.append('user/message', createUserMessage({
    source: { kind: 'user' },
    content: [{ type: 'text', text: 'New real user requirement.' }],
  }), { surfaceOp: 'append' })
  assert.equal(sessionAdapter.userMessages(sessionId).length, 2)
  assert.notEqual(orchestrator.contractChecksum(agent), checksumBefore)
})

// ============================================================================
// 14. [P1 #1 DSH half] Atomic single-read workspace.inspectZip + Core inspectDelivery + blob-store generation()
// ============================================================================

function buildStoredZip32(files) {
  const localParts = []
  const centralParts = []
  let offset = 0
  for (const { name, content } of files) {
    const nameBuf = Buffer.from(name, 'utf8')
    const dataBuf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8')
    const crc = crc32(dataBuf) >>> 0

    const local = Buffer.alloc(30 + nameBuf.length)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(0x0800, 6) // UTF-8
    local.writeUInt16LE(0, 8)      // stored
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(dataBuf.length, 18)
    local.writeUInt32LE(dataBuf.length, 22)
    local.writeUInt16LE(nameBuf.length, 26)
    local.writeUInt16LE(0, 28)
    nameBuf.copy(local, 30)
    localParts.push(local, dataBuf)

    const central = Buffer.alloc(46 + nameBuf.length)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(0x0800, 8)
    central.writeUInt16LE(0, 10)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(dataBuf.length, 20)
    central.writeUInt32LE(dataBuf.length, 24)
    central.writeUInt16LE(nameBuf.length, 28)
    central.writeUInt16LE(0, 30)
    central.writeUInt16LE(0, 32)
    central.writeUInt16LE(0, 34)
    central.writeUInt16LE(0, 36)
    central.writeUInt32LE((0o100644 << 16) >>> 0, 38)
    central.writeUInt32LE(offset, 42)
    nameBuf.copy(central, 46)
    centralParts.push(central)

    offset += local.length + dataBuf.length
  }
  const centralBuf = Buffer.concat(centralParts)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(0, 4)
  eocd.writeUInt16LE(0, 6)
  eocd.writeUInt16LE(files.length, 8)
  eocd.writeUInt16LE(files.length, 10)
  eocd.writeUInt32LE(centralBuf.length, 12)
  eocd.writeUInt32LE(offset, 16)
  eocd.writeUInt16LE(0, 20)
  return Buffer.concat([...localParts, centralBuf, eocd])
}

test('Audit #14 [P1 #1 DSH half]: atomic single-read workspace.inspectZip handles plain JSON & valid ZIP with Core inspectDelivery, and blob-store generation() returns data_version:generation in SQLite and null in files mode', async () => {
  const ws = createTempWorkspace('audit-inspect-zip-gen-')
  let sqliteStorage = null
  let filesStorage = null
  try {
    const config = {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    }
    const workspace = createDshWorkspaceAdapter({ ctx: null, config })
    const host = { workspace }

    // (a) Plain JSON delivery artifact + matching vs mismatched consumer JSON
    fs.mkdirSync(path.join(ws.projectRoot, 'dist'), { recursive: true })
    fs.mkdirSync(path.join(ws.projectRoot, 'consumer-json-match'), { recursive: true })
    fs.mkdirSync(path.join(ws.projectRoot, 'consumer-json-mismatch'), { recursive: true })
    const jsonBytes = Buffer.from(JSON.stringify({ delivered: true, version: 1 }) + '\n', 'utf8')
    const jsonSha = sha256(jsonBytes)
    fs.writeFileSync(path.join(ws.projectRoot, 'dist/manifest.json'), jsonBytes)
    fs.writeFileSync(path.join(ws.projectRoot, 'consumer-json-match/manifest.json'), jsonBytes)
    fs.writeFileSync(path.join(ws.projectRoot, 'consumer-json-mismatch/manifest.json'), Buffer.from('{"delivered":false}\n', 'utf8'))

    const jsonInspected = await workspace.inspectZip('dist/manifest.json')
    assert.equal(jsonInspected.isZip, false, 'plain JSON must return isZip: false cleanly')
    assert.equal(jsonInspected.sha256, jsonSha)
    assert.equal(jsonInspected.size, jsonBytes.byteLength)
    assert.deepEqual(jsonInspected.entries, [])

    const makeJsonReport = consumerRoot => ({
      tests: [{ id: 't_json', status: 'PASS' }],
      delivery: {
        items: [
          {
            id: 'd_json',
            kind: 'file',
            path: 'dist/manifest.json',
            sha256: jsonSha,
            entrypoints: [],
            requiredFiles: [],
            testIds: ['t_json'],
            consumerCheck: { testId: 't_json', root: consumerRoot, isolation: 'copy' },
          },
        ],
      },
    })
    const jsonMatchChecks = await inspectDelivery(host, makeJsonReport('consumer-json-match'))
    assert.equal(jsonMatchChecks[0].consumer.inputBytesMatched, true, 'plain JSON matching consumer JSON must return inputBytesMatched: true')
    const jsonMismatchChecks = await inspectDelivery(host, makeJsonReport('consumer-json-mismatch'))
    assert.equal(jsonMismatchChecks[0].consumer.inputBytesMatched, false, 'plain JSON mismatched consumer JSON must return inputBytesMatched: false')

    // (b) Valid ZIP delivery artifact + matching vs mismatched consumer directory
    const memberPayload = Buffer.from('hello from zip member\n', 'utf8')
    const zipBytes = buildStoredZip32([{ name: 'app/index.txt', content: memberPayload }])
    const zipSha = sha256(zipBytes)
    fs.writeFileSync(path.join(ws.projectRoot, 'dist/bundle.zip'), zipBytes)
    fs.mkdirSync(path.join(ws.projectRoot, 'consumer-zip-match/app'), { recursive: true })
    fs.writeFileSync(path.join(ws.projectRoot, 'consumer-zip-match/app/index.txt'), memberPayload)
    fs.mkdirSync(path.join(ws.projectRoot, 'consumer-zip-mismatch/app'), { recursive: true })
    fs.writeFileSync(path.join(ws.projectRoot, 'consumer-zip-mismatch/app/index.txt'), Buffer.from('tampered!\n', 'utf8'))

    const zipInspected = await workspace.inspectZip('dist/bundle.zip')
    assert.equal(zipInspected.isZip, true, 'valid ZIP must return isZip: true')
    assert.equal(zipInspected.sha256, zipSha)
    assert.equal(zipInspected.size, zipBytes.byteLength)
    assert.deepEqual(zipInspected.entries, [{ path: 'app/index.txt', kind: 'file', sha256: sha256(memberPayload) }])

    const makeZipReport = consumerRoot => ({
      tests: [{ id: 't_zip', status: 'PASS' }],
      delivery: {
        items: [
          {
            id: 'd_zip',
            kind: 'file',
            path: 'dist/bundle.zip',
            sha256: zipSha,
            entrypoints: ['app/index.txt'],
            requiredFiles: [],
            testIds: ['t_zip'],
            consumerCheck: { testId: 't_zip', root: consumerRoot, isolation: 'extract' },
          },
        ],
      },
    })
    const zipMatchChecks = await inspectDelivery(host, makeZipReport('consumer-zip-match'))
    assert.equal(zipMatchChecks[0].consumer.inputBytesMatched, true, 'valid ZIP matching consumer dir must return inputBytesMatched: true')
    await assert.rejects(
      () => inspectDelivery(host, makeZipReport('consumer-zip-mismatch')),
      err => err.code === 'DELIVERY_EVIDENCE_INVALID' && /Consumer input does not match/.test(err.message),
      'valid ZIP with mismatched consumer dir must fail closed',
    )

    // Corrupted .zip (plain text bytes with .zip extension) returns isZip:false from inspectZip and rejects in Core inspectDelivery!
    const badZipBytes = Buffer.from('{"not":"a zip"}', 'utf8')
    fs.writeFileSync(path.join(ws.projectRoot, 'dist/corrupt.zip'), badZipBytes)
    const badZipInspected = await workspace.inspectZip('dist/corrupt.zip')
    assert.equal(badZipInspected.isZip, false)
    await assert.rejects(
      () => inspectDelivery(host, {
        tests: [{ id: 't_bad', status: 'PASS' }],
        delivery: {
          items: [
            {
              id: 'd_bad',
              kind: 'file',
              path: 'dist/corrupt.zip',
              sha256: sha256(badZipBytes),
              entrypoints: [],
              requiredFiles: [],
              testIds: ['t_bad'],
            },
          ],
        },
      }),
      err => err.code === 'DELIVERY_EVIDENCE_INVALID',
    )

    // (c) DshBlobStore.generation(): SQLite returns "<data_version>:<db.generation>" and advances on writes; files mode returns null!
    const sqliteDir = path.join(ws.base, 'gen-sqlite')
    const filesDir = path.join(ws.base, 'gen-files')
    fs.mkdirSync(sqliteDir, { recursive: true, mode: 0o700 })
    fs.mkdirSync(filesDir, { recursive: true, mode: 0o700 })

    sqliteStorage = createDshStorageAdapter({
      projectRoot: ws.projectRoot,
      storageRoot: ws.base,
      directory: sqliteDir,
      storageFormat: 'sqlite',
    })
    const gen1 = sqliteStorage.blobs.generation()
    assert.match(String(gen1), /^\d+:\d+:\d+$/, 'SQLite blob store generation() must return "<data_version>:<total_changes>:<writeGeneration>"')
    sqliteStorage.blobs.writeBytes('probe/a.txt', Buffer.from('one'))
    const gen2 = sqliteStorage.blobs.generation()
    assert.match(String(gen2), /^\d+:\d+:\d+$/)
    assert.notEqual(gen2, gen1, 'SQLite blob store generation() must advance on write')

    filesStorage = createDshStorageAdapter({
      projectRoot: ws.projectRoot,
      storageRoot: ws.base,
      directory: filesDir,
      storageFormat: 'files',
    })
    assert.equal(filesStorage.blobs.generation(), null, 'POSIX files mode blob store generation() must return null')
  } finally {
    await sqliteStorage?.close()
    await filesStorage?.close()
    ws.cleanup()
  }
})

// ============================================================================
// 15. [P1 #5 DSH half] Single shared frozen policy object (===) & single callback/disk read across Cordis startup
// ============================================================================

test('Audit #15 [P1 #5 DSH half]: DSH UnitFlowPlugin startup reads rolePolicyFile ONCE, invokes callback ONCE, and shares ONE exact frozen policy reference (Object.is) across validation, baseConfig, and runner.config', async () => {
  const ws = createTempWorkspace('audit-single-read-policy-')
  const policyFile = path.join(ws.projectRoot, 'startup-policy.json')
  fs.writeFileSync(policyFile, JSON.stringify({
    version: 1,
    roleStrategies: { executor: 'blacklist' },
  }, null, 2), 'utf8')
  const resolvedPolicyFile = fs.realpathSync(policyFile)

  let policyReadCount = 0
  const origReadFileSync = fs.readFileSync
  fs.readFileSync = function patchedReadFileSync(target, ...rest) {
    try {
      if (typeof target === 'string' && path.resolve(target) === resolvedPolicyFile) {
        policyReadCount++
      }
    } catch {}
    return origReadFileSync.call(this, target, ...rest)
  }

  let host = null
  let manualCtx = null
  try {
    const rawHostInput = {
      omitWorkingDirectory: true,
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      rolePolicyFile: 'startup-policy.json',
      provider: 'mock-openai',
      model: 'mock-model',
      transport: 'direct',
      systemPrompt: 'Single-read policy test.',
      allowedTools: ['read'],
      supervision: false,
      direct: {
        endpoint: 'http://127.0.0.1:18080/v1/chat/completions',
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

    // 1. Real createDirectHost (Cordis Config['~standard'].validate -> apply -> createRolePolicies -> UnitFlowEngine)
    host = await createDirectHost(rawHostInput)
    assert.equal(policyReadCount, 1, `rolePolicyFile must be read from disk EXACTLY ONCE during createDirectHost startup (got ${policyReadCount})`)
    const hostPolicy = getResolvedRolePolicy(host.runner.config)
    assert.ok(hostPolicy && Object.isFrozen(hostPolicy), 'runner.config must bind a frozen resolved policy snapshot')

    // withPreferences preserves strict Object.is identity of the frozen policy snapshot!
    const derivedWithPrefs = withPreferences(host.runner.config, { reasoningEffort: 'low' })
    assert.equal(
      Object.is(getResolvedRolePolicy(derivedWithPrefs), hostPolicy),
      true,
      'withPreferences must preserve exact Object.is identity of resolved role policy',
    )

    // 2. Explicit Cordis validation -> apply identity check:
    //    Config['~standard'].validate() -> apply(ctx, validatedValue) -> service.config ALL share ONE exact frozen object!
    policyReadCount = 0
    const { omitWorkingDirectory: _omit, ...pluginInput } = rawHostInput
    const manualDir = path.join(ws.storageRoot, 'state-manual')
    const validated = UnitFlowPlugin.Config['~standard'].validate({
      interaction: { mode: 'host' },
      exposeControlTools: false,
      ...pluginInput,
      directory: manualDir,
    })
    assert.equal(validated.issues, undefined)
    assert.equal(policyReadCount, 1, 'Config validation must read rolePolicyFile from disk EXACTLY ONCE')
    const validatedPolicy = getResolvedRolePolicy(validated.value)
    assert.ok(validatedPolicy && Object.isFrozen(validatedPolicy))

    manualCtx = new Context()
    for (const plugin of [Llm, Sessions, Projections, Prompts, Tools, Agents, TokenMeter]) await manualCtx.plugin(plugin)
    await installNativeExecutor(manualCtx, { isRoot: true })
    await manualCtx.plugin(AgentLoop, resolveAgentLoopPluginConfig(AgentLoop))
    await manualCtx.plugin(resolvePersistencePlugin(PersistenceMod), { root: path.join(manualDir, 'native-sessions') })
    await manualCtx.plugin(SandboxPolicy, { mode: 'workspace-write', workspaceRoot: ws.projectRoot })
    await manualCtx.plugin(Filesystem, { cwd: ws.projectRoot })
    await manualCtx.plugin(Approval, { policy: 'never' })
    await manualCtx.plugin(Subprocess)
    await manualCtx.plugin(Sandbox)
    await manualCtx.plugin(ShellEnv, { dshHome: path.join(ws.base, '.dsh') })
    await manualCtx.plugin(Shell, { cwd: ws.projectRoot, timeoutMs: 30000, maxTimeoutMs: 60000 })
    await manualCtx.plugin(Skills)

    // Invoke apply directly with validated.value (exact Cordis sequence)
    UnitFlowPlugin.apply(manualCtx, validated.value)
    assert.equal(policyReadCount, 1, 'apply() must NOT re-read rolePolicyFile from disk after Config validation')
    const servicePolicy = getResolvedRolePolicy(manualCtx.dynamicContext.config)
    assert.equal(
      Object.is(validatedPolicy, servicePolicy),
      true,
      'validated config and service.config MUST share ONE exact frozen policy object reference (Object.is)',
    )
    assert.equal(
      Object.is(validated.value.rolePolicy, servicePolicy),
      true,
      'validated.value.rolePolicy and service.config resolved policy MUST be strictly identical (Object.is)',
    )
    assert.equal(
      Object.is(manualCtx.dynamicContext.config.rolePolicy, servicePolicy),
      true,
      'public runner.config.rolePolicy MUST be strictly identical (Object.is) to its frozen resolved policy',
    )

    // 2b. Interactive mode mount with SAME project root & policy file:
    //     total disk reads MUST stay 1 and mounted runner MUST share EXACT Object.is policy identity!
    policyReadCount = 0
    const interactiveDir = path.join(ws.storageRoot, 'state-interactive')
    const validatedInteractive = UnitFlowPlugin.Config['~standard'].validate({
      interaction: { mode: 'interactive' },
      exposeControlTools: false,
      ...pluginInput,
      directory: interactiveDir,
    })
    assert.equal(validatedInteractive.issues, undefined)
    assert.equal(policyReadCount, 1)
    const interactiveCtx = new Context()
    try {
      for (const plugin of [Llm, Sessions, Projections, Prompts, Tools, Agents, TokenMeter]) await interactiveCtx.plugin(plugin)
      await installNativeExecutor(interactiveCtx, { isRoot: true })
      await interactiveCtx.plugin(AgentLoop, resolveAgentLoopPluginConfig(AgentLoop))
      await interactiveCtx.plugin(resolvePersistencePlugin(PersistenceMod), { root: path.join(interactiveDir, 'native-sessions') })
      await interactiveCtx.plugin(SandboxPolicy, { mode: 'workspace-write', workspaceRoot: ws.projectRoot })
      await interactiveCtx.plugin(Filesystem, { cwd: ws.projectRoot })
      await interactiveCtx.plugin(Approval, { policy: 'never' })
      await interactiveCtx.plugin(Subprocess)
      await interactiveCtx.plugin(Sandbox)
      await interactiveCtx.plugin(ShellEnv, { dshHome: path.join(ws.base, '.dsh') })
      await interactiveCtx.plugin(Shell, { cwd: ws.projectRoot, timeoutMs: 30000, maxTimeoutMs: 60000 })
      await interactiveCtx.plugin(Skills)
      UnitFlowPlugin.apply(interactiveCtx, validatedInteractive.value)
      const templateService = interactiveCtx.dynamicContext
      const templatePolicy = getResolvedRolePolicy(templateService.config)
      assert.equal(Object.is(templateService.config.rolePolicy, templatePolicy), true)
      assert.equal(policyReadCount, 1)

      const ctrlHandle = await interactiveCtx.agents.create({
        sessionId: 'sess-interactive-policy-mount',
        meta: { cwd: ws.projectRoot },
      })
      const mountedRunner = templateService.interaction.mount(ctrlHandle.agent, {
        unitWorkflowVersion: 2,
        preferences: {},
        policy: { objective: 'Interactive policy mount test', requirements: [{ id: 'req_1', text: 'Share frozen policy' }] },
      })
      assert.equal(policyReadCount, 1, 'Mounting first interactive runner with same projectRoot/policyFile MUST NOT re-read policy file')
      assert.equal(
        Object.is(getResolvedRolePolicy(mountedRunner.config), templatePolicy),
        true,
        'Template and mounted interactive runner MUST share exact Object.is resolved policy identity',
      )
      assert.equal(
        Object.is(mountedRunner.config.rolePolicy, templatePolicy),
        true,
        'Mounted runner public config.rolePolicy MUST share exact Object.is identity with frozen resolved policy',
      )
      await ctrlHandle.dispose()
    } finally {
      await interactiveCtx.dynamicContext?.close?.()
      await interactiveCtx.fiber.dispose()
    }

    // 3. Direct DynamicContextRuntime construction with custom readPolicyFile spy:
    //    callback MUST run EXACTLY ONCE and baseConfig & runner.config MUST share Object.is policy identity!
    let callbackCalls = 0
    const spyReader = filePath => {
      callbackCalls++
      return origReadFileSync(filePath, 'utf8')
    }
    const freshBaseConfig = validateConfig({
      interaction: { mode: 'host' },
      exposeControlTools: false,
      ...pluginInput,
      directory: path.join(ws.storageRoot, 'state-direct-rt'),
    })
    const directRunner = new DynamicContextRuntime(
      manualCtx,
      freshBaseConfig,
      undefined,
      {},
      { readPolicyFile: spyReader },
    )
    try {
      assert.equal(callbackCalls, 1, `readPolicyFile callback must run EXACTLY ONCE (got ${callbackCalls})`)
      assert.equal(
        Object.is(getResolvedRolePolicy(freshBaseConfig), getResolvedRolePolicy(directRunner.config)),
        true,
        'freshBaseConfig and runner.config MUST share the exact same frozen policy object reference (Object.is)',
      )
    } finally {
      await directRunner.close()
    }
  } finally {
    fs.readFileSync = origReadFileSync
    if (manualCtx) {
      await manualCtx.dynamicContext?.close?.()
      await manualCtx.fiber.dispose()
    }
    if (host) await host.close()
    ws.cleanup()
  }
})

// ============================================================================
// 16. [P1 #4 Era 3] Real Era 3 (0.2.1-alpha.1 / 0.2.0-rc.2 / 0.1.7-rc.2) root presentAs() guard
// ============================================================================

test('Audit #16 [P1 #4 Era 3]: root ctx.tools.presentAs() throws on Era 3, resolveToolsPluginConfig supplies { mode: "native" }, installNativeExecutor(rootCtx, { isRoot: true }) & createDirectHost boot cleanly without workingDirectory, and child agentCtx invokes presentAs("native") cleanly', async () => {
  const ws = createTempWorkspace('audit-era3-root-presentas-')
  let host = null
  try {
    let toolsMountedConfig = null
    let rootPresentAsCalls = 0
    const childPresentAsCalls = []

    const makeEra3ToolsService = (ownerCtx, isRootContext) => {
      const defs = new Map()
      return {
        list: () => [...defs.values()],
        schemas: () => [...defs.values()],
        get: name => defs.get(name),
        register: def => {
          if (def?.name) defs.set(def.name, def)
          return () => { if (def?.name) defs.delete(def.name) }
        },
        restrict: () => () => {},
        guard: () => () => {},
        presentAs(mode) {
          if (isRootContext) {
            rootPresentAsCalls++
            throw new Error("tools.presentAs() requires a scoped context (agent.ctx): a context-global presentation is the 'mode' config field on the tools row")
          }
          childPresentAsCalls.push({ ctx: ownerCtx, mode })
          return [...defs.values()]
        },
        execute: async () => ({ isError: false, content: [{ type: 'text', text: 'era3-ok' }] }),
      }
    }

    const FakeEra3ToolsPlugin = {
      name: 'tools',
      apply(rootCtx, config) {
        toolsMountedConfig = config
        const rootTools = makeEra3ToolsService(rootCtx, true)
        rootCtx.provide('tools', rootTools)
      },
    }

    const absentNativeExecutorLoader = async () => {
      const err = new Error("Cannot find package '@deepseek-ai/dsh-tool-executor-native'")
      err.code = 'ERR_MODULE_NOT_FOUND'
      throw err
    }

    // 1. resolveToolsPluginConfig returns { mode: 'native' } on Era 3 (no NativeToolRegistry, no dsh-tool-executor-native)
    const era3Cfg = await resolveToolsPluginConfig({
      toolsPlugin: FakeEra3ToolsPlugin,
      pipeline: null,
      nativeExecutorLoader: absentNativeExecutorLoader,
    })
    assert.deepEqual(era3Cfg, { mode: 'native' })

    // 2. Real Cordis root ctx with Era 3 Tools service: installNativeExecutor(rootCtx, { isRoot: true })
    //    AND auto-detected rootCtx (rootCtx.root === rootCtx) NEVER call tools.presentAs('native')!
    const rootCtx = new Context()
    try {
      await rootCtx.plugin(FakeEra3ToolsPlugin, era3Cfg)
      assert.equal(detectToolRegistryEra(rootCtx, { pipeline: null }), TOOL_REGISTRY_ERAS.ERA3)

      const resExplicitRoot = await installNativeExecutor(rootCtx, {
        isRoot: true,
        pipeline: null,
        nativeExecutorLoader: absentNativeExecutorLoader,
      })
      assert.equal(resExplicitRoot.era, TOOL_REGISTRY_ERAS.ERA3)
      assert.equal(resExplicitRoot.mode, 'root-tools-config')
      assert.equal(rootPresentAsCalls, 0, 'root installNativeExecutor({ isRoot: true }) must NEVER call tools.presentAs()')

      const resAutoRoot = await installNativeExecutor(rootCtx, {
        pipeline: null,
        nativeExecutorLoader: absentNativeExecutorLoader,
      })
      assert.equal(resAutoRoot.era, TOOL_REGISTRY_ERAS.ERA3)
      assert.equal(resAutoRoot.mode, 'root-tools-config')
      assert.equal(rootPresentAsCalls, 0, 'root Cordis Context (ctx.root === ctx) must NEVER call tools.presentAs()')

      // resolveExecutableTools on Era 3 root ctx must ALSO never call root tools.presentAs()!
      const resolvedTools = await resolveExecutableTools(rootCtx, { id: 'child_1' }, null, { era: TOOL_REGISTRY_ERAS.ERA3 })
      assert.equal(resolvedTools.era, TOOL_REGISTRY_ERAS.ERA3)
      assert.equal(rootPresentAsCalls, 0, 'resolveExecutableTools on Era 3 must NEVER call root tools.presentAs()')

      // Scoped child agentCtx (agentCtx.root !== agentCtx) MUST invoke agentCtx.tools.presentAs('native') cleanly!
      const childTools = makeEra3ToolsService('child_1', false)
      const rootGet = rootCtx.get.bind(rootCtx)
      const childCtx = rootCtx.extend({ tools: childTools, get: key => (key === 'tools' ? childTools : rootGet(key)) })
      assert.notEqual(childCtx, rootCtx)
      assert.equal(childCtx.root ?? childCtx.fiber?.ctx, rootCtx)
      const resChild = await installNativeExecutor(childCtx, {
        pipeline: null,
        nativeExecutorLoader: absentNativeExecutorLoader,
      })
      assert.equal(resChild.era, TOOL_REGISTRY_ERAS.ERA3)
      assert.equal(resChild.installed, true)
      assert.equal(resChild.source, 'tools.presentAs')
      assert.equal(childPresentAsCalls.length, 1)
      assert.equal(childPresentAsCalls[0].mode, 'native')
    } finally {
      await rootCtx.fiber.dispose()
    }

    // 3. Full createDirectHost boot with FakeEra3ToolsPlugin + omitWorkingDirectory: true!
    toolsMountedConfig = null
    rootPresentAsCalls = 0
    host = await createDirectHost({
      omitWorkingDirectory: true,
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      provider: 'mock-openai',
      model: 'mock-era3-model',
      transport: 'direct',
      systemPrompt: 'Era 3 host boot test.',
      allowedTools: ['read'],
      supervision: false,
      direct: {
        endpoint: 'http://127.0.0.1:18080/v1/chat/completions',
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
    }, {
      ToolsPlugin: FakeEra3ToolsPlugin,
      pipeline: null,
      nativeExecutorLoader: absentNativeExecutorLoader,
    })

    assert.deepEqual(toolsMountedConfig, { mode: 'native' }, 'createDirectHost must mount Era 3 Tools with { mode: "native" }')
    assert.equal(rootPresentAsCalls, 0, 'createDirectHost must NEVER call root ctx.tools.presentAs() on Era 3')
    assert.equal(host.ctx.get('workingDirectory'), undefined, 'dsh-working-directory must be absent')
    assert.ok(host.runner && host.unitFlow, 'UnitFlowPlugin must boot cleanly on Era 3 host')

    // Child agentCtx forked from host.ctx invokes presentAs('native') cleanly!
    const childAgentTools = makeEra3ToolsService('child_2', false)
    const hostGet = host.ctx.get.bind(host.ctx)
    const childAgentCtx = host.ctx.extend({ tools: childAgentTools, get: key => (key === 'tools' ? childAgentTools : hostGet(key)) })
    const childInstalled = await installNativeExecutor(childAgentCtx, {
      pipeline: null,
      nativeExecutorLoader: absentNativeExecutorLoader,
    })
    assert.equal(childInstalled.era, TOOL_REGISTRY_ERAS.ERA3)
    assert.equal(childInstalled.source, 'tools.presentAs')
    assert.equal(childPresentAsCalls.length, 2)
    assert.equal(childPresentAsCalls[1].mode, 'native')
  } finally {
    if (host) await host.close()
    ws.cleanup()
  }
})

// ============================================================================
// 17. [P2 #5] SQLite intra-transaction writeGeneration tamper detection + O(N) sequential appends
// ============================================================================

test('Audit #17 [P2 #5]: SQLite intra-transaction tamper on record-1.json IMMEDIATELY throws DIRECT_JOURNAL_CHECKSUM before writing record-4.json, and 64 untampered SQLite appends run in linear O(N) readBytes calls', () => {
  const ws = createTempWorkspace('audit-sqlite-gen-tx-')
  let wdb = null
  let perfDb = null
  try {
    // --- Part A: Codex's exact intra-transaction tamper counterexample ---
    const dirA = path.join(ws.base, 'sqlite-tamper')
    fs.mkdirSync(dirA, { recursive: true, mode: 0o700 })
    const bindingA = sha256(JSON.stringify([ws.base, dirA]))
    wdb = new WorkflowDatabase(dirA, bindingA, { create: true })
    const blobStore = new DshBlobStore(dirA, { db: wdb })
    const runPrefix = 'attempt_sqlite_tamper_01'
    const identity = {
      taskId: 'node_tx',
      attemptId: runPrefix,
      contextVersion: sha256('ctx-tx'),
      owner: 'owner_tx',
      graphRevision: 1,
      sessionId: 'sess_tx',
    }
    const journal = new DirectJournal(blobStore, runPrefix, identity)

    // Append 3 valid records so journal caches #verifiedGeneration!
    journal.append('READY', { step: 1 })
    journal.append('MODEL_PENDING', { step: 2 })
    journal.append('TOOL_PENDING', { step: 3 })
    assert.equal(journal.latest().sequence, 3)

    const genBeforeOuterTx = blobStore.generation()
    let record4ExistedInsideTx = null
    let genAfterTamperInsideTx = null

    assert.throws(
      () => {
        wdb.transaction(() => {
          // Tamper with record-1.json INSIDE the outer SQLite transaction via blobStore.writeBytes!
          const rec1Key = `${runPrefix}/continuation/record-1.json`
          const originalRec1 = JSON.parse(blobStore.readText(rec1Key))
          const tamperedRec1 = { ...originalRec1, data: { step: 999, tampered: true } }
          blobStore.writeBytes(rec1Key, Buffer.from(JSON.stringify(tamperedRec1) + '\n', 'utf8'), { replace: true })

          genAfterTamperInsideTx = blobStore.generation()
          try {
            journal.append('PAUSED', { step: 4 })
          } finally {
            record4ExistedInsideTx = blobStore.exists(`${runPrefix}/continuation/record-4.json`)
          }
        })
      },
      err => err.code === 'DIRECT_JOURNAL_CHECKSUM',
      'intra-transaction tamper on record-1.json MUST immediately throw DIRECT_JOURNAL_CHECKSUM on same DirectJournal instance',
    )

    assert.notEqual(genAfterTamperInsideTx, genBeforeOuterTx, 'DshBlobStore.generation() MUST advance immediately on intra-transaction write')
    assert.equal(record4ExistedInsideTx, false, 'record-4.json MUST NOT be written when record-1.json checksum fails')
    assert.equal(blobStore.exists(`${runPrefix}/continuation/record-4.json`), false)
    assert.equal(journal.latest().sequence, 3, 'rolled-back outer transaction must preserve clean 3-record chain')

    // --- Part A2: Empty appendStream creating a stream row MUST advance generation, AND same-connection
    //     direct SQL mutation on record-1.json MUST immediately raise DIRECT_JOURNAL_CHECKSUM before record-4! ---
    const genBeforeEmptyStream = blobStore.generation()
    wdb.appendStream('empty_probe_stream', 0, Buffer.alloc(0))
    const genAfterEmptyStream = blobStore.generation()
    assert.notEqual(
      genAfterEmptyStream,
      genBeforeEmptyStream,
      'empty appendStream that creates a stream row MUST advance generation()',
    )

    const rec1Key = `${runPrefix}/continuation/record-1.json`
    const originalRec1Text = blobStore.readText(rec1Key)
    const tamperedDoc = wdb.intern(Buffer.from(JSON.stringify({ ...JSON.parse(originalRec1Text), data: { step: 777, rawSqlTamper: true } }) + '\n', 'utf8'))
    const genBeforeRawSql = blobStore.generation()
    // Direct same-connection SQL mutation bypassing WorkflowDatabase.put()!
    wdb.q('UPDATE files SET doc = ? WHERE name = ?').run(tamperedDoc.id, rec1Key)
    assert.notEqual(
      blobStore.generation(),
      genBeforeRawSql,
      'same-connection direct SQL UPDATE MUST immediately advance DshBlobStore.generation() via total_changes()',
    )
    assert.throws(
      () => journal.append('PAUSED', { step: 4 }),
      err => err.code === 'DIRECT_JOURNAL_CHECKSUM',
      'same-connection raw SQL tamper on record-1.json MUST immediately throw DIRECT_JOURNAL_CHECKSUM before writing record-4.json',
    )
    assert.equal(blobStore.exists(`${runPrefix}/continuation/record-4.json`), false)

    // --- Part B: 16/32/64 sequential untampered appends on SQLite DshBlobStore run in exact linear O(N) readBytes calls ---
    const dirB = path.join(ws.base, 'sqlite-linear-64')
    fs.mkdirSync(dirB, { recursive: true, mode: 0o700 })
    const bindingB = sha256(JSON.stringify([ws.base, dirB]))
    perfDb = new WorkflowDatabase(dirB, bindingB, { create: true })
    const rawBlobStore = new DshBlobStore(dirB, { db: perfDb })
    let readBytesCalls = 0
    const origReadBytes = rawBlobStore.readBytes.bind(rawBlobStore)
    rawBlobStore.readBytes = key => {
      readBytesCalls++
      return origReadBytes(key)
    }

    for (const N of [16, 32, 64]) {
      readBytesCalls = 0
      const perfJournal = new DirectJournal(rawBlobStore, `attempt_linear_${N}`, {
        ...identity,
        attemptId: `attempt_linear_${N}`,
      })
      for (let i = 1; i <= N; i++) {
        perfJournal.append(i === 1 ? 'READY' : 'MODEL_PENDING', { step: i })
      }
      assert.equal(
        readBytesCalls,
        N - 1,
        `${N} sequential untampered SQLite appends must perform exactly ${N - 1} readBytes calls (got ${readBytesCalls})`,
      )
      assert.equal(perfJournal.latest().sequence, N)
    }
  } finally {
    try { wdb?.close() } catch {}
    try { perfDb?.close() } catch {}
    ws.cleanup()
  }
})
