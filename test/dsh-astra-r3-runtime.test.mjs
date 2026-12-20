// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { Context, symbols } from '@deepseek-ai/cordis'
import Llm, { createUserMessage, LlmError } from '@deepseek-ai/dsh-llm'
import { SessionsPlugin as Sessions } from '../compat/dsh-shims.mjs'
import Projections from '@deepseek-ai/dsh-session-projection'
import * as LlmRetry from '@deepseek-ai/dsh-llm-retry'
import { createDshLlmAdapter } from '../adapter/llm-adapter.mjs'
import { prepareDirectRuntime } from '../direct-runtime.mjs'
import { createDirectHost } from '../host.mjs'
import { createTempWorkspace, startMockSseServer } from './helpers/mock-sse-server.mjs'

async function createRetryCordisContext(providers) {
  const ctx = new Context()
  await ctx.plugin(Sessions)
  await ctx.plugin(Projections)
  await ctx.plugin(Llm)
  ctx.provide('agents', {})
  await ctx.plugin(LlmRetry)
  for (const [id, retryPolicy] of Object.entries(providers)) {
    const meta = (provider, model) => ({
      provider,
      id: model,
      name: model,
      context: { contextWindow: 65536 },
      defaultMaxTokens: 4096,
    })
    ctx.llm.registerAdapter([id], {
      providerInfo: provider => ({ id: provider, name: provider }),
      providerRetryPolicy: () => retryPolicy,
      listModels: async () => [meta(id, 'mock-model')],
      resolveModel: async (provider, model) => meta(provider, model),
      prepareCall: async (provider, model) => ({ model: meta(provider, model), stream: async function* () {} }),
      stream: async function* () {},
    })
  }
  return ctx
}

// ============================================================================
// 1. [R3 P2 #14] Sibling requests sharing parent signal & omitting optional persist
// ============================================================================

test('R3 P2 #14: sibling requests with distinct first-request receipts, shared parent signal, and omitted persist keep independent retry budgets while preserving same-object & retryOf chains', async () => {
  const fastPolicy = (maxRetries = 1) => ({
    mode: 'normal',
    maxRetries,
    retryableCodes: ['TRANSPORT'],
    initialDelayMs: 1,
    maxDelayMs: 5,
    jitterRatio: 0,
  })
  const ctx = await createRetryCordisContext({
    provOne: fastPolicy(1),
    provTwo: fastPolicy(2),
  })
  const ws = createTempWorkspace('astra-r3-retry-omitted-persist-')
  const sseServer = await startMockSseServer(() => ({
    id: 'chatcmpl_r3_ok',
    text: 'r3-recovered',
    finish: 'stop',
  }))

  try {
    const llm = createDshLlmAdapter({
      ctx,
      config: {
        projectRoot: ws.projectRoot,
        directory: ws.directory,
        provider: 'provOne',
        model: 'mock-model',
        direct: {
          endpoint: sseServer.endpoint,
          api: 'openai-compatible',
          protocol: 'chat-completions',
          responseModelAliases: [],
        },
      },
    })

    const transportErr = () => new LlmError('fetch failed (ECONNRESET)', 'TRANSPORT')
    const baseFail = { phase: 'NO_HTTP_RESPONSE', code: 'ECONNRESET' }
    const sharedRoute = {
      provider: 'provOne',
      sourceSessionId: 'parent_session_r3',
      endpoint: sseServer.endpoint,
    }
    const sharedAc = new AbortController()

    // (a) Exact R3 #14 reproducer: two distinct first-request receipts A & B,
    //     identical metadata, ONE shared parent signal, OMITTED persist, maxRetries: 1.
    const reqA = {
      purpose: 'reviewer',
      logicalStep: 1,
      sequence: 1,
      requestHash: 'identical_r3_hash',
      endpoint: sseServer.endpoint,
      transportFailure: baseFail,
    }
    const reqB = {
      purpose: 'reviewer',
      logicalStep: 1,
      sequence: 1,
      requestHash: 'identical_r3_hash',
      endpoint: sseServer.endpoint,
      transportFailure: baseFail,
    }

    const okA = await llm.shouldRetryTransport(reqA, transportErr(), {
      signal: sharedAc.signal,
      route: sharedRoute,
    })
    assert.equal(okA, true, 'First sibling reqA must receive retry #1')
    assert.equal(reqA.retryEvents?.length, 2)
    assert.equal(reqA.retryEvents[0].data.retry, 1)

    const okB = await llm.shouldRetryTransport(reqB, transportErr(), {
      signal: sharedAc.signal,
      route: sharedRoute,
    })
    assert.equal(okB, true, 'Second sibling reqB sharing parent signal and omitting persist must NOT share reqA retry budget')
    assert.equal(reqB.retryEvents?.length, 2)
    assert.equal(reqB.retryEvents[0].data.retry, 1)
    assert.notEqual(reqB.retryEvents[0].data.retryId, reqA.retryEvents[0].data.retryId)

    // Re-passing the EXACT SAME reqA object reference consumes reqA's exhausted budget (returns false),
    // while reqB independently tracks its own exhausted budget!
    assert.equal(
      await llm.shouldRetryTransport(reqA, transportErr(), { signal: sharedAc.signal, route: sharedRoute }),
      false,
      'Re-passing the same reqA object must observe reqA exhausted maxRetries=1',
    )
    assert.equal(
      await llm.shouldRetryTransport(reqB, transportErr(), { signal: sharedAc.signal, route: sharedRoute }),
      false,
      'Re-passing the same reqB object must observe reqB exhausted maxRetries=1',
    )

    // (b) Concurrent siblings omitting persist & sharing parent signal (both with and without logicalStep/ordinal)
    const concA = { purpose: 'supervisor', requestHash: 'conc_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const concB = { purpose: 'supervisor', requestHash: 'conc_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const [okConcA, okConcB] = await Promise.all([
      llm.shouldRetryTransport(concA, transportErr(), { signal: sharedAc.signal, route: sharedRoute }),
      llm.shouldRetryTransport(concB, transportErr(), { signal: sharedAc.signal, route: sharedRoute }),
    ])
    assert.equal(okConcA, true)
    assert.equal(okConcB, true)
    assert.notEqual(concA.retryEvents[0].data.retryId, concB.retryEvents[0].data.retryId)

    // Completing concA with the exact same object retires ONLY concA, leaving concB intact
    await llm.complete(
      { model: 'mock-model', messages: [{ role: 'user', content: 'hi' }], stream: true },
      { signal: sharedAc.signal, request: concA, purpose: 'supervisor', route: sharedRoute },
    )
    assert.equal(
      await llm.shouldRetryTransport(concB, transportErr(), { signal: sharedAc.signal, route: sharedRoute }),
      false,
      'Completing concA must NOT reset concB retry budget',
    )

    // (c) Multi-retry follow-up chain via retryOf with omitted persist & shared signal (maxRetries: 2)
    const routeTwo = { provider: 'provTwo', sourceSessionId: 'parent_session_r3', endpoint: sseServer.endpoint }
    const chain1 = { purpose: 'reviewer', logicalStep: 4, sequence: 1, requestHash: 'chain_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const chain2 = { purpose: 'reviewer', logicalStep: 4, sequence: 2, retryOf: 1, requestHash: 'chain_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const chain3 = { purpose: 'reviewer', logicalStep: 4, sequence: 3, retryOf: 2, requestHash: 'chain_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }

    assert.equal(await llm.shouldRetryTransport(chain1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(chain1.retryEvents[0].data.retry, 1)

    assert.equal(await llm.shouldRetryTransport(chain2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(chain2.retryEvents[0].data.retry, 2)
    assert.equal(chain2.retryEvents[0].data.retryId, chain1.retryEvents[0].data.retryId, 'retryOf follow-up must continue the same retry chain')

    assert.equal(await llm.shouldRetryTransport(chain3, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)

    // (d) Two concurrent siblings with omitted persist + retryOf follow-ups AND completion retirement isolation:
    //     fresh sibling C succeeding on try 1 must NOT retire A or B; A completing on retryOf:1 retires only ONE chain.
    const sib1 = { purpose: 'reviewer', logicalStep: 9, sequence: 1, requestHash: 'sib9_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const sib2 = { purpose: 'reviewer', logicalStep: 9, sequence: 1, requestHash: 'sib9_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    assert.equal(await llm.shouldRetryTransport(sib1, transportErr(), { signal: sharedAc.signal, route: sharedRoute }), true)
    assert.equal(await llm.shouldRetryTransport(sib2, transportErr(), { signal: sharedAc.signal, route: sharedRoute }), true)

    // Unrelated fresh sibling C (no retryOf) succeeds immediately -> must NOT wipe sib1 or sib2 retry state!
    const sibCFreshOk = { purpose: 'reviewer', logicalStep: 9, sequence: 1, requestHash: 'sib9_hash', endpoint: sseServer.endpoint }
    await llm.complete(
      { model: 'mock-model', messages: [{ role: 'user', content: 'hi' }], stream: true },
      { signal: sharedAc.signal, request: sibCFreshOk, purpose: 'reviewer', route: sharedRoute },
    )

    // Sibling 1's retry attempt succeeds -> retires ONLY ONE chain; Sibling 2's retry attempt MUST still hit maxRetries=1!
    const sib1RetryOk = { purpose: 'reviewer', logicalStep: 9, sequence: 2, retryOf: 1, requestHash: 'sib9_hash', endpoint: sseServer.endpoint }
    const completed = await llm.complete(
      { model: 'mock-model', messages: [{ role: 'user', content: 'hi' }], stream: true },
      { signal: sharedAc.signal, request: sib1RetryOk, purpose: 'reviewer', route: sharedRoute },
    )
    assert.equal(completed.text, 'r3-recovered')

    const sib2RetryFail = { purpose: 'reviewer', logicalStep: 9, sequence: 2, retryOf: 1, requestHash: 'sib9_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    assert.equal(
      await llm.shouldRetryTransport(sib2RetryFail, transportErr(), { signal: sharedAc.signal, route: sharedRoute }),
      false,
      'Sibling 2 must still observe its exhausted maxRetries=1 budget after Sibling 1 completed',
    )

    // (e) Same-object retry with maxRetries=2 even across a rebound signal
    const sameObj = { purpose: 'task', taskOrdinal: 7, ordinal: 1, requestHash: 'same_obj_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const sig1 = new AbortController()
    const sig2 = new AbortController()
    assert.equal(await llm.shouldRetryTransport(sameObj, transportErr(), { signal: sig1.signal, route: routeTwo }), true)
    assert.equal(sameObj.retryEvents.length, 2)
    assert.equal(sameObj.retryEvents[0].data.retry, 1)
    assert.equal(await llm.shouldRetryTransport(sameObj, transportErr(), { signal: sig2.signal, route: routeTwo }), true)
    assert.equal(sameObj.retryEvents.length, 4)
    assert.equal(sameObj.retryEvents[2].data.retry, 2)
    assert.equal(sameObj.retryEvents[2].data.retryId, sameObj.retryEvents[0].data.retryId)
    assert.equal(await llm.shouldRetryTransport(sameObj, transportErr(), { signal: sig2.signal, route: routeTwo }), false)
  } finally {
    await sseServer.close()
    await ctx.dispose?.()
    ws.cleanup()
  }
})

// ============================================================================
// 2. [R3 P2 #21] Failed execution.complete() MUST NOT suppress resource cleanup
// ============================================================================

async function createInstructionTestHost(prefix, { instructionText = '# Initial pinned instructions\n' } = {}) {
  const ws = createTempWorkspace(prefix)
  const dshHome = path.join(ws.base, 'dsh-home')
  const agentsHome = path.join(ws.base, 'agents-home')
  fs.mkdirSync(dshHome, { recursive: true })
  fs.mkdirSync(agentsHome, { recursive: true })
  const instructionFile = path.join(ws.projectRoot, 'AGENTS.md')
  fs.writeFileSync(instructionFile, instructionText, 'utf8')

  const host = await createDirectHost({
    storageFormat: 'files',
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    provider: 'mock-provider',
    model: 'mock-model',
    transport: 'direct',
    systemPrompt: 'R3 scope cleanup regression test.',
    allowedTools: ['read', 'glob'],
    supervision: false,
    preplanningAcceptance: false,
    direct: {
      endpoint: 'http://127.0.0.1:1/unused',
      api: 'openai-compatible',
      protocol: 'chat-completions',
      durable: true,
      runtime: {
        modules: ['filesystem', 'search', 'state'],
        sandboxMode: 'read-only',
        approvalPolicy: 'never',
        instructions: true,
        instructionHomes: { dshHome, agentsHome },
        protectPrivatePaths: true,
      },
    },
    maxOutputTokens: 1024,
    maxRequestsPerTask: 4,
    timeoutMs: 15000,
  })
  return { ws, host, instructionFile }
}

test('R3 P2 #21: when executionScope.complete() throws DIRECT_RUNTIME_INSTRUCTION_CHANGED, subsequent dispose() still cleans up privacy, ownerWatch, modelGuard, handle, capabilityScope, and tools-adapter listeners', async () => {
  const { ws, host, instructionFile } = await createInstructionTestHost('astra-r3-scope-cleanup-a-')
  let ownerHandle = null
  let scope = null
  try {
    const { ctx, runner } = host
    const rawSubprocess = ctx.get('subprocess')?.[symbols.original] ?? ctx.get('subprocess')
    assert.ok(rawSubprocess && typeof rawSubprocess.spawn === 'function', 'subprocess service must be mounted')
    const origSpawn = rawSubprocess.spawn

    ownerHandle = await ctx.agents.create({
      sessionId: 'r3_owner_agent',
      meta: { cwd: ws.projectRoot },
      agentOptions: { provider: 'mock-provider', model: 'mock-model' },
    })
    const sourceAgent = ownerHandle.agent

    const hookCount = event => ctx.events._hooks[event]?.length ?? 0
    const baseline = {
      sessionEvent: hookCount('session/event'),
      llmStream: hookCount('llm/stream'),
      toolsExecute: hookCount('tools/execute'),
      toolsChange: hookCount('tools/change'),
      registrySize: ctx.registry.size,
    }

    const assembly = {
      task: { id: 'task_r3_cleanup', key: 'cleanup', instruction: 'Verify cleanup on failed complete.' },
      contextVersion: 1,
      inheritedReports: [],
      tools: ['read', 'glob'],
    }
    const control = new AbortController()
    scope = await runner.host.tools.createExecutionScope({
      config: runner.config,
      sessionId: 'r3_exec_scope_a',
      sourceAgent,
      assembly,
      allowedTools: ['read', 'glob'],
      control,
    })

    // Confirm all runtime resources are live before complete():
    // 1. Execution agent is registered in ctx.agents
    assert.equal(ctx.agents.get(scope.agent.id), scope.agent, 'execution agent must be active before complete()')
    // 2. privacy guard hooked subprocess.spawn (since search/glob is mounted)
    assert.notEqual(rawSubprocess.spawn, origSpawn, 'privacy guard must hook subprocess.spawn while scope is open')
    // 3. ownerWatch (session/event), modelGuard + tools-adapter (llm/stream), tools-adapter (tools/execute, tools/change), and capabilityScope are active
    assert.ok(hookCount('session/event') > baseline.sessionEvent, 'ownerWatch session/event listener must be active')
    assert.ok(hookCount('llm/stream') >= baseline.llmStream + 2, 'direct-runtime modelGuard and tools-adapter llm/stream guards must be active')
    assert.ok(hookCount('tools/execute') > baseline.toolsExecute, 'tools-adapter tools/execute listener must be active')
    assert.ok(hookCount('tools/change') > baseline.toolsChange, 'tools-adapter tools/change listener must be active')
    assert.ok(ctx.registry.size > baseline.registrySize, 'capabilityScope & mounted tool plugins must be active in Cordis registry')
    // 4. Execution started so session has an open turn/step
    scope.start({
      seed: createUserMessage({ source: { kind: 'user' }, content: [{ type: 'text', text: 'start task' }] }),
    })

    // Mutate the pinned workspace instruction file on disk so execution.complete() fails verifySources()!
    fs.writeFileSync(instructionFile, '# Tampered instructions after scope creation\n', 'utf8')

    // Step 1: scope.complete() MUST reject with DIRECT_RUNTIME_INSTRUCTION_CHANGED
    await assert.rejects(
      () => scope.complete(),
      err => err.code === 'DIRECT_RUNTIME_INSTRUCTION_CHANGED',
      'scope.complete() must fail with DIRECT_RUNTIME_INSTRUCTION_CHANGED after pinned AGENTS.md changes',
    )

    // Step 2: Simulate engine.mjs:1614 & 1636 calling dispose() / close() after failed complete()
    await scope.dispose()
    await scope.close()

    // Assert ZERO resource leaks across ALL direct-runtime & tools-adapter boundaries:
    assert.equal(ctx.agents.get(scope.agent.id), undefined, 'execution agent handle must be disposed')
    assert.equal(rawSubprocess.spawn, origSpawn, 'privacy guard must restore subprocess.spawn on cleanup')
    assert.equal(hookCount('session/event'), baseline.sessionEvent, 'ownerWatch session/event listener must be disposed')
    assert.equal(hookCount('llm/stream'), baseline.llmStream, 'modelGuard & tools-adapter llm/stream listeners must be disposed')
    assert.equal(hookCount('tools/execute'), baseline.toolsExecute, 'tools-adapter tools/execute listener must be disposed')
    assert.equal(hookCount('tools/change'), baseline.toolsChange, 'tools-adapter tools/change listener must be disposed')
    assert.equal(ctx.registry.size, baseline.registrySize, 'capabilityScope and all scoped plugins must be disposed from Cordis registry')

    // Session lifecycle must record turn/end with reason: aborted (never completed, never missing)
    const events = scope.snapshotChildEvents()
    const turnEnds = events.filter(ev => ev.type === 'turn/end')
    assert.equal(turnEnds.length, 1, 'exactly one turn/end event must be recorded')
    assert.equal(turnEnds[0].data.reason.kind, 'aborted')
  } finally {
    await scope?.dispose?.()
    await ownerHandle?.dispose?.()
    await host?.close?.()
    ws.cleanup()
  }
})

test('R3 P2 #21: adapter/tools-adapter.mjs dispose() STILL invokes execution.close() after complete() rejects (surfaces deferred cleanup error to engine catch while staying idempotent in finally)', async () => {
  const { ws, host, instructionFile } = await createInstructionTestHost('astra-r3-scope-cleanup-b-')
  let ownerHandle = null
  let scope = null
  try {
    const { ctx, runner } = host
    const rawSubprocess = ctx.get('subprocess')?.[symbols.original] ?? ctx.get('subprocess')
    const origSpawn = rawSubprocess.spawn

    ownerHandle = await ctx.agents.create({
      sessionId: 'r3_owner_agent_b',
      meta: { cwd: ws.projectRoot },
      agentOptions: { provider: 'mock-provider', model: 'mock-model' },
    })
    const sourceAgent = ownerHandle.agent

    const sessionsService = ctx.get('sessions')
    const origFlush = sessionsService.flush.bind(sessionsService)
    let flushFailuresRemaining = 1
    sessionsService.flush = async session => {
      if (session?.id === 'r3_exec_scope_b' && flushFailuresRemaining > 0) {
        flushFailuresRemaining--
        throw Object.assign(new Error('SIMULATED_FLUSH_FAILURE'), { code: 'SIMULATED_FLUSH_FAILURE' })
      }
      return origFlush(session)
    }

    try {
      scope = await runner.host.tools.createExecutionScope({
        config: runner.config,
        sessionId: 'r3_exec_scope_b',
        sourceAgent,
        assembly: {
          task: { id: 'task_r3_cleanup_b', key: 'cleanup_b', instruction: 'Verify tools-adapter invokes execution.close() after failed complete.' },
          contextVersion: 1,
          inheritedReports: [],
          tools: ['read', 'glob'],
        },
        allowedTools: ['read', 'glob'],
        control: new AbortController(),
      })

      assert.notEqual(rawSubprocess.spawn, origSpawn)
      scope.start({
        seed: createUserMessage({ source: { kind: 'user' }, content: [{ type: 'text', text: 'start task b' }] }),
      })

      // Tamper with AGENTS.md so complete() fails with DIRECT_RUNTIME_INSTRUCTION_CHANGED
      fs.writeFileSync(instructionFile, '# Tampered B\n', 'utf8')

      // 1. complete() MUST throw primary DIRECT_RUNTIME_INSTRUCTION_CHANGED (NOT masked by SIMULATED_FLUSH_FAILURE),
      //    AND independent cleanups (handle, privacy, guards, capabilityScope) must STILL have run!
      await assert.rejects(
        () => scope.complete(),
        err => err.code === 'DIRECT_RUNTIME_INSTRUCTION_CHANGED',
        'complete() must preserve primary DIRECT_RUNTIME_INSTRUCTION_CHANGED error',
      )
      assert.equal(ctx.agents.get(scope.agent.id), undefined, 'handle must still be disposed despite flush failure')
      assert.equal(rawSubprocess.spawn, origSpawn, 'privacy must still restore subprocess.spawn despite flush failure')

      // 2. Subsequent scope.dispose() (like engine.mjs:1614 catch block) MUST NOT short-circuit on premature closed=true —
      //    it MUST invoke underlying execution.close(), which surfaces the deferred SIMULATED_FLUSH_FAILURE!
      await assert.rejects(
        () => scope.dispose(),
        err => err.code === 'SIMULATED_FLUSH_FAILURE',
        'dispose() after failed complete() MUST invoke execution.close() instead of returning early',
      )

      // 3. Second scope.dispose() / scope.close() (like engine.mjs:1636 finally block) MUST be cleanly idempotent
      await scope.dispose()
      await scope.close()
    } finally {
      sessionsService.flush = origFlush
    }
  } finally {
    await scope?.dispose?.()
    await ownerHandle?.dispose?.()
    await host?.close?.()
    ws.cleanup()
  }
})

test('R3 P2 #21: direct prepareDirectRuntime().complete() cleans up all resources on error even without separate close(), and normal complete() records completed turn/end', async () => {
  // Case A: Direct prepareDirectRuntime() complete() failure cleans up without explicit close()
  {
    const { ws, host, instructionFile } = await createInstructionTestHost('astra-r3-direct-rt-fail-')
    let ownerHandle = null
    try {
      const { ctx, runner } = host
      let injectedCtx = null
      await ctx.plugin({
        name: 'r3-direct-runtime-test-harness',
        inject: ['tools', 'agents', 'sessions', 'sandboxPolicy', 'approval', 'fs', 'subprocess', 'sandbox'],
        apply(pluginCtx) {
          injectedCtx = pluginCtx
        },
      })
      const rawSubprocess = ctx.get('subprocess')?.[symbols.original] ?? ctx.get('subprocess')
      const origSpawn = rawSubprocess.spawn
      ownerHandle = await ctx.agents.create({
        sessionId: 'r3_direct_owner_a',
        meta: { cwd: ws.projectRoot },
        agentOptions: { provider: 'mock-provider', model: 'mock-model' },
      })

      const hookCount = event => ctx.events._hooks[event]?.length ?? 0
      const baseline = {
        sessionEvent: hookCount('session/event'),
        llmStream: hookCount('llm/stream'),
        registrySize: ctx.registry.size,
      }

      const execution = await prepareDirectRuntime({
        ctx: injectedCtx,
        config: runner.config,
        assembly: {
          task: { id: 'task_direct_fail', key: 'direct_fail', instruction: 'Direct runtime fail test.' },
          contextVersion: 1,
          inheritedReports: [],
          tools: ['read', 'glob'],
        },
        sessionId: 'r3_direct_exec_a',
        sourceAgent: ownerHandle.agent,
        control: new AbortController(),
        record: () => {},
      })

      assert.equal(ctx.agents.get(execution.agent.id), execution.agent)
      assert.notEqual(rawSubprocess.spawn, origSpawn)
      assert.ok(hookCount('session/event') > baseline.sessionEvent)
      assert.ok(hookCount('llm/stream') > baseline.llmStream)
      assert.ok(ctx.registry.size > baseline.registrySize)

      fs.writeFileSync(instructionFile, '# Modified direct runtime instructions\n', 'utf8')
      await assert.rejects(
        () => execution.complete(),
        err => err.code === 'DIRECT_RUNTIME_INSTRUCTION_CHANGED',
      )

      // Resources must ALREADY be cleaned up even before calling execution.close()
      assert.equal(ctx.agents.get(execution.agent.id), undefined)
      assert.equal(rawSubprocess.spawn, origSpawn)
      assert.equal(hookCount('session/event'), baseline.sessionEvent)
      assert.equal(hookCount('llm/stream'), baseline.llmStream)
      assert.equal(ctx.registry.size, baseline.registrySize)

      // Subsequent close() is cleanly idempotent
      await execution.close()
      await execution.close()
    } finally {
      await ownerHandle?.dispose?.()
      await host?.close?.()
      ws.cleanup()
    }
  }

  // Case B: Successful scope.complete() records completed turn/end, disposes all resources, and subsequent dispose() is a clean no-op
  {
    const { ws, host } = await createInstructionTestHost('astra-r3-direct-rt-ok-')
    let scope = null
    try {
      const { ctx, runner } = host
      const rawSubprocess = ctx.get('subprocess')?.[symbols.original] ?? ctx.get('subprocess')
      const origSpawn = rawSubprocess.spawn
      scope = await runner.host.tools.createExecutionScope({
        config: runner.config,
        sessionId: 'r3_exec_scope_ok',
        assembly: {
          task: { id: 'task_direct_ok', key: 'direct_ok', instruction: 'Direct runtime ok test.' },
          contextVersion: 1,
          inheritedReports: [],
          tools: ['read', 'glob'],
        },
        allowedTools: ['read', 'glob'],
        control: new AbortController(),
      })

      assert.notEqual(rawSubprocess.spawn, origSpawn)
      scope.start({
        seed: createUserMessage({ source: { kind: 'user' }, content: [{ type: 'text', text: 'ok task' }] }),
      })

      await scope.complete()
      assert.equal(ctx.agents.get(scope.agent.id), undefined)
      assert.equal(rawSubprocess.spawn, origSpawn)

      const turnEnds = scope.snapshotChildEvents().filter(ev => ev.type === 'turn/end')
      assert.equal(turnEnds.length, 1)
      assert.equal(turnEnds[0].data.reason.kind, 'completed')

      // Subsequent dispose() / close() are idempotent no-ops
      await scope.dispose()
      await scope.close()
    } finally {
      await scope?.dispose?.()
      await host?.close?.()
      ws.cleanup()
    }
  }
})
