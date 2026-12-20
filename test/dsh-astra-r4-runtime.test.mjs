// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { Context, symbols } from '@deepseek-ai/cordis'
import Llm, { LlmError } from '@deepseek-ai/dsh-llm'
import { SessionsPlugin as Sessions } from '../compat/dsh-shims.mjs'
import Projections from '@deepseek-ai/dsh-session-projection'
import * as LlmRetry from '@deepseek-ai/dsh-llm-retry'
import { createDshLlmAdapter } from '../adapter/llm-adapter.mjs'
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
// 1. [R4 P2 #16] Fresh retry receipt must NOT consume a sibling's exhausted budget
// ============================================================================

test('R4 P2 #16: sibling retry chain with retryOf:2 is not starved by an exhausted sibling sharing lastOrdinal===2, shared signal, and omitted persist', async () => {
  const fastPolicy = (maxRetries = 2) => ({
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
  const ws = createTempWorkspace('astra-r4-retry-sibling-chain-')
  const sseServer = await startMockSseServer(() => ({
    id: 'chatcmpl_r4_ok',
    text: 'r4-recovered',
    finish: 'stop',
  }))

  try {
    const llm = createDshLlmAdapter({
      ctx,
      config: {
        projectRoot: ws.projectRoot,
        directory: ws.directory,
        provider: 'provTwo',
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
    const routeTwo = {
      provider: 'provTwo',
      sourceSessionId: 'parent_session_r4_16',
      endpoint: sseServer.endpoint,
    }
    const routeOne = {
      provider: 'provOne',
      sourceSessionId: 'parent_session_r4_16',
      endpoint: sseServer.endpoint,
    }
    const sharedAc = new AbortController()

    // (a) R4 #16 + R5 #15 consistent invariant (with logicalStep):
    //     Shared signal, omitted persist, maxRetries = 2.
    //     Chain A consumes 2 retries (ordinal 1 -> 2, lastOrdinal === 2, exhausted).
    //     Chain B consumes 1 retry (ordinal 2, lastOrdinal === 2, 1 retry remaining).
    //     An ambiguous lineage-free retryOf:2 receipt fails closed (cannot spend B's budget),
    //     while B's lineage-bearing follow-up receipt (retryOf: 2 + retryId) binds to Chain B
    //     (NOT exhausted Chain A) and receives retry #2!
    const a1 = { purpose: 'reviewer', logicalStep: 1, sequence: 1, requestHash: 'r4_sib_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const a2 = { purpose: 'reviewer', logicalStep: 1, sequence: 2, retryOf: 1, requestHash: 'r4_sib_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const b1 = { purpose: 'reviewer', logicalStep: 1, sequence: 2, requestHash: 'r4_sib_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const ambiguousFollow = { purpose: 'reviewer', logicalStep: 1, sequence: 3, retryOf: 2, requestHash: 'r4_sib_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const b3 = { purpose: 'reviewer', logicalStep: 1, sequence: 4, retryOf: 3, requestHash: 'r4_sib_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const a3 = { purpose: 'reviewer', logicalStep: 1, sequence: 3, retryOf: 2, requestHash: 'r4_sib_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }

    assert.equal(await llm.shouldRetryTransport(a1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(a1.retryEvents[0].data.retry, 1)

    assert.equal(await llm.shouldRetryTransport(a2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(a2.retryEvents[0].data.retry, 2)
    assert.equal(a2.retryEvents[0].data.retryId, a1.retryEvents[0].data.retryId)

    assert.equal(await llm.shouldRetryTransport(b1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(b1.retryEvents[0].data.retry, 1)
    assert.notEqual(b1.retryEvents[0].data.retryId, a1.retryEvents[0].data.retryId)

    // Ambiguous receipt without lineage fails closed without consuming Chain B
    assert.equal(
      await llm.shouldRetryTransport(ambiguousFollow, transportErr(), { signal: sharedAc.signal, route: routeTwo }),
      false,
      'Ambiguous retryOf:2 receipt lacking lineage must fail closed rather than spending a sibling retry budget',
    )
    assert.equal(ambiguousFollow.retryEvents, undefined)

    // B's fresh retry receipt with retryOf: 2 and explicit retryId MUST succeed as retry #2 on Chain B!
    const b2 = {
      purpose: 'reviewer',
      logicalStep: 1,
      sequence: 3,
      retryOf: 2,
      retryId: b1.retryEvents[0].data.retryId,
      requestHash: 'r4_sib_hash',
      endpoint: sseServer.endpoint,
      transportFailure: baseFail,
    }
    assert.equal(
      await llm.shouldRetryTransport(b2, transportErr(), { signal: sharedAc.signal, route: routeTwo }),
      true,
      'Chain B fresh receipt with retryOf:2 and explicit lineage must NOT be denied by exhausted Chain A sharing lastOrdinal===2',
    )
    assert.equal(b2.retryEvents[0].data.retry, 2)
    assert.equal(b2.retryEvents[0].data.retryId, b1.retryEvents[0].data.retryId, 'b2 must continue Chain B retryId')

    // Now BOTH chains independently hit maxRetries=2 on their 3rd failure!
    assert.equal(
      await llm.shouldRetryTransport(b3, transportErr(), { signal: sharedAc.signal, route: routeTwo }),
      false,
      'Chain B must stop after exhausting its 2nd retry',
    )
    assert.equal(
      await llm.shouldRetryTransport(a3, transportErr(), { signal: sharedAc.signal, route: routeTwo }),
      false,
      'Chain A must still observe its exhausted 2-retry budget',
    )

    // (b) Same scenario with logicalStep omitted (null) -> rootOrdinal lineage hint isolates Chain B cleanly!
    const na1 = { purpose: 'supervisor', ordinal: 1, requestHash: 'r4_nostep_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const na2 = { purpose: 'supervisor', ordinal: 2, retryOf: 1, requestHash: 'r4_nostep_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const nb1 = { purpose: 'supervisor', ordinal: 2, requestHash: 'r4_nostep_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const nb2 = { purpose: 'supervisor', ordinal: 3, retryOf: 2, rootOrdinal: 2, requestHash: 'r4_nostep_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const nb3 = { purpose: 'supervisor', ordinal: 4, retryOf: 3, requestHash: 'r4_nostep_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const na3 = { purpose: 'supervisor', ordinal: 3, retryOf: 2, requestHash: 'r4_nostep_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }

    assert.equal(await llm.shouldRetryTransport(na1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(await llm.shouldRetryTransport(na2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(await llm.shouldRetryTransport(nb1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(
      await llm.shouldRetryTransport(nb2, transportErr(), { signal: sharedAc.signal, route: routeTwo }),
      true,
      'Omitted-logicalStep Chain B fresh receipt with retryOf:2 + rootOrdinal:2 must continue Chain B',
    )
    assert.equal(nb2.retryEvents[0].data.retry, 2)
    assert.equal(nb2.retryEvents[0].data.retryId, nb1.retryEvents[0].data.retryId)
    assert.equal(await llm.shouldRetryTransport(nb3, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)
    assert.equal(await llm.shouldRetryTransport(na3, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)

    // (c) Same-object Chain A consuming 2 retries at ordinal:2 vs fresh Chain B consuming 1 retry at ordinal:2
    const sameA = { purpose: 'reviewer', logicalStep: 2, ordinal: 2, requestHash: 'r4_same_a', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const freshB1 = { purpose: 'reviewer', logicalStep: 2, ordinal: 2, requestHash: 'r4_same_a', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const freshB2 = { purpose: 'reviewer', logicalStep: 2, ordinal: 3, retryOf: 2, attempt: 2, requestHash: 'r4_same_a', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const freshB3 = { purpose: 'reviewer', logicalStep: 2, ordinal: 4, retryOf: 3, requestHash: 'r4_same_a', endpoint: sseServer.endpoint, transportFailure: baseFail }

    assert.equal(await llm.shouldRetryTransport(sameA, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(await llm.shouldRetryTransport(sameA, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(sameA.retryEvents[2].data.retry, 2)
    assert.equal(await llm.shouldRetryTransport(freshB1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)

    assert.equal(await llm.shouldRetryTransport(freshB2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(freshB2.retryEvents[0].data.retry, 2)
    assert.equal(freshB2.retryEvents[0].data.retryId, freshB1.retryEvents[0].data.retryId)
    assert.equal(await llm.shouldRetryTransport(sameA, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)
    assert.equal(await llm.shouldRetryTransport(freshB3, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)

    // (d) No retry-budget bypass when BOTH siblings are ALREADY exhausted (maxRetries = 1)
    const ex1 = { purpose: 'reviewer', logicalStep: 3, sequence: 1, requestHash: 'r4_both_ex', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const ex2 = { purpose: 'reviewer', logicalStep: 3, sequence: 1, requestHash: 'r4_both_ex', endpoint: sseServer.endpoint, transportFailure: baseFail }
    assert.equal(await llm.shouldRetryTransport(ex1, transportErr(), { signal: sharedAc.signal, route: routeOne }), true)
    assert.equal(await llm.shouldRetryTransport(ex2, transportErr(), { signal: sharedAc.signal, route: routeOne }), true)

    const ex1Follow = { purpose: 'reviewer', logicalStep: 3, sequence: 2, retryOf: 1, requestHash: 'r4_both_ex', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const ex2Follow = { purpose: 'reviewer', logicalStep: 3, sequence: 2, retryOf: 1, requestHash: 'r4_both_ex', endpoint: sseServer.endpoint, transportFailure: baseFail }
    assert.equal(
      await llm.shouldRetryTransport(ex1Follow, transportErr(), { signal: sharedAc.signal, route: routeOne }),
      false,
      'Exhausted sibling 1 follow-up must NOT bypass maxRetries=1',
    )
    assert.equal(
      await llm.shouldRetryTransport(ex2Follow, transportErr(), { signal: sharedAc.signal, route: routeOne }),
      false,
      'Exhausted sibling 2 follow-up must NOT bypass maxRetries=1',
    )

    // (e) Terminal complete() on Chain A with explicit lineage retires ONLY Chain A, preserving fresher Chain B
    const ca1 = { purpose: 'reviewer', logicalStep: 4, sequence: 1, requestHash: 'r4_retire_pref', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const ca2 = { purpose: 'reviewer', logicalStep: 4, sequence: 2, retryOf: 1, requestHash: 'r4_retire_pref', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const cb1 = { purpose: 'reviewer', logicalStep: 4, sequence: 2, requestHash: 'r4_retire_pref', endpoint: sseServer.endpoint, transportFailure: baseFail }
    assert.equal(await llm.shouldRetryTransport(ca1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(await llm.shouldRetryTransport(ca2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(await llm.shouldRetryTransport(cb1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)

    const ca3Ok = {
      purpose: 'reviewer',
      logicalStep: 4,
      sequence: 3,
      retryOf: 2,
      retryId: ca2.retryEvents[0].data.retryId,
      requestHash: 'r4_retire_pref',
      endpoint: sseServer.endpoint,
    }
    const doneA = await llm.complete(
      { model: 'mock-model', messages: [{ role: 'user', content: 'ok' }], stream: true },
      { signal: sharedAc.signal, request: ca3Ok, purpose: 'reviewer', route: routeTwo },
    )
    assert.equal(doneA.text, 'r4-recovered')

    const cb2 = { purpose: 'reviewer', logicalStep: 4, sequence: 3, retryOf: 2, requestHash: 'r4_retire_pref', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const cb3 = { purpose: 'reviewer', logicalStep: 4, sequence: 4, retryOf: 3, requestHash: 'r4_retire_pref', endpoint: sseServer.endpoint, transportFailure: baseFail }
    assert.equal(await llm.shouldRetryTransport(cb2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(cb2.retryEvents[0].data.retry, 2)
    assert.equal(cb2.retryEvents[0].data.retryId, cb1.retryEvents[0].data.retryId)
    assert.equal(await llm.shouldRetryTransport(cb3, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)

    // (f) Discriminating request metadata fields (e.g., role, scopeId) isolate chains unconditionally even if A3 arrives before B2
    const da1 = { purpose: 'compaction', role: 'reviewer', logicalStep: 5, sequence: 1, requestHash: 'r4_meta', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const da2 = { purpose: 'compaction', role: 'reviewer', logicalStep: 5, sequence: 2, retryOf: 1, requestHash: 'r4_meta', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const db1 = { purpose: 'compaction', role: 'supervisor', logicalStep: 5, sequence: 2, requestHash: 'r4_meta', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const da3 = { purpose: 'compaction', role: 'reviewer', logicalStep: 5, sequence: 3, retryOf: 2, requestHash: 'r4_meta', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const db2 = { purpose: 'compaction', role: 'supervisor', logicalStep: 5, sequence: 3, retryOf: 2, requestHash: 'r4_meta', endpoint: sseServer.endpoint, transportFailure: baseFail }

    assert.equal(await llm.shouldRetryTransport(da1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(await llm.shouldRetryTransport(da2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(await llm.shouldRetryTransport(db1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
    assert.equal(await llm.shouldRetryTransport(da3, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false, 'reviewer A3 must fail before supervisor B2 runs')
    assert.equal(await llm.shouldRetryTransport(db2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true, 'supervisor B2 must still get retry #2')
    assert.equal(db2.retryEvents[0].data.retry, 2)
    assert.equal(db2.retryEvents[0].data.retryId, db1.retryEvents[0].data.retryId)
  } finally {
    await sseServer.close()
    await ctx.dispose?.()
    ws.cleanup()
  }
})

// ============================================================================
// 2. [R4 P2 #17] >64 concurrent active requests never evict or reset retry limits
// ============================================================================

test('R4 P2 #17: inserting >64 active retry receipts never evicts active requests or resets retry budgets (same-object, rebound-signal, and fresh retryOf)', async () => {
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
  const ws = createTempWorkspace('astra-r4-retry-cache-eviction-')
  const sseServer = await startMockSseServer(() => ({
    id: 'chatcmpl_r4_cache_ok',
    text: 'cache-ok',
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
    const routeOne = { provider: 'provOne', sourceSessionId: 'sess_r4_17', endpoint: sseServer.endpoint }
    const routeTwo = { provider: 'provTwo', sourceSessionId: 'sess_r4_17', endpoint: sseServer.endpoint }
    const sharedAc = new AbortController()

    // (a) Exact R4 #17 reproducer: maxRetries = 1; receipt 1 receives retry 1;
    //     80 other active receipts receive retry 1; re-passing exact same receipt 1 MUST return false!
    const receipt1 = {
      purpose: 'reviewer',
      logicalStep: 1,
      sequence: 1,
      requestHash: 'hash_r1',
      endpoint: sseServer.endpoint,
      transportFailure: baseFail,
    }
    assert.equal(await llm.shouldRetryTransport(receipt1, transportErr(), { signal: sharedAc.signal, route: routeOne }), true)
    assert.equal(receipt1.retryEvents?.length, 2)
    assert.equal(receipt1.retryEvents[0].data.retry, 1)

    const others = []
    for (let i = 2; i <= 81; i++) {
      const rec = {
        purpose: 'reviewer',
        logicalStep: i,
        sequence: 1,
        requestHash: `hash_r${i}`,
        endpoint: sseServer.endpoint,
        transportFailure: baseFail,
      }
      others.push(rec)
      assert.equal(await llm.shouldRetryTransport(rec, transportErr(), { signal: sharedAc.signal, route: routeOne }), true)
    }

    // Re-passing the EXACT same receipt1 object MUST still observe its exhausted maxRetries = 1!
    assert.equal(
      await llm.shouldRetryTransport(receipt1, transportErr(), { signal: sharedAc.signal, route: routeOne }),
      false,
      'receipt1 must NOT be evicted or allowed to receive retry 1 again after 80 other active receipts',
    )
    assert.equal(receipt1.retryEvents.length, 2, 'receipt1 must not append a duplicate retry event after exhaustion')

    // Re-passing receipt1 with a rebound signal on a multi-retry chain AFTER >64 other active receipts
    const multiReceipt = {
      purpose: 'task',
      taskOrdinal: 1,
      ordinal: 1,
      requestHash: 'hash_multi_1',
      endpoint: sseServer.endpoint,
      transportFailure: baseFail,
    }
    const sigFirst = new AbortController()
    const sigRebound = new AbortController()
    assert.equal(await llm.shouldRetryTransport(multiReceipt, transportErr(), { signal: sigFirst.signal, route: routeTwo }), true)
    assert.equal(multiReceipt.retryEvents[0].data.retry, 1)
    const originalRetryId = multiReceipt.retryEvents[0].data.retryId

    const extraControllers = []
    const extraReceipts = []
    for (let i = 0; i < 70; i++) {
      const ac = new AbortController()
      const r = {
        purpose: 'task',
        taskOrdinal: 100 + i,
        ordinal: 1,
        requestHash: `hash_extra_${i}`,
        endpoint: sseServer.endpoint,
        transportFailure: baseFail,
      }
      extraControllers.push(ac)
      extraReceipts.push(r)
      assert.equal(await llm.shouldRetryTransport(r, transportErr(), { signal: ac.signal, route: routeOne }), true)
    }

    assert.equal(await llm.shouldRetryTransport(multiReceipt, transportErr(), { signal: sigRebound.signal, route: routeTwo }), true)
    assert.equal(multiReceipt.retryEvents.length, 4)
    assert.equal(multiReceipt.retryEvents[2].data.retry, 2, 'multiReceipt must continue at retry 2, NOT reset to retry 1')
    assert.equal(multiReceipt.retryEvents[2].data.retryId, originalRetryId)
    assert.equal(await llm.shouldRetryTransport(multiReceipt, transportErr(), { signal: sigRebound.signal, route: routeTwo }), false)

    // (b) Fresh retryOf receipt AFTER >64 other active receipts MUST still hit its non-evicted session!
    const freshStart = {
      purpose: 'supervisor',
      logicalStep: 500,
      sequence: 1,
      requestHash: 'hash_fresh_chain',
      endpoint: sseServer.endpoint,
      transportFailure: baseFail,
    }
    assert.equal(await llm.shouldRetryTransport(freshStart, transportErr(), { signal: sharedAc.signal, route: routeOne }), true)

    const moreActive = []
    for (let i = 0; i < 70; i++) {
      const r = {
        purpose: 'supervisor',
        logicalStep: 600 + i,
        sequence: 1,
        requestHash: `hash_more_${i}`,
        endpoint: sseServer.endpoint,
        transportFailure: baseFail,
      }
      moreActive.push(r)
      assert.equal(await llm.shouldRetryTransport(r, transportErr(), { signal: sharedAc.signal, route: routeOne }), true)
    }

    const freshFollowUp = {
      purpose: 'supervisor',
      logicalStep: 500,
      sequence: 2,
      retryOf: 1,
      requestHash: 'hash_fresh_chain',
      endpoint: sseServer.endpoint,
      transportFailure: baseFail,
    }
    assert.equal(
      await llm.shouldRetryTransport(freshFollowUp, transportErr(), { signal: sharedAc.signal, route: routeOne }),
      false,
      'Fresh retryOf follow-up must still observe exhausted maxRetries=1 after 70 concurrent active receipts',
    )

    // (c) Verify completion retires ONLY the completed active receipt while sibling remains exhausted,
    //     and aborting extra controllers cleans up their sessions cleanly.
    await llm.complete(
      { model: 'mock-model', messages: [{ role: 'user', content: 'hi' }], stream: true },
      { signal: sharedAc.signal, request: others[0], purpose: 'reviewer', route: routeOne },
    )
    assert.equal(
      await llm.shouldRetryTransport(others[1], transportErr(), { signal: sharedAc.signal, route: routeOne }),
      false,
      'Uncompleted active sibling must retain its exhausted retry budget',
    )

    for (const ac of extraControllers) ac.abort(new Error('DONE'))
    assert.equal(
      await llm.shouldRetryTransport(extraReceipts[0], transportErr(), { signal: extraControllers[0].signal, route: routeOne }),
      false,
    )
  } finally {
    await sseServer.close()
    await ctx.dispose?.()
    ws.cleanup()
  }
})

// ============================================================================
// 3. [R4 P2 #20] createExecutionScope() cleans up listeners & runtime when hook registration fails
// ============================================================================

async function createScopeSetupHost(prefix) {
  const ws = createTempWorkspace(prefix)
  const dshHome = path.join(ws.base, 'dsh-home')
  const agentsHome = path.join(ws.base, 'agents-home')
  fs.mkdirSync(dshHome, { recursive: true })
  fs.mkdirSync(agentsHome, { recursive: true })
  fs.writeFileSync(path.join(ws.projectRoot, 'AGENTS.md'), '# R4 scope setup cleanup test\n', 'utf8')

  const host = await createDirectHost({
    storageFormat: 'files',
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    provider: 'mock-provider',
    model: 'mock-model',
    transport: 'direct',
    systemPrompt: 'R4 scope setup failure cleanup test.',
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
  return { ws, host }
}

test('R4 P2 #20: createExecutionScope() removes all registered listeners/guards and closes prepared execution when hook registration fails', async () => {
  const { ws, host } = await createScopeSetupHost('astra-r4-scope-hook-fail-')
  let ownerHandle = null
  try {
    const { ctx, runner } = host
    const rawSubprocess = ctx.get('subprocess')?.[symbols.original] ?? ctx.get('subprocess')
    const origSpawn = rawSubprocess.spawn
    const toolsService = ctx.get('tools')
    const rawEvents = ctx.events?.[symbols.original] ?? ctx.events

    ownerHandle = await ctx.agents.create({
      sessionId: 'r4_owner_agent',
      meta: { cwd: ws.projectRoot },
      agentOptions: { provider: 'mock-provider', model: 'mock-model' },
    })
    const sourceAgent = ownerHandle.agent

    const hookCount = event => ctx.events._hooks[event]?.length ?? 0
    const takeBaseline = () => ({
      sessionEvent: hookCount('session/event'),
      llmStream: hookCount('llm/stream'),
      toolsExecute: hookCount('tools/execute'),
      toolsChange: hookCount('tools/change'),
      registrySize: ctx.registry.size,
    })

    const assertZeroLeaks = (baseline, sessionId, activeGuards, label) => {
      assert.equal(ctx.agents.get(sessionId), undefined, `${label}: execution agent handle must be closed`)
      assert.equal(rawSubprocess.spawn, origSpawn, `${label}: privacy guard must restore subprocess.spawn`)
      assert.equal(hookCount('session/event'), baseline.sessionEvent, `${label}: ownerWatch session/event listener must be disposed`)
      assert.equal(hookCount('llm/stream'), baseline.llmStream, `${label}: all llm/stream listeners must be disposed`)
      assert.equal(hookCount('tools/execute'), baseline.toolsExecute, `${label}: tools/execute listener must be disposed`)
      assert.equal(hookCount('tools/change'), baseline.toolsChange, `${label}: tools/change listener must be disposed`)
      assert.equal(ctx.registry.size, baseline.registrySize, `${label}: capabilityScope & tool plugins must be disposed`)
      assert.equal(activeGuards(), 0, `${label}: toolsService.guard disposer must have run`)
    }

    // Track toolsService.guard registrations/disposals
    const origGuard = toolsService.guard.bind(toolsService)
    let activeToolGuards = 0
    let guardShouldThrow = false
    toolsService.guard = (...args) => {
      if (guardShouldThrow) {
        throw Object.assign(new Error('INJECTED_TOOLS_GUARD_FAILURE'), { code: 'INJECTED_TOOLS_GUARD_FAILURE' })
      }
      const stop = origGuard(...args)
      activeToolGuards++
      let released = false
      return () => {
        if (!released) {
          released = true
          activeToolGuards--
        }
        return stop?.()
      }
    }

    // Intercept Cordis events.on while preserving each child context's `this.ctx` fiber binding!
    // prepareDirectRuntime registers its own llm/stream modelGuard FIRST (before tools/execute),
    // and tools-adapter registers tools/execute, then llm/stream, then tools/change AFTER prepareDirectRuntime resolves.
    const origEventsOn = rawEvents.on
    let failEventAfterToolsExecute = null
    let sawToolsExecute = false
    rawEvents.on = function (event, listener, ...rest) {
      if (event === 'tools/execute') {
        sawToolsExecute = true
      } else if (sawToolsExecute && failEventAfterToolsExecute === event) {
        throw Object.assign(new Error(`INJECTED_${event}_HOOK_FAILURE`), { code: `INJECTED_${event}_HOOK_FAILURE` })
      }
      return origEventsOn.call(this, event, listener, ...rest)
    }

    const makeSpec = sessionId => ({
      config: runner.config,
      sessionId,
      sourceAgent,
      assembly: {
        task: { id: `task_${sessionId}`, key: sessionId, instruction: 'Verify scope setup error cleanup.' },
        contextVersion: 1,
        inheritedReports: [],
        tools: ['read', 'glob'],
      },
      allowedTools: ['read', 'glob'],
      control: new AbortController(),
    })

    try {
      // Case A: Exact R4 #20 reproducer — ctx.on('llm/stream', ...) throws AFTER prepareDirectRuntime,
      //         toolsService.guard, and ctx.on('tools/execute', ...) already succeeded!
      {
        const baseline = takeBaseline()
        sawToolsExecute = false
        failEventAfterToolsExecute = 'llm/stream'

        await assert.rejects(
          () => runner.host.tools.createExecutionScope(makeSpec('r4_fail_llm_stream')),
          err => err.code === 'INJECTED_llm/stream_HOOK_FAILURE',
        )
        assert.equal(sawToolsExecute, true, 'tools/execute must have registered before llm/stream threw')
        assertZeroLeaks(baseline, 'r4_fail_llm_stream', () => activeToolGuards, 'Case A (llm/stream throw)')
      }

      // Case B: ctx.on('tools/change', ...) throws AFTER guard + tools/execute + llm/stream all succeeded
      {
        const baseline = takeBaseline()
        sawToolsExecute = false
        failEventAfterToolsExecute = 'tools/change'

        await assert.rejects(
          () => runner.host.tools.createExecutionScope(makeSpec('r4_fail_tools_change')),
          err => err.code === 'INJECTED_tools/change_HOOK_FAILURE',
        )
        assert.equal(sawToolsExecute, true)
        assertZeroLeaks(baseline, 'r4_fail_tools_change', () => activeToolGuards, 'Case B (tools/change throw)')
      }

      // Case C: toolsService.guard() throws AFTER prepareDirectRuntime succeeded
      {
        const baseline = takeBaseline()
        sawToolsExecute = false
        failEventAfterToolsExecute = null
        guardShouldThrow = true

        await assert.rejects(
          () => runner.host.tools.createExecutionScope(makeSpec('r4_fail_guard')),
          err => err.code === 'INJECTED_TOOLS_GUARD_FAILURE',
        )
        guardShouldThrow = false
        assertZeroLeaks(baseline, 'r4_fail_guard', () => activeToolGuards, 'Case C (tools.guard throw)')
      }

      // Case D: Secondary failures during cleanup (a throwing listener disposer AND a rejecting execution.close())
      //         MUST NOT mask the primary llm/stream hook error, while still releasing ALL listeners and runtime resources!
      {
        const baseline = takeBaseline()
        const agentsService = ctx.get('agents')
        const origAgentsCreate = agentsService.create.bind(agentsService)
        let closeErrorInjected = false
        agentsService.create = async (...args) => {
          const handle = await origAgentsCreate(...args)
          const origDispose = handle.dispose.bind(handle)
          return {
            ...handle,
            async dispose(...disposeArgs) {
              await origDispose(...disposeArgs)
              closeErrorInjected = true
              throw Object.assign(new Error('SECONDARY_EXECUTION_CLOSE_ERROR'), { code: 'SECONDARY_EXECUTION_CLOSE_ERROR' })
            },
          }
        }
        try {
          sawToolsExecute = false
          failEventAfterToolsExecute = 'llm/stream'

          await assert.rejects(
            () => runner.host.tools.createExecutionScope(makeSpec('r4_fail_secondary_close')),
            err => err.code === 'INJECTED_llm/stream_HOOK_FAILURE',
            'Secondary execution.close() error must NOT mask primary llm/stream hook failure',
          )
          assert.equal(sawToolsExecute, true)
          assert.equal(closeErrorInjected, true, 'execution.close() must have been invoked and its secondary rejection caught')
          assertZeroLeaks(baseline, 'r4_fail_secondary_close', () => activeToolGuards, 'Case D (secondary close error)')
        } finally {
          agentsService.create = origAgentsCreate
        }
      }
    } finally {
      rawEvents.on = origEventsOn
      toolsService.guard = origGuard
    }
  } finally {
    await ownerHandle?.dispose?.()
    await host?.close?.()
    ws.cleanup()
  }
})
