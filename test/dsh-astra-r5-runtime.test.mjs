// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { Context } from '@deepseek-ai/cordis'
import Llm, { LlmError } from '@deepseek-ai/dsh-llm'
import { SessionsPlugin as Sessions } from '../compat/dsh-shims.mjs'
import Projections from '@deepseek-ai/dsh-session-projection'
import * as LlmRetry from '@deepseek-ai/dsh-llm-retry'
import { createDshLlmAdapter } from '../adapter/llm-adapter.mjs'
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

function fastPolicy(maxRetries = 2) {
  return {
    mode: 'normal',
    maxRetries,
    retryableCodes: ['TRANSPORT'],
    initialDelayMs: 1,
    maxDelayMs: 5,
    jitterRatio: 0,
  }
}

// ============================================================================
// 1. [R5 P2 #15] Exhausted retry chain MUST NOT spend its sibling's retry budget
// ============================================================================

test('R5 P2 #15: exhausted retry chain delivering fresh retryOf:2 receipt first fails closed without spending sibling retryId, while explicit lineage resolves each owner accurately', async () => {
  const ctx = await createRetryCordisContext({
    provOne: fastPolicy(1),
    provTwo: fastPolicy(2),
  })
  const ws = createTempWorkspace('astra-r5-retry-lineage-15-')
  const sseServer = await startMockSseServer(() => ({
    id: 'chatcmpl_r5_15_ok',
    text: 'r5-15-recovered',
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
      sourceSessionId: 'parent_session_r5_15',
      endpoint: sseServer.endpoint,
    }
    const sharedAc = new AbortController()

    // (a) Exact R5 P2 #15 reproducer:
    //     Shared signal, omitted persist, maxRetries = 2.
    //     Chain A consumes 2 retries (seq 1 -> 2, lastOrdinal === 2, exhausted).
    //     Chain B consumes 1 retry (seq 2, lastOrdinal === 2, 1 remaining).
    //     Deliver A's ambiguous fresh retryOf:2 receipt FIRST -> MUST return false,
    //     MUST NOT spend B's retryId, and MUST leave B's budget intact!
    {
      const a1 = { purpose: 'reviewer', logicalStep: 1, sequence: 1, requestHash: 'r5_15_a', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const a2 = { purpose: 'reviewer', logicalStep: 1, sequence: 2, retryOf: 1, requestHash: 'r5_15_a', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const b1 = { purpose: 'reviewer', logicalStep: 1, sequence: 2, requestHash: 'r5_15_a', endpoint: sseServer.endpoint, transportFailure: baseFail }

      assert.equal(await llm.shouldRetryTransport(a1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(a2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(a2.retryEvents[0].data.retry, 2)
      const idA = a1.retryEvents[0].data.retryId
      assert.equal(a2.retryEvents[0].data.retryId, idA)

      assert.equal(await llm.shouldRetryTransport(b1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(b1.retryEvents[0].data.retry, 1)
      const idB = b1.retryEvents[0].data.retryId
      assert.notEqual(idB, idA)

      // Deliver exhausted A's ambiguous fresh retryOf:2 receipt FIRST!
      const a3Ambiguous = { purpose: 'reviewer', logicalStep: 1, sequence: 3, retryOf: 2, requestHash: 'r5_15_a', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(a3Ambiguous, transportErr(), { signal: sharedAc.signal, route: routeTwo }),
        false,
        'Exhausted Chain A fresh retryOf:2 receipt lacking lineage MUST fail closed and MUST NOT spend Chain B budget',
      )
      assert.equal(a3Ambiguous.retryEvents, undefined, 'Failed-closed ambiguous receipt must not receive any retryId or retryEvents')

      // Repeated ambiguous receipts also fail closed without mutating Chain B
      const a3AmbiguousAgain = { purpose: 'reviewer', logicalStep: 1, sequence: 3, retryOf: 2, requestHash: 'r5_15_a', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(a3AmbiguousAgain, transportErr(), { signal: sharedAc.signal, route: routeTwo }),
        false,
      )
      assert.equal(a3AmbiguousAgain.retryEvents, undefined)

      // Forged/unknown retryId or contradictory rootOrdinal/attempt hints on ambiguous retryOf:2
      // also fail closed without minting a fresh chain or touching Chain B
      const forged = { purpose: 'reviewer', logicalStep: 1, sequence: 3, retryOf: 2, retryId: 'forged-unknown-retry-id', requestHash: 'r5_15_a', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(forged, transportErr(), { signal: sharedAc.signal, route: routeTwo }),
        false,
        'Unknown retryId on retryOf:2 conflicting with active chains must fail closed',
      )
      assert.equal(forged.retryEvents, undefined)

      const bogusRoot = { purpose: 'reviewer', logicalStep: 1, sequence: 3, retryOf: 2, rootOrdinal: 999, retryCount: 1, requestHash: 'r5_15_a', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(bogusRoot, transportErr(), { signal: sharedAc.signal, route: routeTwo }),
        false,
        'Contradictory rootOrdinal hint on ambiguous retryOf:2 must fail closed without creating a fresh chain or selecting B',
      )
      assert.equal(bogusRoot.retryEvents, undefined)

      // Now Chain B's own follow-up with explicit retryId receives its preserved retry #2 under idB!
      const b2 = { purpose: 'reviewer', logicalStep: 1, sequence: 3, retryOf: 2, retryId: idB, requestHash: 'r5_15_a', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(b2, transportErr(), { signal: sharedAc.signal, route: routeTwo }),
        true,
        'Chain B must retain its remaining retry after exhausted A failed closed',
      )
      assert.equal(b2.retryEvents[0].data.retry, 2)
      assert.equal(b2.retryEvents[0].data.retryId, idB)

      // Chain B exhausts on attempt 3, and Chain A with explicit idA is still denied!
      const b3 = { purpose: 'reviewer', logicalStep: 1, sequence: 4, retryOf: 3, retryId: idB, requestHash: 'r5_15_a', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const a3Explicit = { purpose: 'reviewer', logicalStep: 1, sequence: 3, retryOf: 2, retryId: idA, requestHash: 'r5_15_a', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(b3, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)
      assert.equal(await llm.shouldRetryTransport(a3Explicit, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)
    }

    // (b) Every explicit disambiguation channel (parent object ref, rootOrdinal with logicalStep,
    //     attempt, retryCount) rejects exhausted A first and preserves B second!
    {
      // (b1) Parent object reference in retryOf
      const pa1 = { purpose: 'reviewer', logicalStep: 2, sequence: 1, requestHash: 'r5_15_objref', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const pa2 = { purpose: 'reviewer', logicalStep: 2, sequence: 2, retryOf: pa1, requestHash: 'r5_15_objref', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const pb1 = { purpose: 'reviewer', logicalStep: 2, sequence: 2, requestHash: 'r5_15_objref', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(pa1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(pa2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(pb1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)

      const pa3 = { purpose: 'reviewer', logicalStep: 2, sequence: 3, retryOf: pa2, requestHash: 'r5_15_objref', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const pb2 = { purpose: 'reviewer', logicalStep: 2, sequence: 3, retryOf: pb1, requestHash: 'r5_15_objref', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(pa3, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)
      assert.equal(await llm.shouldRetryTransport(pb2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(pb2.retryEvents[0].data.retry, 2)
      assert.equal(pb2.retryEvents[0].data.retryId, pb1.retryEvents[0].data.retryId)

      // (b2) rootOrdinal disambiguation even when logicalStep !== null
      const ra1 = { purpose: 'reviewer', logicalStep: 3, sequence: 1, requestHash: 'r5_15_root', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const ra2 = { purpose: 'reviewer', logicalStep: 3, sequence: 2, retryOf: 1, requestHash: 'r5_15_root', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const rb1 = { purpose: 'reviewer', logicalStep: 3, sequence: 2, requestHash: 'r5_15_root', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(ra1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(ra2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(rb1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)

      const ra3 = { purpose: 'reviewer', logicalStep: 3, sequence: 3, retryOf: 2, rootOrdinal: 1, requestHash: 'r5_15_root', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const rb2 = { purpose: 'reviewer', logicalStep: 3, sequence: 3, retryOf: 2, rootOrdinal: 2, requestHash: 'r5_15_root', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(ra3, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)
      assert.equal(await llm.shouldRetryTransport(rb2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(rb2.retryEvents[0].data.retry, 2)
      assert.equal(rb2.retryEvents[0].data.retryId, rb1.retryEvents[0].data.retryId)

      // (b3) attempt / retryCount hints: A (attempt:3 / retryCount:2) arrives before B (attempt:2 / retryCount:1)
      const ta1 = { purpose: 'reviewer', logicalStep: 4, sequence: 1, requestHash: 'r5_15_attempt', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const ta2 = { purpose: 'reviewer', logicalStep: 4, sequence: 2, retryOf: 1, requestHash: 'r5_15_attempt', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const tb1 = { purpose: 'reviewer', logicalStep: 4, sequence: 2, requestHash: 'r5_15_attempt', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(ta1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(ta2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(tb1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)

      const ta3 = { purpose: 'reviewer', logicalStep: 4, sequence: 3, retryOf: 2, attempt: 3, requestHash: 'r5_15_attempt', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const tb2 = { purpose: 'reviewer', logicalStep: 4, sequence: 3, retryOf: 2, retryCount: 1, requestHash: 'r5_15_attempt', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(ta3, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)
      assert.equal(await llm.shouldRetryTransport(tb2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(tb2.retryEvents[0].data.retry, 2)
      assert.equal(tb2.retryEvents[0].data.retryId, tb1.retryEvents[0].data.retryId)
    }

    // (c) Second-order attack via ambiguous complete():
    //     Chain A is exhausted (lastOrdinal===2) and Chain B has 1 remaining (lastOrdinal===2).
    //     An ambiguous complete({ sequence: 3, retryOf: 2 }) (representing B succeeding) MUST NOT
    //     heuristically retire exhausted Chain A — otherwise exhausted Chain A's subsequent retryOf:2
    //     would see only Chain B left and spend B's remaining retry!
    {
      const ca1 = { purpose: 'reviewer', logicalStep: 5, sequence: 1, requestHash: 'r5_15_complete', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const ca2 = { purpose: 'reviewer', logicalStep: 5, sequence: 2, retryOf: 1, requestHash: 'r5_15_complete', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const cb1 = { purpose: 'reviewer', logicalStep: 5, sequence: 2, requestHash: 'r5_15_complete', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(ca1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(ca2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(cb1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)

      const ambiguousOk = { purpose: 'reviewer', logicalStep: 5, sequence: 3, retryOf: 2, requestHash: 'r5_15_complete', endpoint: sseServer.endpoint }
      const done = await llm.complete(
        { model: 'mock-model', messages: [{ role: 'user', content: 'ok' }], stream: true },
        { signal: sharedAc.signal, request: ambiguousOk, purpose: 'reviewer', route: routeTwo },
      )
      assert.equal(done.text, 'r5-15-recovered')

      // Exhausted Chain A's fresh retryOf:2 MUST STILL fail closed (never hijack Chain B!)
      const ca3NoLineage = { purpose: 'reviewer', logicalStep: 5, sequence: 3, retryOf: 2, requestHash: 'r5_15_complete', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(ca3NoLineage, transportErr(), { signal: sharedAc.signal, route: routeTwo }),
        false,
        'Ambiguous complete() must not retire exhausted A and let A steal B budget',
      )
      const ca3WithIdA = { purpose: 'reviewer', logicalStep: 5, sequence: 3, retryOf: 2, retryId: ca1.retryEvents[0].data.retryId, requestHash: 'r5_15_complete', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(ca3WithIdA, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)
    }

    // (d) Two non-exhausted ambiguous siblings ALSO fail closed on lineage-free retryOf
    //     so neither can silently steal the other's retryId!
    {
      const x1 = { purpose: 'reviewer', logicalStep: 6, sequence: 1, requestHash: 'r5_15_both_live', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const y1 = { purpose: 'reviewer', logicalStep: 6, sequence: 1, requestHash: 'r5_15_both_live', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(x1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(y1, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      const idX = x1.retryEvents[0].data.retryId
      const idY = y1.retryEvents[0].data.retryId
      assert.notEqual(idX, idY)

      const ambigXY = { purpose: 'reviewer', logicalStep: 6, sequence: 2, retryOf: 1, requestHash: 'r5_15_both_live', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(ambigXY, transportErr(), { signal: sharedAc.signal, route: routeTwo }), false)
      assert.equal(ambigXY.retryEvents, undefined)

      // Both X and Y still have their own retry #2 when carrying explicit retryId
      const x2 = { purpose: 'reviewer', logicalStep: 6, sequence: 2, retryOf: 1, retryId: idX, requestHash: 'r5_15_both_live', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const y2 = { purpose: 'reviewer', logicalStep: 6, sequence: 2, retryOf: 1, retryId: idY, requestHash: 'r5_15_both_live', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(x2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(x2.retryEvents[0].data.retry, 2)
      assert.equal(x2.retryEvents[0].data.retryId, idX)
      assert.equal(await llm.shouldRetryTransport(y2, transportErr(), { signal: sharedAc.signal, route: routeTwo }), true)
      assert.equal(y2.retryEvents[0].data.retry, 2)
      assert.equal(y2.retryEvents[0].data.retryId, idY)
    }
  } finally {
    await sseServer.close()
    await ctx.dispose?.()
    ws.cleanup()
  }
})

// ============================================================================
// 2. [R5 P2 #16] Rebound AbortSignal MUST NOT reset an explicitly identified retry chain
// ============================================================================

test('R5 P2 #16: rebound AbortSignal continues and enforces budget on explicitly identified retry chains (retryId, persist+retryOf, omitted/changed persist, aborted prior signal, and map collision safety)', async () => {
  const ctx = await createRetryCordisContext({
    provOne: fastPolicy(1),
    provTwo: fastPolicy(2),
  })
  const ws = createTempWorkspace('astra-r5-retry-rebound-16-')
  const sseServer = await startMockSseServer(() => ({
    id: 'chatcmpl_r5_16_ok',
    text: 'r5-16-recovered',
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
    const routeOne = { provider: 'provOne', sourceSessionId: 'parent_session_r5_16', endpoint: sseServer.endpoint }
    const routeTwo = { provider: 'provTwo', sourceSessionId: 'parent_session_r5_16', endpoint: sseServer.endpoint }

    // (a) Exact R5 P2 #16 reproducer:
    //     maxRetries = 1; receipt 1 exhausts budget (retryId recorded, same persist, ac1.signal).
    //     Fresh receipt carrying exact same retryId, retryOf: 1, same persist, but a NEW AbortSignal (ac2)
    //     MUST return false and MUST NOT mint a brand-new retryId!
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const ac3 = new AbortController()
      const persistCalls = []
      const persistA = () => persistCalls.push('A')

      const r1 = { purpose: 'reviewer', logicalStep: 1, sequence: 1, requestHash: 'r5_16_exact', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(r1, transportErr(), { signal: ac1.signal, persist: persistA, route: routeOne }), true)
      assert.equal(r1.retryEvents[0].data.retry, 1)
      const id1 = r1.retryEvents[0].data.retryId
      assert.equal(persistCalls.length, 2)

      const r2 = { purpose: 'reviewer', logicalStep: 1, sequence: 2, retryOf: 1, retryId: id1, requestHash: 'r5_16_exact', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(r2, transportErr(), { signal: ac2.signal, persist: persistA, route: routeOne }),
        false,
        'Rebound AbortSignal with same retryId, retryOf:1, and persist MUST respect exhausted maxRetries=1',
      )
      assert.equal(r2.retryEvents, undefined, 'Must not emit a new retry event under a brand-new retryId')
      assert.equal(persistCalls.length, 2)

      // Even a 3rd follow-up after entry deletion carrying the same exhausted retryId + another NEW signal MUST still return false!
      const r3 = { purpose: 'reviewer', logicalStep: 1, sequence: 3, retryOf: 2, retryId: id1, requestHash: 'r5_16_exact', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(r3, transportErr(), { signal: ac3.signal, persist: persistA, route: routeOne }),
        false,
        'Exhausted retryId tombstone must block subsequent replays even on a 3rd fresh AbortSignal',
      )
      assert.equal(r3.retryEvents, undefined)
    }

    // (b) maxRetries = 2: rebound AbortSignal continues the EXACT same retry chain (same retryId),
    //     cleanly detaches the old signal's abort listener and binds the new signal's abort listener!
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const ac3 = new AbortController()
      const persistCalls = []
      const persistB = () => persistCalls.push('B')

      const m1 = { purpose: 'reviewer', logicalStep: 2, sequence: 1, requestHash: 'r5_16_multi', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(m1, transportErr(), { signal: ac1.signal, persist: persistB, route: routeTwo }), true)
      assert.equal(m1.retryEvents[0].data.retry, 1)
      const idM = m1.retryEvents[0].data.retryId

      const m2 = { purpose: 'reviewer', logicalStep: 2, sequence: 2, retryOf: 1, retryId: idM, requestHash: 'r5_16_multi', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(m2, transportErr(), { signal: ac2.signal, persist: persistB, route: routeTwo }), true)
      assert.equal(m2.retryEvents[0].data.retry, 2, 'Rebound signal must advance to retry #2, not reset to #1')
      assert.equal(m2.retryEvents[0].data.retryId, idM, 'Rebound signal must preserve the exact retryId')

      // Aborting the OLD signal ac1 after rebinding to ac2 must NOT delete or reset the chain!
      ac1.abort(new Error('OLD_SIGNAL_CANCELLED'))

      const m3 = { purpose: 'reviewer', logicalStep: 2, sequence: 3, retryOf: 2, retryId: idM, requestHash: 'r5_16_multi', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(m3, transportErr(), { signal: ac3.signal, persist: persistB, route: routeTwo }),
        false,
        'Chain must remain exhausted at maxRetries=2 even after old ac1 aborted and signal rebound to ac3',
      )
      assert.equal(m3.retryEvents, undefined)

      // Conversely, aborting the NEW rebound signal on a live chain DOES suppress retry!
      const liveAc1 = new AbortController()
      const liveAc2 = new AbortController()
      const n1 = { purpose: 'reviewer', logicalStep: 21, sequence: 1, requestHash: 'r5_16_newabort', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(n1, transportErr(), { signal: liveAc1.signal, persist: persistB, route: routeTwo }), true)
      const idN = n1.retryEvents[0].data.retryId
      liveAc2.abort(new Error('NEW_SIGNAL_ABORTED'))
      const n2 = { purpose: 'reviewer', logicalStep: 21, sequence: 2, retryOf: 1, retryId: idN, requestHash: 'r5_16_newabort', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(n2, transportErr(), { signal: liveAc2.signal, persist: persistB, route: routeTwo }), false)
    }

    // (c) options.retryId, omitted persist, changed persistB, and logicalStep===null with rebound AbortSignal
    {
      // (c1) options.retryId + new signal
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const persistC1 = () => {}
      const c1 = { purpose: 'reviewer', logicalStep: 3, sequence: 1, requestHash: 'r5_16_opt_id', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(c1, transportErr(), { signal: ac1.signal, persist: persistC1, route: routeOne }), true)
      const c2 = { purpose: 'reviewer', logicalStep: 3, sequence: 2, retryOf: 1, requestHash: 'r5_16_opt_id', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(c2, transportErr(), {
          signal: ac2.signal,
          persist: persistC1,
          retryId: c1.retryEvents[0].data.retryId,
          route: routeOne,
        }),
        false,
        'options.retryId with rebound signal must observe exhausted maxRetries=1',
      )

      // (c2) omitted persist + retryId + new signal
      const acO1 = new AbortController()
      const acO2 = new AbortController()
      const o1 = { purpose: 'reviewer', logicalStep: 4, sequence: 1, requestHash: 'r5_16_omit_persist', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(o1, transportErr(), { signal: acO1.signal, route: routeOne }), true)
      const o2 = { purpose: 'reviewer', logicalStep: 4, sequence: 2, retryOf: 1, retryId: o1.retryEvents[0].data.retryId, requestHash: 'r5_16_omit_persist', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(o2, transportErr(), { signal: acO2.signal, route: routeOne }), false)

      // (c3) changed persistB + retryId + new signal on maxRetries=2 -> invokes ONLY persistB, preserves retryId
      const pLog = []
      const acP1 = new AbortController()
      const acP2 = new AbortController()
      const p1 = { purpose: 'reviewer', logicalStep: 5, sequence: 1, requestHash: 'r5_16_swap_persist', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(p1, transportErr(), { signal: acP1.signal, persist: () => pLog.push('P1'), route: routeTwo }), true)
      const idP = p1.retryEvents[0].data.retryId
      const p2 = { purpose: 'reviewer', logicalStep: 5, sequence: 2, retryOf: 1, retryId: idP, requestHash: 'r5_16_swap_persist', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(p2, transportErr(), { signal: acP2.signal, persist: () => pLog.push('P2'), route: routeTwo }), true)
      assert.equal(p2.retryEvents[0].data.retry, 2)
      assert.equal(p2.retryEvents[0].data.retryId, idP)
      assert.deepEqual(pLog, ['P1', 'P1', 'P2', 'P2'], 'Rebound attempt must invoke new persistB, never stale persistA')
      const p3 = { purpose: 'reviewer', logicalStep: 5, sequence: 3, retryOf: 2, retryId: idP, requestHash: 'r5_16_swap_persist', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(p3, transportErr(), { signal: new AbortController().signal, route: routeTwo }), false)

      // (c4) logicalStep omitted (null) + retryId + rebound signal
      const acN1 = new AbortController()
      const acN2 = new AbortController()
      const persistN = () => {}
      const ns1 = { purpose: 'supervisor', ordinal: 1, requestHash: 'r5_16_nostep', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(ns1, transportErr(), { signal: acN1.signal, persist: persistN, route: routeOne }), true)
      const ns2 = { purpose: 'supervisor', ordinal: 2, retryOf: 1, retryId: ns1.retryEvents[0].data.retryId, requestHash: 'r5_16_nostep', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(ns2, transportErr(), { signal: acN2.signal, persist: persistN, route: routeOne }), false)
    }

    // (d) Rebound AbortSignal with same persist + retryOf EVEN WITHOUT retryId!
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const persistD1 = () => {}
      const d1 = { purpose: 'reviewer', logicalStep: 6, sequence: 1, requestHash: 'r5_16_persist_only_1', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(d1, transportErr(), { signal: ac1.signal, persist: persistD1, route: routeOne }), true)
      const d2 = { purpose: 'reviewer', logicalStep: 6, sequence: 2, retryOf: 1, requestHash: 'r5_16_persist_only_1', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(d2, transportErr(), { signal: ac2.signal, persist: persistD1, route: routeOne }),
        false,
        'Same persist + retryOf:1 across a rebound AbortSignal must observe exhausted maxRetries=1 even without retryId',
      )

      // Same with maxRetries=2 -> continues at retry #2 under the original retryId!
      const acM1 = new AbortController()
      const acM2 = new AbortController()
      const acM3 = new AbortController()
      const persistD2 = () => {}
      const dm1 = { purpose: 'reviewer', logicalStep: 7, sequence: 1, requestHash: 'r5_16_persist_only_2', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(dm1, transportErr(), { signal: acM1.signal, persist: persistD2, route: routeTwo }), true)
      const idDM = dm1.retryEvents[0].data.retryId
      const dm2 = { purpose: 'reviewer', logicalStep: 7, sequence: 2, retryOf: 1, requestHash: 'r5_16_persist_only_2', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(dm2, transportErr(), { signal: acM2.signal, persist: persistD2, route: routeTwo }), true)
      assert.equal(dm2.retryEvents[0].data.retry, 2)
      assert.equal(dm2.retryEvents[0].data.retryId, idDM)
      const dm3 = { purpose: 'reviewer', logicalStep: 7, sequence: 3, retryOf: 2, requestHash: 'r5_16_persist_only_2', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(dm3, transportErr(), { signal: acM3.signal, persist: persistD2, route: routeTwo }), false)
    }

    // (e) Aborting ac1 on an ALREADY-exhausted chain BEFORE rebinding to ac2 MUST NOT reset retryId,
    //     and cloning a receipt with retryEvents onto a new signal MUST NOT reset maxRetries=1!
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const persistE = () => {}
      const e1 = { purpose: 'reviewer', logicalStep: 8, sequence: 1, requestHash: 'r5_16_abort_before_rebind', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(e1, transportErr(), { signal: ac1.signal, persist: persistE, route: routeOne }), true)
      const idE = e1.retryEvents[0].data.retryId

      // Attempt 1's per-attempt controller aborts after attempt 1 exhausted maxRetries=1
      ac1.abort(new Error('ATTEMPT_1_CLEANUP'))

      const e2 = { purpose: 'reviewer', logicalStep: 8, sequence: 2, retryOf: 1, retryId: idE, requestHash: 'r5_16_abort_before_rebind', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(e2, transportErr(), { signal: ac2.signal, persist: persistE, route: routeOne }),
        false,
        'Aborting old signal of an already-exhausted chain must NOT allow retryId reset on a new signal',
      )

      // Cloned receipt carrying prior retryEvents onto a brand-new AbortSignal also observes exhaustion!
      const eClone = structuredClone(e1)
      assert.equal(
        await llm.shouldRetryTransport(eClone, transportErr(), { signal: new AbortController().signal, persist: persistE, route: routeOne }),
        false,
        'Cloned receipt carrying retryEvents must not bypass exhausted retryId on a new signal',
      )
    }

    // (f) Rebinding Chain 1 onto a signal ALREADY held by Sibling 2 (sharing persist)
    //     MUST NOT overwrite or evict Sibling 2's retry session in retrySessions!
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const sharedPersist = () => {}

      const s1 = { purpose: 'reviewer', logicalStep: 9, sequence: 1, requestHash: 'r5_16_collision', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const s2 = { purpose: 'reviewer', logicalStep: 9, sequence: 1, requestHash: 'r5_16_collision', endpoint: sseServer.endpoint, transportFailure: baseFail }

      // Sibling 1 on provTwo (maxRetries=2) under ac1, Sibling 2 on provTwo under ac2
      assert.equal(await llm.shouldRetryTransport(s1, transportErr(), { signal: ac1.signal, persist: sharedPersist, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(s2, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }), true)
      const idS1 = s1.retryEvents[0].data.retryId
      const idS2 = s2.retryEvents[0].data.retryId
      assert.notEqual(idS1, idS2)

      // Exhaust Sibling 2 (retry #2 on ac2)
      const s2Attempt2 = { purpose: 'reviewer', logicalStep: 9, sequence: 2, retryOf: 1, retryId: idS2, requestHash: 'r5_16_collision', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(s2Attempt2, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }), true)
      assert.equal(s2Attempt2.retryEvents[0].data.retry, 2)

      // Now Sibling 1 rebinds onto ac2 (the EXACT signal + sharedPersist that Sibling 2 uses!)
      const s1Attempt2 = { purpose: 'reviewer', logicalStep: 9, sequence: 2, retryOf: 1, retryId: idS1, requestHash: 'r5_16_collision', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(s1Attempt2, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }), true)
      assert.equal(s1Attempt2.retryEvents[0].data.retry, 2)
      assert.equal(s1Attempt2.retryEvents[0].data.retryId, idS1)

      // Sibling 2 MUST STILL be tracked and exhausted (NOT overwritten by Sibling 1's re-key!)
      const s2Attempt3 = { purpose: 'reviewer', logicalStep: 9, sequence: 3, retryOf: 2, retryId: idS2, requestHash: 'r5_16_collision', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(s2Attempt3, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }),
        false,
        'Rebinding Sibling 1 onto Sibling 2 signal must NEVER overwrite/reset Sibling 2 exhausted session',
      )
      // And Sibling 1 MUST ALSO be exhausted!
      const s1Attempt3 = { purpose: 'reviewer', logicalStep: 9, sequence: 3, retryOf: 2, retryId: idS1, requestHash: 'r5_16_collision', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(s1Attempt3, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }), false)
    }

    // (f2) If exhausted Chain 1 rebinds onto ac2+sharedPersist while Chain 2 (at the same lastOrdinal===2)
    //      still has 1 retry remaining, a lineage-free retryOf:2 MUST fail closed (NOT short-circuit via key to Chain 2!)
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const sharedPersist = () => {}

      const k1 = { purpose: 'reviewer', logicalStep: 91, sequence: 1, requestHash: 'r5_16_rebind_ambig', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const k2 = { purpose: 'reviewer', logicalStep: 91, sequence: 2, requestHash: 'r5_16_rebind_ambig', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(k1, transportErr(), { signal: ac1.signal, persist: sharedPersist, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(k2, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }), true)
      const idK1 = k1.retryEvents[0].data.retryId
      const idK2 = k2.retryEvents[0].data.retryId

      // Chain 1 consumes retry #2 (exhausted, lastOrdinal === 2) while rebinding onto ac2!
      const k1Retry2 = { purpose: 'reviewer', logicalStep: 91, sequence: 2, retryOf: 1, retryId: idK1, requestHash: 'r5_16_rebind_ambig', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(k1Retry2, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }), true)
      assert.equal(k1Retry2.retryEvents[0].data.retry, 2)

      // Now BOTH Chain 1 (exhausted, lastOrdinal===2) and Chain 2 (1 left, lastOrdinal===2) live on (ac2, sharedPersist).
      // An ambiguous retryOf:2 lacking retryId MUST fail closed rather than spending Chain 2 via retrySessions.get(key)!
      const ambigK = { purpose: 'reviewer', logicalStep: 91, sequence: 3, retryOf: 2, requestHash: 'r5_16_rebind_ambig', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(
        await llm.shouldRetryTransport(ambigK, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }),
        false,
        'Ambiguous retryOf:2 after rebound-signal collision on sharedPersist must fail closed',
      )
      assert.equal(ambigK.retryEvents, undefined)

      // Chain 2 with explicit retryId STILL gets its preserved retry #2 under idK2!
      const k2Retry2 = { purpose: 'reviewer', logicalStep: 91, sequence: 3, retryOf: 2, retryId: idK2, requestHash: 'r5_16_rebind_ambig', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(k2Retry2, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }), true)
      assert.equal(k2Retry2.retryEvents[0].data.retry, 2)
      assert.equal(k2Retry2.retryEvents[0].data.retryId, idK2)
    }

    // (g) complete() with rebound AbortSignal + retryId retires the chain cleanly (without tombstoning)
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const persistG = () => {}
      const g1 = { purpose: 'reviewer', logicalStep: 10, sequence: 1, requestHash: 'r5_16_complete', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(g1, transportErr(), { signal: ac1.signal, persist: persistG, route: routeOne }), true)
      const idG = g1.retryEvents[0].data.retryId

      const g2Ok = { purpose: 'reviewer', logicalStep: 10, sequence: 2, retryOf: 1, retryId: idG, requestHash: 'r5_16_complete', endpoint: sseServer.endpoint }
      const done = await llm.complete(
        { model: 'mock-model', messages: [{ role: 'user', content: 'ok' }], stream: true },
        { signal: ac2.signal, request: g2Ok, purpose: 'reviewer', route: routeOne },
      )
      assert.equal(done.text, 'r5-16-recovered')

      // Subsequent brand-new request on the same logicalStep/persist gets fresh retry #1
      const gAfter = { purpose: 'reviewer', logicalStep: 10, sequence: 3, requestHash: 'r5_16_complete', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(gAfter, transportErr(), { signal: ac2.signal, persist: persistG, route: routeOne }), true)
      assert.equal(gAfter.retryEvents[0].data.retry, 1)
      assert.notEqual(gAfter.retryEvents[0].data.retryId, idG)
    }
  } finally {
    await sseServer.close()
    await ctx.dispose?.()
    ws.cleanup()
  }
})
