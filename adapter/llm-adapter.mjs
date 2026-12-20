// SPDX-License-Identifier: GPL-3.0-only
/**
 * DSH Host Protocol v1 LlmPort implementation.
 *
 * Wraps DSH's direct HTTP/wire/auth/SSE transport, reasoning route resolution,
 * transport retry plugin (Cordis 4.0 & 4.1 via dsh-shims.mjs), token metering,
 * connection validation, and legacy native-guarded isolated runner.
 */
import { estimateMessage as dshEstimateMessage, estimateToolsTokens as dshEstimateToolsTokens } from '@deepseek-ai/dsh-token-meter/estimate'
import { createUserMessage } from '@deepseek-ai/dsh-llm'
import { deepSeekImageTokens } from '@deepseek-ai/dsh-llm-deepseek'
import { digest } from 'unitflow-core/graph'
import { fail } from 'unitflow-core/engine/core.mjs'
import { deepFreeze } from 'unitflow-core/engine/execution/request-policy.mjs'
import { toolErrorBlock, toolErrorBlocked } from 'unitflow-core/engine/policies/tool-error-policy.mjs'
import { nativeRoleModel } from 'unitflow-core/engine/policies/role-models.mjs'
import {
  apiParameters,
  directProtocol,
  measureInput as dshMeasureInput,
  planningReasoningEffort,
  resolveReasoningPolicy,
} from '../api-protocol.mjs'
import {
  directEndpoint,
  directProtocolHeaders,
  prepareDirectRequest,
  serializeDirectRequest,
} from '../direct-wire.mjs'
import { directAuthHeaders } from '../direct-auth.mjs'
import {
  fetchDirectModel,
  isRetryableDirectHttpOrSseError,
  lookupProviderRetryPolicy,
  modelTransportRetry,
  readCompletion,
} from '../direct-http.mjs'
import { directConnection, validateConnection } from '../direct-connection.mjs'
import { imageRoute } from '../image-content.mjs'
import { adapterReady, bridge, composeHooks } from '../adapter-bridge.mjs'
import {
  appendPluginRecordCompat,
  createAgentCompat,
  currentAgentModel,
  installNativeExecutor,
  listToolsInScope,
  prepareLlmRequest,
  toolSchemasInScope,
} from '../compat/dsh-shims.mjs'

const validatedDirectConnection = directConnection.superRefine(validateConnection)

function resolveDshContextWindow(effectiveConfig) {
  const direct = effectiveConfig?.direct
  return direct?.compaction?.contextWindow
    ?? direct?.contextWindow
    ?? effectiveConfig?.contextWindow
    ?? (direct?.api === 'deepseek' ? 1048576 : null)
}

function toDshEstimateMessage(message) {
  if (!message || typeof message !== 'object') return { role: 'user', content: [] }
  if (Array.isArray(message.content)) return message
  const content = []
  if (typeof message.content === 'string' && message.content.length) {
    content.push({ type: 'text', text: message.content })
  }
  if (typeof message.reasoning_content === 'string' && message.reasoning_content.length) {
    content.push({ type: 'reasoning', text: message.reasoning_content })
  }
  for (const call of message.tool_calls ?? []) {
    if (call?.function?.name) {
      content.push({
        type: 'tool-call',
        name: call.function.name,
        arguments: call.function.arguments ?? '{}',
      })
    }
  }
  return { role: message.role ?? 'user', content }
}

function estimateImageTokens(ref) {
  if (!ref || typeof ref !== 'object') return 1024
  if (typeof ref.width === 'number' && typeof ref.height === 'number') {
    return deepSeekImageTokens(ref.width, ref.height)
  }
  return 1024
}

export function createDshLlmAdapter({
  ctx,
  config,
  getRoleModels,
  getInputMeter,
  getRevisionAccounting,
  getReconciliationVerifier,
  resolveAgent,
} = {}) {
  const retrySessions = new Map()
  const requestSessions = new WeakMap()
  const scopeIds = new WeakMap()
  const exhaustedRetryIds = new Set()
  const MAX_EXHAUSTED_RETRY_IDS = 1024
  const retiredRetryBudgets = new Map()
  const MAX_RETIRED_RETRY_BUDGETS = 1024
  const httpSseRetryAttempts = new Map()
  let nextScopeId = 1
  let nextRetryEntrySeq = 1

  const DEFAULT_HTTP_SSE_BACKOFF_MS = [1000, 2000, 4000, 8000, 15000]

  function sleepAbortable(ms, signal) {
    if (!Number.isFinite(ms) || ms <= 0) {
      if (signal?.aborted) return Promise.reject(signal.reason ?? new Error('Aborted'))
      return Promise.resolve()
    }
    return new Promise((resolve, reject) => {
      if (signal?.aborted) return reject(signal.reason ?? new Error('Aborted'))
      const onAbort = () => {
        clearTimeout(timer)
        reject(signal.reason ?? new Error('Aborted'))
      }
      const timer = setTimeout(() => {
        signal?.removeEventListener('abort', onAbort)
        resolve()
      }, ms)
      signal?.addEventListener('abort', onAbort, { once: true })
    })
  }

  function httpSseChainKey(request, options, provider) {
    const id = buildRetryIdentity(request, options, provider ?? 'direct')
    return `${id.ownerBaseKey}|step:${id.logicalStep ?? id.rootOrdinal ?? 'x'}`
  }

  function clearHttpSseChain(request, options, provider) {
    if (!request || typeof request !== 'object') return
    httpSseRetryAttempts.delete(httpSseChainKey(request, options, provider))
  }

  function nonEmptyString(value) {
    return typeof value === 'string' && value.length > 0 ? value : null
  }

  function extractRetryIdFromEvents(request) {
    if (!Array.isArray(request?.retryEvents)) return null
    for (let i = request.retryEvents.length - 1; i >= 0; i--) {
      const evt = request.retryEvents[i]
      if (evt?.type === 'llm/retry' || evt?.type === 'llm/retry-started') {
        const id = nonEmptyString(evt?.data?.retryId)
        if (id) return id
      }
    }
    return null
  }

  function extractExplicitRetryId(request, options = {}) {
    return nonEmptyString(request?.retryId)
      ?? nonEmptyString(options?.retryId)
      ?? extractRetryIdFromEvents(request)
  }

  function recordExhaustedRetryId(id) {
    if (typeof id !== 'string' || id.length === 0) return
    if (exhaustedRetryIds.has(id)) return
    exhaustedRetryIds.add(id)
    while (exhaustedRetryIds.size > MAX_EXHAUSTED_RETRY_IDS) {
      const oldest = exhaustedRetryIds.values().next().value
      exhaustedRetryIds.delete(oldest)
    }
  }

  function markEntryRetryIdsExhausted(entry) {
    if (!entry) return
    if (typeof entry.retryId === 'string' && entry.retryId.length > 0) {
      recordExhaustedRetryId(entry.retryId)
    }
    if (entry.retryIds) {
      for (const id of entry.retryIds) recordExhaustedRetryId(id)
    }
  }

  function recordRetiredRetryBudgetKey(budgetKey, budget) {
    if (typeof budgetKey !== 'string' || budgetKey.length === 0) return
    if (retiredRetryBudgets.has(budgetKey)) {
      retiredRetryBudgets.delete(budgetKey)
    }
    retiredRetryBudgets.set(budgetKey, budget)
    while (retiredRetryBudgets.size > MAX_RETIRED_RETRY_BUDGETS) {
      const oldest = retiredRetryBudgets.keys().next().value
      retiredRetryBudgets.delete(oldest)
    }
  }

  function hasActiveRetrySessionForEntry(entry, ids) {
    for (const candidate of retrySessions.values()) {
      if (candidate === entry || candidate.retired) continue
      if (entry.hasUniqueRequestOwner && candidate.hasUniqueRequestOwner && candidate.ownerBaseKey === entry.ownerBaseKey) {
        return true
      }
      for (const id of ids) {
        if (candidate.retryId === id || candidate.retryIds?.has(id)) {
          return true
        }
      }
    }
    return false
  }

  function saveRetiredRetryBudget(entry) {
    if (!entry) return
    if (entry.retryCount <= 0 && !entry.exhausted) return
    const ids = new Set()
    if (typeof entry.retryId === 'string' && entry.retryId.length > 0) ids.add(entry.retryId)
    if (entry.retryIds) {
      for (const id of entry.retryIds) {
        if (typeof id === 'string' && id.length > 0) ids.add(id)
      }
    }
    if (ids.size === 0 && !entry.hasUniqueRequestOwner) return
    if (hasActiveRetrySessionForEntry(entry, ids)) return
    const budget = {
      ownerBaseKey: entry.ownerBaseKey,
      provider: entry.provider,
      attempts: entry.retryCount,
      retryCount: entry.retryCount,
      maxRetries: entry.maxRetries,
      exhausted: Boolean(entry.exhausted),
      retryId: entry.retryId,
      retryIds: ids,
      lastOrdinal: entry.lastOrdinal,
      rootOrdinal: entry.rootOrdinal,
      hasUniqueRequestOwner: Boolean(entry.hasUniqueRequestOwner),
      hasExecutionOwner: Boolean(entry.hasExecutionOwner),
      retryFn: entry.retryFn,
    }
    const shouldStoreAt = budgetKey => {
      const existing = retiredRetryBudgets.get(budgetKey)
      if (!existing) return true
      if (existing.exhausted && !budget.exhausted) return false
      if (existing.retryCount > budget.retryCount && !budget.exhausted) return false
      return true
    }
    for (const id of ids) {
      const budgetKey = `retryId:${id}`
      if (shouldStoreAt(budgetKey)) recordRetiredRetryBudgetKey(budgetKey, budget)
    }
    if (entry.hasUniqueRequestOwner && entry.ownerBaseKey) {
      const budgetKey = `owner:${entry.ownerBaseKey}`
      if (shouldStoreAt(budgetKey)) recordRetiredRetryBudgetKey(budgetKey, budget)
    }
  }

  function clearRetiredRetryBudget({
    retryId = null,
    retryIds = null,
    ownerBaseKey = null,
    hasUniqueRequestOwner = false,
  } = {}) {
    const keys = new Set()
    if (typeof retryId === 'string' && retryId.length > 0) keys.add(`retryId:${retryId}`)
    if (retryIds) {
      for (const id of retryIds) {
        if (typeof id === 'string' && id.length > 0) keys.add(`retryId:${id}`)
      }
    }
    if (hasUniqueRequestOwner && ownerBaseKey) keys.add(`owner:${ownerBaseKey}`)
    for (const budgetKey of keys) {
      const existing = retiredRetryBudgets.get(budgetKey)
      retiredRetryBudgets.delete(budgetKey)
      if (!existing) continue
      if (typeof existing.retryId === 'string' && existing.retryId.length > 0) {
        retiredRetryBudgets.delete(`retryId:${existing.retryId}`)
      }
      if (existing.retryIds) {
        for (const id of existing.retryIds) {
          retiredRetryBudgets.delete(`retryId:${id}`)
        }
      }
      if (existing.hasUniqueRequestOwner && existing.ownerBaseKey) {
        retiredRetryBudgets.delete(`owner:${existing.ownerBaseKey}`)
      }
    }
  }

  function findRetiredRetryBudget(identity) {
    const { explicitRetryId, ownerBaseKey, provider, hasUniqueRequestOwner } = identity
    if (explicitRetryId) {
      const byId = retiredRetryBudgets.get(`retryId:${explicitRetryId}`)
      if (byId && (byId.ownerBaseKey === ownerBaseKey || byId.provider === provider)) {
        return byId
      }
    }
    if (hasUniqueRequestOwner && ownerBaseKey) {
      const byOwner = retiredRetryBudgets.get(`owner:${ownerBaseKey}`)
      if (byOwner && byOwner.ownerBaseKey === ownerBaseKey) {
        return byOwner
      }
    }
    return null
  }

  function stableScopeId(value) {
    if (!value || (typeof value !== 'object' && typeof value !== 'function')) return null
    let id = scopeIds.get(value)
    if (!id) {
      id = nextScopeId++
      scopeIds.set(value, id)
    }
    return id
  }

  function resolveRetryProvider(options = {}) {
    return options?.route?.provider
      ?? options?.route?.config?.provider
      ?? options?.config?.provider
      ?? config?.provider
      ?? null
  }

  function bindRequestObject(entry, request) {
    if (!entry || !request || typeof request !== 'object') return
    requestSessions.set(request, entry)
    const liveRefs = []
    let tracked = false
    for (const ref of entry.requestRefs) {
      const obj = ref.deref()
      if (obj === undefined) continue
      if (obj === request) tracked = true
      liveRefs.push(ref)
    }
    if (!tracked) liveRefs.push(new WeakRef(request))
    entry.requestRefs = liveRefs
  }

  function lookupCachedRequestSession(request, ownerBaseKey) {
    if (!request || typeof request !== 'object') return null
    const cached = requestSessions.get(request)
    if (!cached) return null
    if (cached.retired) {
      requestSessions.delete(request)
      return null
    }
    if (cached.ownerBaseKey !== ownerBaseKey) return null
    const sig = cached.signalRef?.deref()
    if (sig?.aborted) {
      deleteRetrySession(cached)
      return null
    }
    return cached
  }

  function deleteRetrySession(target, { completed = false } = {}) {
    const entry = typeof target === 'string' ? retrySessions.get(target) : target
    if (!entry) return
    if (completed) {
      clearRetiredRetryBudget(entry)
    } else if (!entry.retired) {
      if (entry.exhausted) {
        markEntryRetryIdsExhausted(entry)
      }
      if (entry.retryCount > 0 || entry.exhausted) {
        saveRetiredRetryBudget(entry)
      }
      entry.retiredRetryCount = entry.retryCount
      entry.retiredExhausted = Boolean(entry.exhausted)
    }
    if (retrySessions.get(entry.key) === entry) {
      retrySessions.delete(entry.key)
    }
    if (entry.retired) return
    entry.retired = true
    const sig = entry.signalRef?.deref()
    if (sig && entry.onAbort) {
      sig.removeEventListener('abort', entry.onAbort)
    }
    entry.onAbort = null
    entry.signalRef = null
    entry.persistRef = null
    for (const ref of entry.requestRefs ?? []) {
      const obj = ref.deref()
      if (obj && requestSessions.get(obj) === entry) {
        requestSessions.delete(obj)
      }
    }
    entry.requestRefs = []
  }

  function isRetryEntryDead(entry) {
    if (!entry || entry.retired) return true
    const sig = entry.signalRef ? entry.signalRef.deref() : null
    if (sig?.aborted) return true
    if (entry.pendingCount > 0) return false
    if (entry.hasUniqueRequestOwner || entry.hasExecutionOwner) return false
    const hasLiveRequest = Array.isArray(entry.requestRefs)
      && entry.requestRefs.some(ref => ref.deref() !== undefined)
    if (hasLiveRequest) return false
    if (entry.persistRef) {
      if (entry.persistRef.deref() === undefined) return true
      return false
    }
    if (entry.signalRef && sig === undefined) return true
    if (entry.lastOrdinal === null && entry.requestObjectId !== null) return true
    return false
  }

  function pruneDeadRetrySessions() {
    for (const [entryKey, entry] of retrySessions.entries()) {
      if (isRetryEntryDead(entry)) {
        if (entry) deleteRetrySession(entry)
        else retrySessions.delete(entryKey)
      }
    }
  }

  function bindRetryAbortListener(entry, signal) {
    const prevSignal = entry.signalRef?.deref() ?? null
    if (prevSignal === (signal ?? null) && Boolean(entry.signalRef) === Boolean(signal)) return
    if (prevSignal && entry.onAbort) {
      prevSignal.removeEventListener('abort', entry.onAbort)
    }
    entry.signalRef = signal ? new WeakRef(signal) : null
    entry.onAbort = null
    if (signal && typeof signal.addEventListener === 'function') {
      const onAbort = () => deleteRetrySession(entry)
      entry.onAbort = onAbort
      signal.addEventListener('abort', onAbort, { once: true })
    }
  }

  function findByExplicitRetryId(explicitRetryId, ownerBaseKey, provider) {
    if (!explicitRetryId) return null
    let sameProviderMatch = null
    let sameProviderCount = 0
    for (const candidate of retrySessions.values()) {
      if (candidate.retired) continue
      const hasId = candidate.retryId === explicitRetryId || candidate.retryIds?.has(explicitRetryId)
      if (!hasId) continue
      if (candidate.ownerBaseKey === ownerBaseKey) return candidate
      if (candidate.provider === provider && candidate.retryId === explicitRetryId) {
        sameProviderMatch = candidate
        sameProviderCount++
      }
    }
    return sameProviderCount === 1 ? sameProviderMatch : null
  }

  function narrowByLineageHints(candidates, request, explicitRetryId = null) {
    if (candidates.length <= 1 || !request || typeof request !== 'object') return candidates
    let pool = candidates
    const retryId = explicitRetryId ?? extractExplicitRetryId(request)
    if (retryId) {
      pool = pool.filter(c => c.retryId === retryId || c.retryIds?.has(retryId))
      if (pool.length <= 1) return pool
    }
    if (request.rootOrdinal !== undefined && request.rootOrdinal !== null) {
      pool = pool.filter(c => c.rootOrdinal === request.rootOrdinal)
      if (pool.length <= 1) return pool
    }
    if (Number.isInteger(request.attempt) && request.attempt >= 1) {
      pool = pool.filter(c => c.retryCount === request.attempt - 1)
      if (pool.length <= 1) return pool
    }
    if (Number.isInteger(request.retryCount) && request.retryCount >= 0) {
      pool = pool.filter(c => c.retryCount === request.retryCount)
    }
    return pool
  }

  function buildRetryIdentity(request, options = {}, provider) {
    const route = options?.route
    const purpose = request?.purpose ?? options?.purpose ?? options?.role ?? 'task'
    const logicalStep = request?.beforeTaskOrdinal
      ?? request?.taskOrdinal
      ?? request?.logicalStep
      ?? request?.step
      ?? request?.requestOrdinal
      ?? null
    const explicitRetryId = extractExplicitRetryId(request, options)
    const requestOwner = {
      attemptId: request?.attemptId ?? options?.attemptId ?? null,
      requestId: request?.requestId ?? options?.requestId ?? null,
    }
    const executionOwner = {
      runId: request?.runId ?? options?.runId ?? null,
      taskId: request?.taskId ?? options?.taskId ?? null,
      contractHash: request?.contractHash ?? null,
    }
    const parentOwner = {
      workflowId: request?.workflowId ?? options?.workflowId ?? null,
      sessionId: request?.sessionId ?? options?.sessionId ?? route?.sourceSessionId ?? null,
    }
    const hasUniqueRequestOwner = requestOwner.attemptId !== null || requestOwner.requestId !== null
    const hasExplicitChainIdentity = hasUniqueRequestOwner || explicitRetryId !== null
    const hasExecutionOwner = Object.values(executionOwner).some(v => v !== null)
    const requestHash = request?.requestHash ?? null
    const bodySha256 = request?.bodySha256 ?? null
    const endpoint = request?.endpoint ?? route?.endpoint ?? null
    const rawSignalId = options?.signal ? stableScopeId(options.signal) : null
    const rawPersistId = typeof options?.persist === 'function' ? stableScopeId(options.persist) : null
    const signalId = !hasExplicitChainIdentity ? rawSignalId : null
    const persistId = !hasExplicitChainIdentity ? rawPersistId : null
    const hasRetryOf = request?.retryOf !== undefined && request?.retryOf !== null
    const requestObjectId = !hasExplicitChainIdentity && persistId === null && request && typeof request === 'object'
      ? stableScopeId(request)
      : null
    const ownerBaseKey = JSON.stringify([
      provider ?? null,
      purpose,
      request?.role ?? null,
      logicalStep,
      request?.contextGeneration ?? null,
      request?.compactionRetry ?? null,
      request?.resumedFrom ?? null,
      parentOwner.workflowId,
      executionOwner.runId,
      executionOwner.taskId,
      parentOwner.sessionId,
      requestOwner.attemptId,
      requestOwner.requestId,
      executionOwner.contractHash,
      requestHash,
      bodySha256,
      endpoint,
      request?.model ?? route?.model ?? null,
      request?.protocol ?? route?.protocol ?? null,
      request?.stage ?? null,
      request?.scopeId ?? null,
      request?.traceId ?? null,
      request?.callId ?? null,
      request?.turn ?? null,
    ])
    const baseKey = signalId !== null ? `${ownerBaseKey}|sig:${signalId}` : ownerBaseKey
    const attemptOrdinal = request?.ordinal ?? request?.sequence ?? null
    const rootOrdinal = request?.rootOrdinal !== undefined && request?.rootOrdinal !== null
      ? request.rootOrdinal
      : (hasRetryOf ? (typeof request.retryOf === 'object' ? null : request.retryOf) : attemptOrdinal)
    const logicalKey = (!hasUniqueRequestOwner && logicalStep === null) ? `${baseKey}|root:${rootOrdinal}` : baseKey
    const key = explicitRetryId !== null && !hasUniqueRequestOwner
      ? `${ownerBaseKey}|retryId:${explicitRetryId}`
      : (persistId !== null
        ? `${logicalKey}|persist:${persistId}`
        : (requestObjectId !== null ? `${logicalKey}|req:${requestObjectId}` : logicalKey))
    return {
      key,
      logicalKey,
      logicalStep,
      ownerBaseKey,
      baseKey,
      provider,
      explicitRetryId,
      rawSignalId,
      rawPersistId,
      signalId,
      persistId,
      requestObjectId,
      hasUniqueRequestOwner,
      hasExplicitChainIdentity,
      hasExecutionOwner,
      hasRetryOf,
      rootOrdinal,
      attemptOrdinal,
    }
  }

  function resolveRetryChain(identity, request) {
    const {
      key,
      ownerBaseKey,
      baseKey,
      provider,
      explicitRetryId,
      rawSignalId,
      rawPersistId,
      persistId,
      requestObjectId,
      hasUniqueRequestOwner,
      hasExecutionOwner,
      hasRetryOf,
    } = identity

    if (explicitRetryId) {
      const byRetryId = findByExplicitRetryId(explicitRetryId, ownerBaseKey, provider)
      if (byRetryId) return { status: 'matched', entry: byRetryId }
      const directByKey = retrySessions.get(key)
      if (directByKey && !directByKey.retired) return { status: 'matched', entry: directByKey }
      const cachedSelf = lookupCachedRequestSession(request, ownerBaseKey)
      if (cachedSelf) return { status: 'matched', entry: cachedSelf }
      if (typeof request?.retryOf === 'object' && request.retryOf !== null) {
        const parentCached = lookupCachedRequestSession(request.retryOf, ownerBaseKey)
        if (parentCached) return { status: 'matched', entry: parentCached }
      }
      const retired = findRetiredRetryBudget(identity)
      if (retired) return { status: 'restored', budget: retired }
      if (hasRetryOf) {
        const expectedBaseKey = rawSignalId !== null ? `${ownerBaseKey}|sig:${rawSignalId}` : ownerBaseKey
        const conflicting = [...retrySessions.values()].some(
          candidate => !candidate.retired
            && candidate.ownerBaseKey === ownerBaseKey
            && candidate.lastOrdinal === request.retryOf
            && (rawPersistId === null
              ? candidate.baseKey === expectedBaseKey
              : candidate.persistId === rawPersistId),
        )
        if (conflicting) return { status: 'ambiguous', candidates: [] }
      }
      return { status: 'none' }
    }

    const cachedSelf = lookupCachedRequestSession(request, ownerBaseKey)
    if (cachedSelf) return { status: 'matched', entry: cachedSelf }

    if (typeof request?.retryOf === 'object' && request.retryOf !== null) {
      const parentCached = lookupCachedRequestSession(request.retryOf, ownerBaseKey)
      if (parentCached) return { status: 'matched', entry: parentCached }
    }

    const directByKey = retrySessions.get(key)
    if ((!hasRetryOf || hasUniqueRequestOwner) && directByKey && !directByKey.retired) {
      return { status: 'matched', entry: directByKey }
    }

    if (hasUniqueRequestOwner) {
      const retired = findRetiredRetryBudget(identity)
      if (retired) return { status: 'restored', budget: retired }
    }

    if (requestObjectId !== null) {
      for (const candidate of retrySessions.values()) {
        if (!candidate.retired && candidate.ownerBaseKey === ownerBaseKey && candidate.requestObjectId === requestObjectId) {
          return { status: 'matched', entry: candidate }
        }
      }
    }

    if (!hasRetryOf) return { status: 'none' }

    const directMatches = [...retrySessions.values()].filter(
      candidate => !candidate.retired
        && candidate.baseKey === baseKey
        && candidate.persistId === persistId
        && candidate.lastOrdinal === request.retryOf,
    )
    if (directMatches.length === 1) return { status: 'matched', entry: directMatches[0] }
    if (directMatches.length > 1) {
      const narrowed = narrowByLineageHints(directMatches, request, explicitRetryId)
      if (narrowed.length === 1) return { status: 'matched', entry: narrowed[0] }
      return { status: 'ambiguous', candidates: narrowed }
    }

    // Rebound AbortSignal on an explicitly persist-scoped chain
    if (rawPersistId !== null) {
      const persistMatches = [...retrySessions.values()].filter(
        candidate => !candidate.retired
          && candidate.ownerBaseKey === ownerBaseKey
          && candidate.persistId === rawPersistId
          && candidate.lastOrdinal === request.retryOf,
      )
      if (persistMatches.length === 1) return { status: 'matched', entry: persistMatches[0] }
      if (persistMatches.length > 1) {
        const narrowed = narrowByLineageHints(persistMatches, request, explicitRetryId)
        if (narrowed.length === 1) return { status: 'matched', entry: narrowed[0] }
        return { status: 'ambiguous', candidates: narrowed }
      }
    }

    if (hasExecutionOwner) {
      const ownerMatches = [...retrySessions.values()].filter(
        candidate => !candidate.retired
          && candidate.ownerBaseKey === ownerBaseKey
          && candidate.lastOrdinal === request.retryOf,
      )
      if (ownerMatches.length === 1) return { status: 'matched', entry: ownerMatches[0] }
      if (ownerMatches.length > 1) {
        const narrowed = narrowByLineageHints(ownerMatches, request, explicitRetryId)
        if (narrowed.length === 1) return { status: 'matched', entry: narrowed[0] }
        return { status: 'ambiguous', candidates: narrowed }
      }
    }

    if (directByKey && !directByKey.retired && directByKey.lastOrdinal === null) {
      return { status: 'matched', entry: directByKey }
    }

    return { status: 'none' }
  }

  function retireRetrySessions(request, options = {}, provider, { completed = true } = {}) {
    if (!request || typeof request !== 'object') return
    const {
      key,
      logicalKey,
      ownerBaseKey,
      baseKey,
      explicitRetryId,
      rawPersistId,
      persistId,
      requestObjectId,
      hasUniqueRequestOwner,
      hasExecutionOwner,
      hasRetryOf,
    } = buildRetryIdentity(request, options, provider)
    const retryOf = request.retryOf
    const deleteOpts = { completed }
    if (completed) {
      clearRetiredRetryBudget({
        retryId: explicitRetryId,
        ownerBaseKey,
        hasUniqueRequestOwner,
      })
    }

    if (explicitRetryId) {
      const byRetryId = findByExplicitRetryId(explicitRetryId, ownerBaseKey, provider)
      if (byRetryId) {
        deleteRetrySession(byRetryId, deleteOpts)
        return
      }
      const directByKey = retrySessions.get(key)
      if (directByKey && !directByKey.retired) {
        deleteRetrySession(directByKey, deleteOpts)
        return
      }
    }

    const cachedSelf = lookupCachedRequestSession(request, ownerBaseKey)
    if (cachedSelf) {
      deleteRetrySession(cachedSelf, deleteOpts)
      return
    }
    if (typeof retryOf === 'object' && retryOf !== null) {
      const parentCached = lookupCachedRequestSession(retryOf, ownerBaseKey)
      if (parentCached) {
        deleteRetrySession(parentCached, deleteOpts)
        return
      }
    }
    if ((!hasRetryOf || hasUniqueRequestOwner) && retrySessions.has(key)) {
      deleteRetrySession(key, deleteOpts)
      return
    }
    if (requestObjectId !== null) {
      for (const entry of retrySessions.values()) {
        if (!entry.retired && entry.ownerBaseKey === ownerBaseKey && entry.requestObjectId === requestObjectId) {
          deleteRetrySession(entry, deleteOpts)
          return
        }
      }
    }
    const directMatches = []
    for (const entry of retrySessions.values()) {
      if (entry.retired) continue
      if (persistId !== null) {
        const keyMatches = hasRetryOf
          && entry.baseKey === baseKey
          && entry.persistId === persistId
          && entry.lastOrdinal === retryOf
        if (!keyMatches) continue
        directMatches.push(entry)
        continue
      }
      if (!hasRetryOf && (entry.requestObjectId !== null || entry.persistId !== null)) continue
      const keyMatches = entry.logicalKey === logicalKey
        || (hasRetryOf && entry.baseKey === baseKey && entry.lastOrdinal === retryOf)
      if (!keyMatches) continue
      if (hasRetryOf && entry.lastOrdinal !== null && entry.lastOrdinal !== retryOf) continue
      directMatches.push(entry)
    }
    if (directMatches.length > 0) {
      const narrowed = narrowByLineageHints(directMatches, request, explicitRetryId)
      if (narrowed.length === 1) {
        deleteRetrySession(narrowed[0], deleteOpts)
      }
      return
    }
    if (rawPersistId !== null && hasRetryOf) {
      const persistMatches = []
      for (const entry of retrySessions.values()) {
        if (!entry.retired
          && entry.ownerBaseKey === ownerBaseKey
          && entry.persistId === rawPersistId
          && entry.lastOrdinal === retryOf) {
          persistMatches.push(entry)
        }
      }
      const narrowed = narrowByLineageHints(persistMatches, request, explicitRetryId)
      if (narrowed.length === 1) {
        deleteRetrySession(narrowed[0], deleteOpts)
      }
      return
    }
    if (hasExecutionOwner && hasRetryOf) {
      const chainMatches = []
      for (const entry of retrySessions.values()) {
        if (!entry.retired && entry.ownerBaseKey === ownerBaseKey && entry.lastOrdinal === retryOf) {
          chainMatches.push(entry)
        }
      }
      const narrowed = narrowByLineageHints(chainMatches, request, explicitRetryId)
      if (narrowed.length === 1) {
        deleteRetrySession(narrowed[0], deleteOpts)
      }
    }
  }

  function resolveSourceAgent(sourceSessionId, explicitAgent) {
    if (explicitAgent) return explicitAgent
    if (typeof resolveAgent === 'function') {
      const found = resolveAgent(sourceSessionId)
      if (found) return found
    }
    if (!sourceSessionId) return null
    return ctx?.get?.('agents')?.get?.(sourceSessionId)
      ?? ctx?.agents?.get?.(sourceSessionId)
      ?? null
  }

  function activeInputMeter() {
    const registered = getInputMeter?.()
    if (registered) return registered
    return null
  }

  const metering = {
    async measureInput(payload, options = {}) {
      const meter = activeInputMeter()
      if (!meter) return null
      const signal = options?.signal
      const maximum = options?.maxInputTokens ?? options?.maximum ?? config?.maxInputTokens
      return dshMeasureInput(meter, payload, signal, maximum)
    },
    estimateMessage(message) {
      return dshEstimateMessage(toDshEstimateMessage(message))
    },
    estimateTools(tools) {
      if (!tools) return 0
      if (Array.isArray(tools)) {
        if (!tools.length) return 0
        return dshEstimateToolsTokens({ tools })
      }
      if (typeof tools === 'object') {
        if (Array.isArray(tools.tools) && !tools.tools.length) return 0
        return dshEstimateToolsTokens(tools)
      }
      return 0
    },
    estimateImage(imageRef) {
      return estimateImageTokens(imageRef)
    },
    fingerprint() {
      const meter = activeInputMeter()
      if (!meter) return null
      return meter.id ?? meter.name ?? meter.version ?? null
    },
    observe(value) {
      const meter = activeInputMeter()
      meter?.observe?.(value)
    },
  }

  return {
    async resolveRoute(request = {}) {
      const {
        role,
        scope = {},
        hook,
        baseConfig,
        savedReceipt,
        sourceSessionId,
        sourceAgent: explicitAgent,
        signal,
      } = request
      const sourceAgent = resolveSourceAgent(sourceSessionId, explicitAgent)

      if (hook === 'enterRoot') {
        const header = sourceAgent?.session?.requestHeader?.()?.config
        let resolved = header
        if (!resolved && sourceAgent) {
          const model = currentAgentModel(sourceAgent)
          if (model?.provider && model?.model) {
            resolved = model
          } else {
            try {
              const prepared = await prepareLlmRequest(ctx, sourceAgent, 0, 0, signal)
              resolved = prepared?.config ?? model
            } catch {
              resolved = model
            }
          }
        }
        const effective = resolved ?? baseConfig ?? config
        const reasoningEffort = await planningReasoningEffort(ctx, effective, sourceAgent, signal, resolved)
        return {
          provider: effective?.provider ?? config?.provider ?? null,
          model: effective?.model ?? config?.model ?? null,
          ...(reasoningEffort !== undefined ? { reasoningEffort } : {}),
        }
      }

      const roleModels = getRoleModels?.()
      const choice = role && !baseConfig && roleModels?.resolve?.(role, scope)
      const effectiveConfig = baseConfig
        ? baseConfig
        : (choice?.backend ? { ...config, ...choice.backend } : config)

      if (role === 'preplanning' && !effectiveConfig?.direct) {
        const inherited = sourceAgent?.session?.requestHeader?.()?.config ?? currentAgentModel(sourceAgent) ?? sourceAgent?.options
        const selected = nativeRoleModel(inherited, choice || undefined)
        const reasoningEffort = await planningReasoningEffort(ctx, effectiveConfig, sourceAgent, signal, selected)
        return {
          provider: selected?.provider ?? effectiveConfig?.provider ?? null,
          model: selected?.model ?? effectiveConfig?.model ?? null,
          ...(reasoningEffort !== undefined ? { reasoningEffort } : {}),
          contextWindow: resolveDshContextWindow(effectiveConfig),
          supportsImages: Boolean(ctx?.get?.('attachments')),
          sourceSessionId: sourceSessionId ?? sourceAgent?.session?.id ?? null,
        }
      }

      const resolvedPolicy = await resolveReasoningPolicy({
        config: effectiveConfig,
        ctx,
        sourceAgent,
        signal,
        previous: savedReceipt,
      })

      const direct = resolvedPolicy.config?.direct ?? effectiveConfig?.direct ?? {}
      const protocol = directProtocol(direct)
      const endpoint = direct?.endpoint ? directEndpoint(direct) : null
      let supportsImages = false
      if (ctx?.get?.('attachments')) {
        try {
          supportsImages = Boolean(await imageRoute(ctx, resolvedPolicy.config ?? effectiveConfig, signal))
        } catch {
          supportsImages = false
        }
      }
      const receipt = resolvedPolicy.receipt ?? null
      const params = direct?.api ? apiParameters(direct) : {}
      const supportsReasoningPolicy = direct?.api === 'deepseek' && receipt?.reasoningPolicyDisabled !== true
      const resolvedEffort = receipt?.effective?.reasoningEffort ?? receipt?.reasoningEffort
      const defaultEffort = supportsReasoningPolicy && protocol === 'messages' ? 'high' : undefined

      return {
        ...resolvedPolicy,
        protocol,
        endpoint,
        provider: resolvedPolicy.config?.provider ?? effectiveConfig?.provider ?? null,
        model: resolvedPolicy.config?.model ?? effectiveConfig?.model ?? null,
        contextWindow: resolveDshContextWindow(resolvedPolicy.config ?? effectiveConfig),
        supportsImages,
        supportsReasoningPolicy,
        reasoningPolicyDisabled: !supportsReasoningPolicy,
        ...(resolvedEffort !== undefined ? { reasoningEffort: resolvedEffort } : {}),
        ...(defaultEffort !== undefined ? { defaultReasoningEffort: defaultEffort } : {}),
        reasoningSource: receipt?.source ?? receipt?.reasoningSource ?? null,
        sourceSessionId: sourceSessionId ?? receipt?.sourceSessionId ?? sourceAgent?.session?.id ?? null,
        requestParameters: params,
        receipt,
      }
    },

    async prepareRequest(payload, options = {}) {
      const baseConfig = options.config ?? options.route?.config ?? config
      const effectiveConfig = options.route?.protocol !== undefined && baseConfig?.direct
        ? { ...baseConfig, direct: { ...baseConfig.direct, protocol: options.route.protocol } }
        : baseConfig
      return prepareDirectRequest(payload, effectiveConfig, ctx, options.signal, {
        legacyImageHistory: options.legacyImageHistory,
        failures: options.failures,
        replay: options.replay,
        onFailure: options.onFailure,
      })
    },

    serializeRequest(payload, directOrOptions, images) {
      let direct
      if (directOrOptions && typeof directOrOptions === 'object') {
        if (directOrOptions.direct) {
          direct = directOrOptions.protocol !== undefined
            ? { ...directOrOptions.direct, protocol: directOrOptions.protocol }
            : directOrOptions.direct
        } else {
          direct = { ...(config?.direct ?? {}), ...directOrOptions }
        }
      } else {
        direct = config?.direct
      }
      return serializeDirectRequest(payload, direct, images)
    },

    async complete(wirePayload, options = {}) {
      const effectiveConfig = options.config ?? options.route?.config ?? config
      const baseDirect = effectiveConfig?.direct
      if (!baseDirect) fail('DIRECT_CONFIGURATION_REQUIRED')
      const directInput = {
        ...baseDirect,
        ...(options.route?.protocol !== undefined ? { protocol: options.route.protocol } : {}),
        ...(options.route?.endpoint ? { endpoint: options.route.endpoint } : {}),
      }
      const endpoint = directEndpoint(directInput)
      const direct = { ...directInput, endpoint }
      const signal = options.signal
      const purpose = options.purpose ?? options.role ?? 'task'
      const authHeaders = await directAuthHeaders(ctx, direct, signal ?? new AbortController().signal)
      const headers = {
        'content-type': 'application/json',
        ...directProtocolHeaders(direct, purpose),
        ...authHeaders,
      }

      const fetchControl = new AbortController()
      const onParentAbort = () => fetchControl.abort(signal.reason)
      if (signal) {
        if (signal.aborted) fetchControl.abort(signal.reason)
        else signal.addEventListener('abort', onParentAbort, { once: true })
      }
      const stopSignOut = direct.auth === 'deepseek-account' && typeof ctx?.on === 'function'
        ? ctx.on('deepseek-account/signed-out', () => {
            fetchControl.abort(Object.assign(new Error('DEEPSEEK_ACCOUNT_SIGNED_OUT'), {
              code: 'DIRECT_AUTH_SIGNED_OUT',
            }))
          })
        : null

      const reqMeta = { endpoint }
      const syncRequestReceipt = () => {
        if (options.request && typeof options.request === 'object') {
          if (reqMeta.httpStatus !== undefined) options.request.httpStatus = reqMeta.httpStatus
          if (reqMeta.serverRequestId !== undefined) options.request.serverRequestId = reqMeta.serverRequestId
          if (reqMeta.transportFailure !== undefined) options.request.transportFailure = reqMeta.transportFailure
        }
      }

      try {
        const response = await fetchDirectModel(reqMeta, {
          method: 'POST',
          redirect: 'error',
          headers,
          body: JSON.stringify(wirePayload),
          signal: fetchControl.signal,
        })
        syncRequestReceipt()
        options.onTransportEvent?.({
          httpStatus: reqMeta.httpStatus,
          serverRequestId: reqMeta.serverRequestId,
          endpoint: reqMeta.endpoint,
        })
        const completed = await readCompletion(response, {
          signal: fetchControl.signal,
          model: effectiveConfig.model,
          direct,
          maxResponseBytes: direct.maxResponseBytes ?? null,
          onProgress: options.onProgress,
          onDelta: options.onDelta,
        })
        retireRetrySessions(options.request, options, resolveRetryProvider(options), { completed: true })
        clearHttpSseChain(options.request, options, resolveRetryProvider(options))
        return {
          ...completed,
          httpStatus: reqMeta.httpStatus,
          serverRequestId: reqMeta.serverRequestId,
          endpoint: reqMeta.endpoint,
        }
      } catch (error) {
        syncRequestReceipt()
        if (reqMeta.httpStatus !== undefined && error && typeof error === 'object' && error.httpStatus === undefined) {
          error.httpStatus = reqMeta.httpStatus
        }
        if (reqMeta.serverRequestId !== undefined && error && typeof error === 'object' && error.serverRequestId === undefined) {
          error.serverRequestId = reqMeta.serverRequestId
        }
        if (reqMeta.transportFailure && error && typeof error === 'object' && !error.transportFailure) {
          error.transportFailure = reqMeta.transportFailure
        }
        options.onTransportEvent?.({
          httpStatus: reqMeta.httpStatus,
          serverRequestId: reqMeta.serverRequestId,
          endpoint: reqMeta.endpoint,
          ...(reqMeta.transportFailure ? { transportFailure: reqMeta.transportFailure } : {}),
        })
        if (reqMeta.transportFailure?.phase !== 'NO_HTTP_RESPONSE' || error?.code !== 'TRANSPORT') {
          retireRetrySessions(options.request, options, resolveRetryProvider(options), { completed: false })
        }
        throw error
      } finally {
        if (signal) signal.removeEventListener('abort', onParentAbort)
        stopSignOut?.()
      }
    },

    async shouldRetryTransport(request, error, options = {}) {
      const { signal, persist = () => {} } = options
      const rawPersist = typeof options?.persist === 'function' ? options.persist : null
      const provider = resolveRetryProvider(options)

      // Bounded HTTP/SSE transient retry (408/429/500/502/503/504, incomplete SSE,
      // stream idle timeout, or HTTP 200 SSE overload/rate_limit errors). Keeps DSH's
      // native NO_HTTP_RESPONSE + TRANSPORT dsh-llm-retry path completely intact.
      const effectiveDirect = options?.config?.direct ?? options?.route?.config?.direct ?? config?.direct
      if (effectiveDirect?.transportRetry !== false && isRetryableDirectHttpOrSseError(error)) {
        if (signal?.aborted) {
          clearHttpSseChain(request, options, provider)
          return false
        }
        const retryCfg = (effectiveDirect?.transportRetry && typeof effectiveDirect.transportRetry === 'object')
          ? effectiveDirect.transportRetry
          : {}
        const maxRetries = Number.isInteger(retryCfg.maxRetries) ? retryCfg.maxRetries : 5
        if (maxRetries <= 0) return false
        const chainKey = httpSseChainKey(request, options, provider)
        const priorAttempts = httpSseRetryAttempts.get(chainKey) ?? 0
        if (priorAttempts >= maxRetries) {
          httpSseRetryAttempts.delete(chainKey)
          return false
        }
        const attempt = priorAttempts + 1
        httpSseRetryAttempts.set(chainKey, attempt)
        if (httpSseRetryAttempts.size > 1024) {
          const oldest = httpSseRetryAttempts.keys().next().value
          httpSseRetryAttempts.delete(oldest)
        }
        const schedule = Array.isArray(retryCfg.backoffMs) && retryCfg.backoffMs.length
          ? retryCfg.backoffMs
          : DEFAULT_HTTP_SSE_BACKOFF_MS
        const baseDelay = schedule[Math.min(attempt - 1, schedule.length - 1)]
        const retryAfter = typeof error?.retryAfterMs === 'number' && Number.isFinite(error.retryAfterMs)
          ? error.retryAfterMs
          : (typeof error?.providerError?.retryAfterMs === 'number' ? error.providerError.retryAfterMs : null)
        const jitterCap = Number.isInteger(retryCfg.jitterMs) ? retryCfg.jitterMs : 250
        const jitter = jitterCap > 0 ? Math.floor(Math.random() * (jitterCap + 1)) : 0
        const delayMs = retryAfter !== null ? Math.max(baseDelay, retryAfter) : (baseDelay + jitter)
        if (request && typeof request === 'object') {
          request.retryEvents ??= []
          request.retryEvents.push({
            type: 'llm/retry',
            data: {
              source: 'direct-http-sse',
              retry: attempt,
              maxRetries,
              delayMs,
              code: error?.code ?? null,
              httpStatus: error?.httpStatus ?? error?.providerError?.httpStatus ?? null,
            },
          })
          try { persist() } catch {}
        }
        try {
          await sleepAbortable(delayMs, signal)
        } catch {
          httpSseRetryAttempts.delete(chainKey)
          return false
        }
        if (signal?.aborted) {
          httpSseRetryAttempts.delete(chainKey)
          return false
        }
        return true
      }

      if (!provider) return false
      const identity = buildRetryIdentity(request, options, provider)
      const {
        key,
        logicalStep,
        ownerBaseKey,
        explicitRetryId,
        rawSignalId,
        rawPersistId,
        requestObjectId,
        hasUniqueRequestOwner,
        hasExecutionOwner,
        rootOrdinal,
        attemptOrdinal,
      } = identity
      if (signal?.aborted) {
        const resolved = resolveRetryChain(identity, request)
        if (resolved.status === 'matched') {
          deleteRetrySession(resolved.entry)
        } else if (resolved.status === 'none') {
          deleteRetrySession(key)
        }
        return false
      }
      if (explicitRetryId && exhaustedRetryIds.has(explicitRetryId)) {
        return false
      }
      const resolved = resolveRetryChain(identity, request)
      if (resolved.status === 'ambiguous') {
        return false
      }
      let entry = null
      if (resolved.status === 'matched') {
        const matched = resolved.entry
        const entryOwnerBaseKey = matched.ownerBaseKey
        const isUniqueOwner = matched.hasUniqueRequestOwner || hasUniqueRequestOwner
        const nextSignalId = !isUniqueOwner ? rawSignalId : null
        const nextBaseKey = nextSignalId !== null ? `${entryOwnerBaseKey}|sig:${nextSignalId}` : entryOwnerBaseKey
        const effectiveRootOrdinal = matched.rootOrdinal
        const effectiveLogicalKey = (!isUniqueOwner && logicalStep === null)
          ? `${nextBaseKey}|root:${effectiveRootOrdinal}`
          : nextBaseKey
        const effectivePersistId = !isUniqueOwner
          ? (rawPersistId !== null ? rawPersistId : matched.persistId)
          : null
        const effectiveRequestObjectId = !isUniqueOwner && effectivePersistId === null
          ? (requestObjectId ?? matched.requestObjectId)
          : null
        let effectiveKey = isUniqueOwner
          ? effectiveLogicalKey
          : (effectivePersistId !== null
            ? `${effectiveLogicalKey}|persist:${effectivePersistId}`
            : (effectiveRequestObjectId !== null
              ? `${effectiveLogicalKey}|req:${effectiveRequestObjectId}`
              : (explicitRetryId !== null ? `${entryOwnerBaseKey}|retryId:${explicitRetryId}` : effectiveLogicalKey)))
        const existingAtKey = retrySessions.get(effectiveKey)
        if (existingAtKey && existingAtKey !== matched && !existingAtKey.retired) {
          effectiveKey = `${effectiveKey}|seq:${matched.createdSeq}`
        }
        if (retrySessions.get(matched.key) === matched) {
          retrySessions.delete(matched.key)
        }
        matched.key = effectiveKey
        matched.logicalKey = effectiveLogicalKey
        matched.baseKey = nextBaseKey
        matched.signalId = nextSignalId
        matched.persistId = effectivePersistId
        matched.requestObjectId = effectiveRequestObjectId
        matched.hasUniqueRequestOwner = isUniqueOwner
        matched.hasExecutionOwner = matched.hasExecutionOwner || hasExecutionOwner
        if (explicitRetryId) matched.retryIds.add(explicitRetryId)
        if (rawPersist) matched.persistRef = new WeakRef(rawPersist)
        if (attemptOrdinal !== null) matched.lastOrdinal = attemptOrdinal
        retrySessions.set(effectiveKey, matched)
        entry = matched
      } else if (resolved.status === 'restored') {
        const budget = resolved.budget
        if (budget.exhausted) {
          if (typeof budget.retryId === 'string' && budget.retryId.length > 0) {
            recordExhaustedRetryId(budget.retryId)
          }
          if (budget.retryIds) {
            for (const id of budget.retryIds) recordExhaustedRetryId(id)
          }
          return false
        }
        clearRetiredRetryBudget(budget)
        if (retrySessions.size >= 64) {
          pruneDeadRetrySessions()
        }
        const entryOwnerBaseKey = budget.ownerBaseKey
        const isUniqueOwner = budget.hasUniqueRequestOwner || hasUniqueRequestOwner
        const entrySignalId = !isUniqueOwner ? rawSignalId : null
        const entryBaseKey = entrySignalId !== null ? `${entryOwnerBaseKey}|sig:${entrySignalId}` : entryOwnerBaseKey
        const entryPersistId = !isUniqueOwner ? rawPersistId : null
        const effectiveRootOrdinal = budget.rootOrdinal ?? rootOrdinal
        const entryLogicalKey = (!isUniqueOwner && logicalStep === null)
          ? `${entryBaseKey}|root:${effectiveRootOrdinal}`
          : entryBaseKey
        const createdSeq = nextRetryEntrySeq++
        let entryKey = isUniqueOwner
          ? entryLogicalKey
          : (entryPersistId !== null
            ? `${entryLogicalKey}|persist:${entryPersistId}`
            : (requestObjectId !== null
              ? `${entryLogicalKey}|req:${requestObjectId}`
              : (explicitRetryId !== null ? `${entryOwnerBaseKey}|retryId:${explicitRetryId}` : entryLogicalKey)))
        const existingAtKey = retrySessions.get(entryKey)
        if (existingAtKey && !existingAtKey.retired) {
          entryKey = `${entryKey}|seq:${createdSeq}`
        }
        const mergedRetryIds = new Set(budget.retryIds ?? [])
        if (typeof budget.retryId === 'string' && budget.retryId.length > 0) mergedRetryIds.add(budget.retryId)
        if (explicitRetryId) mergedRetryIds.add(explicitRetryId)
        entry = {
          key: entryKey,
          logicalKey: entryLogicalKey,
          ownerBaseKey: entryOwnerBaseKey,
          baseKey: entryBaseKey,
          provider: budget.provider ?? provider,
          signalId: entrySignalId,
          persistId: entryPersistId,
          requestObjectId: !isUniqueOwner && entryPersistId === null ? requestObjectId : null,
          hasUniqueRequestOwner: isUniqueOwner,
          hasExecutionOwner: budget.hasExecutionOwner || hasExecutionOwner,
          rootOrdinal: effectiveRootOrdinal,
          lastOrdinal: attemptOrdinal ?? budget.lastOrdinal,
          createdSeq,
          retryCount: budget.retryCount,
          maxRetries: budget.maxRetries,
          exhausted: Boolean(budget.exhausted),
          retryId: budget.retryId,
          retryIds: mergedRetryIds,
          pendingCount: 0,
          retired: false,
          signalRef: null,
          persistRef: rawPersist ? new WeakRef(rawPersist) : null,
          requestRefs: [],
          onAbort: null,
          retryFn: budget.retryFn ?? modelTransportRetry(ctx),
        }
        retrySessions.set(entryKey, entry)
      } else {
        if (retrySessions.size >= 64) {
          pruneDeadRetrySessions()
        }
        const entrySignalId = !hasUniqueRequestOwner ? rawSignalId : null
        const entryBaseKey = entrySignalId !== null ? `${ownerBaseKey}|sig:${entrySignalId}` : ownerBaseKey
        const entryPersistId = !hasUniqueRequestOwner ? rawPersistId : null
        const entryLogicalKey = (!hasUniqueRequestOwner && logicalStep === null)
          ? `${entryBaseKey}|root:${rootOrdinal}`
          : entryBaseKey
        const createdSeq = nextRetryEntrySeq++
        let entryKey = key
        const existingAtKey = retrySessions.get(entryKey)
        if (existingAtKey && !existingAtKey.retired) {
          entryKey = `${entryKey}|seq:${createdSeq}`
        }
        entry = {
          key: entryKey,
          logicalKey: entryLogicalKey,
          ownerBaseKey,
          baseKey: entryBaseKey,
          provider,
          signalId: entrySignalId,
          persistId: entryPersistId,
          requestObjectId,
          hasUniqueRequestOwner,
          hasExecutionOwner,
          rootOrdinal,
          lastOrdinal: attemptOrdinal,
          createdSeq,
          retryCount: 0,
          maxRetries: null,
          exhausted: false,
          retryId: null,
          retryIds: new Set(explicitRetryId ? [explicitRetryId] : []),
          pendingCount: 0,
          retired: false,
          signalRef: null,
          persistRef: rawPersist ? new WeakRef(rawPersist) : null,
          requestRefs: [],
          onAbort: null,
          retryFn: modelTransportRetry(ctx),
        }
        retrySessions.set(entryKey, entry)
      }
      bindRequestObject(entry, request)
      bindRetryAbortListener(entry, signal)
      let syncedEventsLen = Array.isArray(request?.retryEvents) ? request.retryEvents.length : 0
      let syncedRetryEvent = false
      const syncRetryEventProgress = () => {
        if (!Array.isArray(request?.retryEvents) || request.retryEvents.length <= syncedEventsLen) {
          return syncedRetryEvent
        }
        let sawEvent = false
        for (let i = syncedEventsLen; i < request.retryEvents.length; i++) {
          const evt = request.retryEvents[i]
          if (evt?.type !== 'llm/retry' && evt?.type !== 'llm/retry-started') continue
          const data = evt.data
          if (!data || typeof data !== 'object') continue
          sawEvent = true
          if (typeof data.retry === 'number') {
            entry.retryCount = Math.max(entry.retryCount, data.retry)
          } else if (evt.type === 'llm/retry') {
            entry.retryCount++
          }
          if (typeof data.retryId === 'string' && data.retryId.length > 0) {
            entry.retryId = data.retryId
            entry.retryIds.add(data.retryId)
          }
          if (evt.type === 'llm/retry') {
            if (data.mode === 'normal' && typeof data.maxRetries === 'number') {
              entry.maxRetries = data.maxRetries
              entry.exhausted = entry.retryCount >= entry.maxRetries
            } else {
              entry.maxRetries = null
              entry.exhausted = false
            }
          } else if (typeof entry.maxRetries === 'number') {
            entry.exhausted = entry.retryCount >= entry.maxRetries
          }
        }
        syncedEventsLen = request.retryEvents.length
        if (sawEvent) syncedRetryEvent = true
        return syncedRetryEvent
      }
      const wrappedPersist = () => {
        syncRetryEventProgress()
        try {
          return persist()
        } finally {
          if (Array.isArray(request?.retryEvents) && request.retryEvents.length < syncedEventsLen) {
            syncedEventsLen = request.retryEvents.length
          }
        }
      }
      const flushRetiredProgressIfAdvanced = () => {
        if (!entry.retired) return
        const advancedCount = entry.retryCount > (entry.retiredRetryCount ?? 0)
        const becameExhausted = Boolean(entry.exhausted) && !entry.retiredExhausted
        if (!advancedCount && !becameExhausted) return
        if (entry.exhausted) {
          markEntryRetryIdsExhausted(entry)
        }
        if (entry.retryCount > 0 || entry.exhausted) {
          saveRetiredRetryBudget(entry)
        }
        entry.retiredRetryCount = entry.retryCount
        entry.retiredExhausted = Boolean(entry.exhausted)
      }
      entry.pendingCount++
      try {
        const shouldRetry = await entry.retryFn(request, error, { provider, signal, persist: wrappedPersist })
        if (shouldRetry) {
          if (!syncRetryEventProgress()) {
            entry.retryCount++
            const policy = lookupProviderRetryPolicy(ctx?.get?.('llm'), provider)
            if (policy?.mode === 'normal' && typeof policy.maxRetries === 'number') {
              entry.maxRetries = policy.maxRetries
              entry.exhausted = entry.retryCount >= entry.maxRetries
            }
          }
          flushRetiredProgressIfAdvanced()
        } else {
          syncRetryEventProgress()
          if (!entry.exhausted
            && !signal?.aborted
            && error?.code === 'TRANSPORT'
            && request?.transportFailure?.phase === 'NO_HTTP_RESPONSE') {
            const policy = lookupProviderRetryPolicy(ctx?.get?.('llm'), provider)
            if (policy?.mode === 'normal'
              && typeof policy.maxRetries === 'number'
              && entry.retryCount >= policy.maxRetries) {
              entry.maxRetries = policy.maxRetries
              entry.exhausted = true
            }
          }
          const stillOwnsEntry = !entry.retired
            && entry.pendingCount <= 1
            && (entry.signalRef?.deref() ?? null) === (signal ?? null)
          if (stillOwnsEntry) {
            deleteRetrySession(entry)
          } else {
            flushRetiredProgressIfAdvanced()
          }
        }
        return shouldRetry
      } catch (err) {
        syncRetryEventProgress()
        const stillOwnsEntry = !entry.retired
          && entry.pendingCount <= 1
          && (entry.signalRef?.deref() ?? null) === (signal ?? null)
        if (stillOwnsEntry) {
          deleteRetrySession(entry)
        } else {
          flushRetiredProgressIfAdvanced()
        }
        throw err
      } finally {
        entry.pendingCount = Math.max(0, entry.pendingCount - 1)
      }
    },

    validateBackend(backend) {
      if (!backend || typeof backend !== 'object') return backend
      if (backend.direct) {
        validatedDirectConnection.parse(backend.direct)
      }
      return backend
    },

    metering,

    get accounting() {
      return getRevisionAccounting?.() ?? null
    },

    get reconciliation() {
      return getReconciliationVerifier?.() ?? null
    },

    async executeNativeGuarded({
      sessionId,
      config: requestConfig,
      assembly,
      seed,
      contract,
      trace,
      control,
      persist,
      executionRole,
      toolErrorPolicy,
      admitCall,
      setCurrentHandle,
    }) {
      const nativeErrors = toolErrorPolicy.snapshot()
      let blockedTool
      let removeModelGuard
      let handle
      try {
        const agents = ctx.get?.('agents') ?? ctx.agents
        handle = await createAgentCompat(agents, {
          sessionId,
          signal: control.signal,
          agentOptions: {
            provider: requestConfig.provider,
            model: requestConfig.model,
            maxTokens: requestConfig.maxOutputTokens,
          },
          setup: async (agentCtx, agent) => {
            await installNativeExecutor(agentCtx)
            appendPluginRecordCompat(agent.session, 'plugin:dynamic-context/execution-host-v1', {
              taskId: assembly.task.id,
              contextVersion: assembly.contextVersion,
              transport: 'native-guarded',
            })
            agentCtx.tools.restrict({ allow: assembly.tools })
            agentCtx.tools.guard(exec =>
              contract.checkExecution(exec, agentCtx.tools)
              ?? (blockedTool || !admitCall(exec.name, exec.arguments) ? 'ROLE_TOOL_DENIED' : undefined),
            )
            agentCtx.on('tools/result', (exec, result) => {
              contract.recordToolResult(exec, result)
              blockedTool ??= toolErrorBlock(nativeErrors, result, {
                role: executionRole,
                toolId: exec.name,
                callId: exec.callId,
              })
              if (blockedTool) exec.agent.cancel({ kind: 'user' }, { keepInbox: true })
            })
            agentCtx.systemPrompt.suppressRuntimeContext()
            agentCtx.systemPrompt.suppressAllRuntimeContext?.()
            agentCtx.systemPrompt.section({
              name: 'project:dynamic-context-host-policy',
              order: -1000,
              complete: true,
              interpolate: false,
              text: config.systemPrompt,
            })
            agentCtx.on('system-prompt/assemble', async (_assembly, context, next) => {
              const assembled = await next()
              if (context.agent?.id === sessionId) contract.checkTools(assembled.tools)
              return context.agent?.id === sessionId ? { ...assembled, contexts: [] } : assembled
            }, { prepend: true })
            removeModelGuard = ctx.on('llm/stream', async function* (options, next) {
              if (options.sessionId !== sessionId) {
                if (agents.currentInitiator?.()?.id === sessionId) {
                  contract.reject('UNAPPROVED_AUXILIARY_MODEL_CALL')
                }
                yield* next()
                return
              }
              if (trace.requests.length >= config.maxRequestsPerTask) fail('TASK_REQUEST_LIMIT')
              const agent = agents.get(sessionId)
              contract.checkNative(options, agent.session)
              if (!adapterReady()) contract.reject('NATIVE_WIRE_GUARD_UNAVAILABLE')
              const measurement = ctx.tokenMeter.measure(agent.session)
              const position = agent.session.snapshotEvents().findLast(event => event.type === 'step/start')?.data
              const request = {
                messages: structuredClone(options.messages),
                tools: structuredClone(options.tools ?? []),
                measuredSurfaceSeqs: measurement.nodes.map(row => row.seq),
                requestSurfaceSeqs: [...agent.session.surface.nodes],
                derivesSameMessages: JSON.stringify(options.messages) === JSON.stringify(agent.session.deriveMessages()),
                measuredTokens: measurement.totalTokens,
                requestHeader: agent.session.requestHeader(),
                turn: position?.turn,
                step: position?.step,
                blocks: [],
                finish: null,
                contractHash: contract.hash,
                validation: 'PASS',
                wireValidated: false,
              }
              trace.requests.push(request)
              contract.outputs.push(request)
              persist()
              const hooks = composeHooks(bridge.getStore()?.hooks, {
                onPayload: payload => {
                  if (bridge.getStore()?.hooks !== hooks) contract.reject('NATIVE_ADAPTER_HOOK_SCOPE_CHANGED')
                  contract.checkNativeWire(payload, options)
                  request.wireValidated = true
                  request.wireChecksum = digest(payload)
                  persist()
                  return deepFreeze(structuredClone(payload))
                },
              })
              let iterator
              try {
                iterator = bridge.run({ hooks }, () => next()[Symbol.asyncIterator]())
                for (;;) {
                  const item = await bridge.run({ hooks }, () => iterator.next())
                  if (item.done) break
                  contract.recordOutput(request, item.value)
                  yield item.value
                }
                if (!request.wireValidated) contract.reject(contract.violation ?? 'NATIVE_WIRE_GUARD_NOT_OBSERVED')
              } finally {
                try {
                  await bridge.run({ hooks }, () => iterator?.return?.())
                } finally {
                  persist()
                }
              }
            })
          },
        })
        setCurrentHandle?.(handle)
        const scopedTools = toolSchemasInScope(handle.agent.ctx, handle.agent)
        const actualTools = scopedTools.map(tool => tool.name).sort()
        if (JSON.stringify(actualTools) !== JSON.stringify([...assembly.tools].sort())) {
          fail('TASK_TOOL_SCOPE_MISMATCH')
        }
        control.signal.throwIfAborted()
        const userSeed = seed?.id
          ? seed
          : createUserMessage({ source: seed?.source ?? { kind: 'user' }, content: seed?.content ?? [] })
        handle.agent.followup(userSeed)
        await handle.agent.whenIdle()
        control.signal.throwIfAborted()
        trace.events = structuredClone(handle.agent.session.snapshotEvents())
        if (blockedTool) throw toolErrorBlocked(blockedTool)
        const ended = trace.events.findLast(event => event.type === 'turn/end')
        const assistant = trace.events.findLast(event => event.type === 'assistant/message')
        if (contract.violation) fail(contract.violation)
        if (trace.status !== 'STARTED' || ended?.data.reason.kind !== 'completed' || !assistant) {
          fail('TASK_EXECUTION_UNKNOWN_OR_FAILED')
        }
        if (trace.requests.at(-1)?.finish !== 'stop') fail('TASK_REPORT_DID_NOT_STOP_NORMALLY')
        if (trace.events.some(event => event.type === 'tool/result' && event.data.message.isError)) {
          fail('TASK_TOOL_EXECUTION_FAILED')
        }
        contract.checkNativeMessages(handle.agent.session.deriveMessages(), handle.agent.session)
        const reportText = assistant.data.message.content
          .filter(block => block.type === 'text')
          .map(block => block.text)
          .join('')
        return { reportText }
      } finally {
        removeModelGuard?.()
        if (handle?.dispose) await handle.dispose()
      }
    },
  }
}
