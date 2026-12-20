// SPDX-License-Identifier: GPL-3.0-only
import { fail } from 'unitflow-core/engine/core.mjs'
import { checkUsage, directProtocol } from './api-protocol.mjs'
import { createSseEventParser, readMessages } from './messages-stream.mjs'
export { createSseEventParser }
import { isContextWindowExceededError, LlmError } from '@deepseek-ai/dsh-llm'
import { randomUUID } from 'node:crypto'
import { platformFetch as fetch } from './platform/network.mjs'
import { createRetryPluginEffect, createSessionCompat } from './compat/dsh-shims.mjs'

const RETRYABLE_HTTP_STATUS = new Set([408, 429, 500, 502, 503, 504])
const TRANSIENT_TRANSPORT_CODES = new Set([
  'ECONNRESET',
  'ECONNREFUSED',
  'ETIMEDOUT',
  'EPIPE',
  'EAI_AGAIN',
  'ENETUNREACH',
  'EHOSTUNREACH',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
  'UND_ERR_SOCKET',
  'UND_ERR_ABORTED',
])
const NON_RETRYABLE_QUOTA_RE = /(?:insufficient_quota|usage_limit|quota_exceeded|billing|account_deactivated|invalid_api_key|authentication_error|permission_error|context_length_exceeded)/i
const RETRYABLE_BACKEND_RE = /(?:server_is_overloaded|overloaded|rate_limit|too_many_requests|service_unavailable|temporarily_unavailable|temporarily unavailable|try again later|server_error|internal_error|bad_gateway|gateway_timeout|upstream.*(?:timeout|unavailable|error)|capacity)/i

export function parseRetryAfterMs(headerValue, now = Date.now()) {
  if (typeof headerValue !== 'string') return null
  const trimmed = headerValue.trim()
  if (!trimmed) return null
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const secs = Number(trimmed)
    return Number.isFinite(secs) && secs >= 0 ? Math.min(Math.round(secs * 1000), 120000) : null
  }
  const dateMs = Date.parse(trimmed)
  if (Number.isFinite(dateMs)) {
    return Math.min(Math.max(0, dateMs - now), 120000)
  }
  return null
}

export function extractProviderRetryAfterMs(errorObj) {
  if (!errorObj || typeof errorObj !== 'object') return null
  const directMs = errorObj.retry_after_ms ?? errorObj.retryAfterMs
  if (typeof directMs === 'number' && Number.isFinite(directMs) && directMs >= 0) {
    return Math.min(Math.round(directMs), 120000)
  }
  const directSec = errorObj.retry_after ?? errorObj.retryAfter ?? errorObj.resets_in_seconds
  if (typeof directSec === 'number' && Number.isFinite(directSec) && directSec >= 0) {
    return Math.min(Math.round(directSec * 1000), 120000)
  }
  const hdrs = errorObj.headers
  if (hdrs && typeof hdrs === 'object') {
    const msVal = hdrs['retry-after-ms'] ?? hdrs['Retry-After-Ms']
    if (msVal !== undefined && /^\d+(?:\.\d+)?$/.test(String(msVal).trim())) {
      return Math.min(Math.ceil(Number(msVal)), 120000)
    }
    return parseRetryAfterMs(hdrs['retry-after'] ?? hdrs['Retry-After'])
  }
  return null
}

/** Classify HTTP-level and SSE-level transient failures (distinct from DSH's native NO_HTTP_RESPONSE/TRANSPORT retry). */
export function isRetryableDirectHttpOrSseError(error) {
  if (!error || typeof error !== 'object') return false
  const code = typeof error.code === 'string' ? error.code : ''
  if (code === 'DIRECT_CONTEXT_LENGTH_EXCEEDED' || code === 'DIRECT_AUTH_SIGNED_OUT') return false
  if (code === 'DIRECT_INCOMPLETE_SSE' || code === 'DIRECT_STREAM_IDLE_TIMEOUT') return true
  const statusMatch = /^DIRECT_HTTP_STATUS_(\d{3})$/.exec(code)
  const httpStatus = statusMatch
    ? Number(statusMatch[1])
    : (Number.isInteger(error.httpStatus) ? error.httpStatus : error.providerError?.httpStatus)
  const providerSummary = `${error.providerError?.type ?? ''} ${error.providerError?.code ?? ''} ${error.providerError?.message ?? ''}`
  if (NON_RETRYABLE_QUOTA_RE.test(providerSummary)) return false
  if (Number.isInteger(httpStatus)) {
    if (httpStatus === 413) return false
    if (RETRYABLE_HTTP_STATUS.has(httpStatus)) return true
    if (httpStatus >= 400 && httpStatus < 500) return false
  }
  if (code === 'DIRECT_BACKEND_ERROR') {
    return RETRYABLE_BACKEND_RE.test(providerSummary)
  }
  return false
}

export function isRetryableDirectTransportError(error) {
  if (isRetryableDirectHttpOrSseError(error)) return true
  if (!error || typeof error !== 'object') return false
  if (error.code === 'TRANSPORT' || error.transportFailure?.phase === 'NO_HTTP_RESPONSE') return true
  const causeCode = error.cause?.code ?? error.transportFailure?.code
  if (typeof causeCode === 'string' && TRANSIENT_TRANSPORT_CODES.has(causeCode)) return true
  return false
}

/** A rejection before fetch returns has no HTTP receipt. Keep its financial outcome unknown. */
export async function fetchDirectModel(request, options) {
  try {
    const response = await fetch(request.endpoint, { redirect: 'error', ...options })
    request.httpStatus = response.status
    request.serverRequestId = response.headers.get('x-request-id')?.slice(0, 1024) ?? null
    return response
  } catch (error) {
    if (options.signal?.aborted || !(error instanceof TypeError) || error.message !== 'fetch failed') throw error
    const causes = [error.cause], seen = new Set(), codes = new Set()
    while (causes.length) {
      const cause = causes.pop()
      if (!cause || typeof cause !== 'object' || seen.has(cause)) continue
      seen.add(cause)
      if (typeof cause.code === 'string' && /^[A-Z0-9_]{1,64}$/.test(cause.code)) codes.add(cause.code)
      if (cause.cause) causes.push(cause.cause)
      if (cause instanceof AggregateError) causes.push(...cause.errors)
    }
    const [code] = codes
    request.transportFailure = { phase: 'NO_HTTP_RESPONSE', ...(code && { code }), ...(codes.size > 1 && { codes: [...codes] }) }
    throw new LlmError(code ? 'fetch failed (' + [...codes].join(', ') + ')' : 'fetch failed', 'TRANSPORT', { cause: error })
  }
}

export function lookupProviderRetryPolicy(llm, provider) {
  if (!llm || !provider || typeof llm.providerRetryPolicy !== 'function') return null
  if (typeof llm.listProviders === 'function' && !llm.listProviders().some(route => route.id === provider)) {
    return null
  }
  try {
    return llm.providerRetryPolicy(provider) ?? null
  } catch (error) {
    if (error?.code === 'NO_ADAPTER') return null
    throw error
  }
}

/** Drive DSH's retry plugin with a private event stream for this logical Direct request.
 * Parent and sibling steps have independent retry budgets. Persist the native schedule
 * before its wait and the start event before attempting another physical request. */
export function modelTransportRetry(ctx, defaultProvider, defaultSignal, defaultPersist) {
  let session
  return async (receipt, error, callOptions = {}) => {
    const provider = callOptions.provider ?? defaultProvider
    const signal = callOptions.signal ?? defaultSignal
    const persist = callOptions.persist ?? defaultPersist
    const effectiveSignal = signal ?? new AbortController().signal
    if (!provider || receipt?.transportFailure?.phase !== 'NO_HTTP_RESPONSE' || error?.code !== 'TRANSPORT' || effectiveSignal.aborted) return false
    const llm = ctx?.get?.('llm'), projections = ctx?.get?.('sessionProjections')
    if (!projections || !llm?.listProviders?.().some(route => route.id === provider)) return false
    session ??= createSessionCompat(randomUUID(), [], undefined, 0, { ctx, projectionRegistry: projections })
    if (projections.stateOf(session, 'llmRetry') === undefined) return false
    const policy = lookupProviderRetryPolicy(llm, provider)
    if (!policy) return false
    const { apply } = await import('@deepseek-ai/dsh-llm-retry')
    let recover
    // Use the installed scheduler, including its cancellable timer, jitter and own
    // projection. Only its two request-retry events are written to this receipt.
    const retryEffect = createRetryPluginEffect(ctx, {
      session,
      projections,
      signal: effectiveSignal,
      retryApply: apply,
      onRecover: listener => { recover = listener },
    })
    await apply(retryEffect.pluginCtx)
    const agent = { session: { append(type, data) {
      const event = session.append(type, data)
      receipt.retryEvents ??= []
      receipt.retryEvents.push(event)
      persist?.()
      return event
    } } }
    try {
      const decision = await recover({ agent, turn: 1, step: receipt.logicalStep ?? receipt.taskOrdinal ?? receipt.beforeTaskOrdinal ?? 1,
        provider, failure: error.failure, retryPolicy: policy, signal: effectiveSignal }, async () => undefined)
      effectiveSignal.throwIfAborted()
      return decision?.kind === 'retry'
    } finally { await retryEffect.dispose() }
  }
}

/** Match RFC 9110 exact case-insensitive media type `text/event-stream` (ignoring parameters). */
export function isEventStreamContentType(contentType) {
  if (typeof contentType !== 'string') return false
  return contentType.split(';', 1)[0].trim().toLowerCase() === 'text/event-stream'
}

/** Parse bounded OpenAI/llama SSE. A partial stream is never a successful answer. */
export async function readCompletion(response, { signal = new AbortController().signal, model, direct = {}, maxResponseBytes, onProgress, onDelta } = {}) {
  if (!response.ok || !isEventStreamContentType(response.headers.get('content-type'))) {
    const chunks = [], reader = response.body?.getReader()
    let bytes = 0, timer, truncated = false
    try {
      while (reader) {
        signal.throwIfAborted()
        const pending = reader.read()
        const item = direct.streamIdleTimeoutMs === undefined ? await pending : await Promise.race([pending,
          new Promise((_, reject) => { timer = setTimeout(() => reject(Object.assign(Error('DIRECT_STREAM_IDLE_TIMEOUT'), { code: 'DIRECT_STREAM_IDLE_TIMEOUT' })), direct.streamIdleTimeoutMs) })])
        clearTimeout(timer)
        if (item.done) break
        const remaining = 65536 - bytes
        chunks.push(Buffer.from(item.value).subarray(0, remaining)); bytes += Math.min(remaining, item.value.length)
        if (bytes >= 65536) { truncated = true; break }
      }
    } finally { clearTimeout(timer); await reader?.cancel().catch(() => {}); reader?.releaseLock() }
    const body = Buffer.concat(chunks).toString('utf8')
    let supplied
    try { supplied = JSON.parse(body).error } catch {}
    const retryAfterMs = parseRetryAfterMs(response.headers.get('retry-after'))
      ?? extractProviderRetryAfterMs(supplied)
    const providerError = { httpStatus: response.status, type: supplied?.type, code: supplied?.code,
      message: String(supplied?.message ?? body).slice(0, 4096), bodyTruncated: truncated || body.length > 4096,
      ...(retryAfterMs !== null ? { retryAfterMs } : {}) }
    const overflow = [400, 413].includes(response.status) && (supplied?.code === 'context_length_exceeded'
      || /maximum context length is \d+ tokens/i.test(providerError.message)
      || directProtocol(direct) === 'messages' && isContextWindowExceededError(`${supplied?.type ?? ''} ${supplied?.code ?? ''} ${providerError.message}`))
    const code = overflow ? 'DIRECT_CONTEXT_LENGTH_EXCEEDED' : response.ok ? 'DIRECT_EXPECTED_SSE' : `DIRECT_HTTP_STATUS_${response.status}`
    throw Object.assign(Error(code), { code, httpStatus: response.status, providerError,
      ...(retryAfterMs !== null ? { retryAfterMs } : {}),
      directReceipt: { httpStatus: response.status, responseRejected: !response.ok, terminated: false } })
  }
  if (directProtocol(direct) === 'messages') return readMessages(response, { signal, model, direct, maxResponseBytes, onProgress, onDelta })
  const decoder = new TextDecoder('utf-8', { fatal: true }), calls = new Map()
  let bytes = 0, done = false, finish = null, text = '', reasoning = '', usage = null, responseId = null
  try {
  const consume = lines => {
    const data = lines.filter(line => line.startsWith('data:')).map(line => line.slice(5).trimStart()).join('\n')
    if (!data) return
    if (done) fail('DIRECT_DATA_AFTER_DONE')
    if (data === '[DONE]') { if (finish === null) fail('DIRECT_DONE_WITHOUT_FINISH'); done = true; return }
    let event
    try { event = JSON.parse(data) } catch { fail('DIRECT_INVALID_SSE_JSON') }
    if (event.error) {
      const supplied = typeof event.error === 'object' && event.error !== null ? event.error : { message: String(event.error) }
      const message = String(supplied.message ?? '').slice(0, 4096)
      const retryAfterMs = extractProviderRetryAfterMs(supplied)
      const overflow = supplied.code === 'context_length_exceeded' || /maximum context length is \d+ tokens/i.test(message)
      const code = overflow ? 'DIRECT_CONTEXT_LENGTH_EXCEEDED' : 'DIRECT_BACKEND_ERROR'
      throw Object.assign(Error(code), {
        code,
        httpStatus: response.status,
        providerError: {
          httpStatus: response.status,
          type: supplied.type,
          code: supplied.code,
          message,
          ...(retryAfterMs !== null ? { retryAfterMs } : {}),
        },
        ...(retryAfterMs !== null ? { retryAfterMs } : {}),
      })
    }
    if (event.model !== undefined && event.model !== model && !direct.responseModelAliases.includes(event.model)) fail('DIRECT_RESPONSE_MODEL_MISMATCH')
    if (event.id !== undefined) {
      if (typeof event.id !== 'string' || !event.id.length || event.id.length > 1024 || responseId !== null && responseId !== event.id) fail('DIRECT_RESPONSE_ID_CHANGED')
      responseId = event.id
    }
    if (event.usage) usage = checkUsage(event.usage)
    if (!Array.isArray(event.choices)) fail('DIRECT_INVALID_CHOICES')
    if (event.choices.length > 1) fail('DIRECT_MULTIPLE_CHOICES_UNSUPPORTED')
    for (const choice of event.choices) {
      if (choice.index !== 0) fail('DIRECT_INVALID_CHOICE_INDEX')
      const delta = choice.delta ?? {}
      if (delta.role !== undefined && delta.role !== 'assistant') fail('DIRECT_INVALID_RESPONSE_ROLE')
      if (delta.function_call !== undefined) fail('DIRECT_LEGACY_FUNCTION_CALL_UNSUPPORTED')
      for (const field of ['content', 'reasoning_content', 'reasoning']) {
        if (delta[field] !== undefined && delta[field] !== null && typeof delta[field] !== 'string') fail('DIRECT_NON_TEXT_RESPONSE_UNSUPPORTED')
      }
      if (finish !== null && (delta.content || delta.reasoning_content || delta.reasoning || delta.tool_calls?.length)) fail('DIRECT_CONTENT_AFTER_FINISH')
      text += delta.content ?? ''; reasoning += delta.reasoning_content ?? delta.reasoning ?? ''
      for (const part of delta.tool_calls ?? []) {
        if (!Number.isSafeInteger(part.index) || part.index < 0 || part.type !== undefined && part.type !== 'function') fail('DIRECT_INVALID_TOOL_FRAGMENT')
        const call = calls.get(part.index) ?? { id: '', type: 'function', function: { name: '', arguments: '' } }
        if (part.id !== undefined) {
          if (typeof part.id !== 'string' || call.id && call.id !== part.id) fail('DIRECT_TOOL_CALL_ID_CHANGED')
          call.id = part.id
        }
        if (part.function?.name !== undefined) {
          if (typeof part.function.name !== 'string') fail('DIRECT_INVALID_TOOL_NAME')
          call.function.name += part.function.name
        }
        if (part.function?.arguments !== undefined) {
          if (typeof part.function.arguments !== 'string') fail('DIRECT_INVALID_TOOL_ARGUMENTS')
          call.function.arguments += part.function.arguments
        }
        if (call.id.length > 128 || call.function.name.length > 128) fail('DIRECT_TOOL_FRAGMENT_LIMIT')
        calls.set(part.index, call)
      }
      // Observation follows validation and cannot change request execution.
      try { onDelta?.({ text: delta.content ?? '', reasoning: delta.reasoning_content ?? delta.reasoning ?? '', tools: delta.tool_calls ?? [] }) } catch {}
      if (choice.finish_reason !== null && choice.finish_reason !== undefined) {
        if (finish !== null) fail('DIRECT_DUPLICATE_FINISH')
        finish = choice.finish_reason
      }
    }
    onProgress?.({ responseId, usage, finish, outputBytes: Buffer.byteLength(text) + Buffer.byteLength(reasoning)
      + [...calls.values()].reduce((sum, call) => sum + Buffer.byteLength(call.function.name) + Buffer.byteLength(call.function.arguments) + 16, 0) })
  }
  const sse = createSseEventParser(consume)
  const reader = response.body.getReader()
  let idleTimer
  const abortRead = () => { void reader.cancel(signal.reason).catch(() => {}) }
  signal.addEventListener('abort', abortRead, { once: true })
  try {
    for (;;) {
      signal.throwIfAborted()
      const pending = reader.read()
      const part = direct.streamIdleTimeoutMs === undefined ? await pending : await Promise.race([
        pending, new Promise((_, reject) => { idleTimer = setTimeout(() => reject(Object.assign(Error('DIRECT_STREAM_IDLE_TIMEOUT'), { code: 'DIRECT_STREAM_IDLE_TIMEOUT' })), direct.streamIdleTimeoutMs) }),
      ])
      clearTimeout(idleTimer)
      signal.throwIfAborted()
      if (part.done) break
      const chunk = part.value
      bytes += chunk.length
      if (maxResponseBytes !== null && bytes > maxResponseBytes) fail('DIRECT_RESPONSE_BYTE_LIMIT')
      sse.push(decoder.decode(chunk, { stream: true }))
    }
    const tail = decoder.decode()
    if (tail) sse.push(tail)
    sse.finish()
  } finally {
    clearTimeout(idleTimer); signal.removeEventListener('abort', abortRead)
    await reader.cancel().catch(() => {})
    reader.releaseLock()
  }
  if (!done || finish === null) fail('DIRECT_INCOMPLETE_SSE')
  if (!['stop', 'tool_calls'].includes(finish)) fail('DIRECT_REPORT_DID_NOT_STOP_NORMALLY')
  const toolCalls = [...calls.entries()].sort(([a], [b]) => a - b).map(([index, call], i) => {
    if (index !== i || !/^[a-zA-Z0-9_-]{1,128}$/.test(call.function.name) || !call.id) fail('DIRECT_INVALID_TOOL_CALL')
    return call
  })
  if ((finish === 'tool_calls') !== (toolCalls.length > 0)) fail('DIRECT_TOOL_FINISH_MISMATCH')
  // Flash may choose an empty reasoning turn even with thinking enabled. Keep
  // an explicit empty string on replay; never invent or require nonempty text.
  return { message: { role: 'assistant', content: text || null, ...(direct.api === 'deepseek' || reasoning ? { reasoning_content: reasoning } : {}), ...(toolCalls.length ? { tool_calls: toolCalls } : {}) },
    text, reasoning, usage, finish, responseId, responseBytes: bytes }
  } catch (error) {
    error.directReceipt = { responseId, usage, responseBytes: bytes, finish, terminated: done, reasoningCharacters: reasoning.length }
    throw error
  }
}
