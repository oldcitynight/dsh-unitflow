// SPDX-License-Identifier: GPL-3.0-only
import { fail } from 'unitflow-core/engine/core.mjs'
import { isContextWindowExceededError } from '@deepseek-ai/dsh-llm'

/**
 * Incremental WHATWG EventSource line & event framer.
 * Handles \r\n, \n, and standalone \r across arbitrary chunk boundaries,
 * dispatches events strictly on blank lines, and discards any unterminated
 * trailing event at EOF.
 */
export function createSseEventParser(onEvent) {
  let line = ''
  let pendingCR = false
  let eventLines = []

  const finishLine = () => {
    if (line === '') {
      if (eventLines.length > 0) {
        const frame = eventLines
        eventLines = []
        onEvent(frame)
      }
    } else {
      eventLines.push(line)
      line = ''
    }
  }

  return {
    push(chunk) {
      let start = 0
      const len = chunk.length
      for (let i = 0; i < len; i++) {
        const ch = chunk.charCodeAt(i)
        if (pendingCR) {
          pendingCR = false
          if (ch === 0x0a) {
            start = i + 1
            continue
          }
        }
        if (ch === 0x0a) {
          if (i > start) line += chunk.slice(start, i)
          finishLine()
          start = i + 1
        } else if (ch === 0x0d) {
          if (i > start) line += chunk.slice(start, i)
          finishLine()
          pendingCR = true
          start = i + 1
        }
      }
      if (start < len) {
        line += chunk.slice(start)
      }
    },
    finish() {
      // Per WHATWG EventSource spec, events dispatch only on blank lines;
      // any incomplete trailing line or event at EOF MUST be discarded.
      line = ''
      pendingCR = false
      eventLines = []
    },
  }
}

/** Strict Messages SSE decoding with the same terminal and replay semantics as
 * native DSH. The result stays in the executor's private history representation.
 */
export async function readMessages(response, { signal = new AbortController().signal, model, direct = {}, maxResponseBytes, onProgress, onDelta } = {}) {
  const blocks = new Map(), counts = {}, decoder = new TextDecoder('utf-8', { fatal: true })
  let started = false, done = false, finish = null, responseId = null, bytes = 0, text = '', reasoning = '', usage = null
  const invalid = detail => fail('DIRECT_MESSAGES_INVALID_STREAM', { reason: detail })
  const string = value => typeof value === 'string' ? value : invalid('Expected a string')
  const object = value => value !== null && typeof value === 'object' && !Array.isArray(value) ? value : invalid('Expected an object')
  const updateUsage = raw => {
    object(raw)
    for (const key of ['input_tokens', 'output_tokens', 'cache_read_input_tokens', 'cache_creation_input_tokens']) {
      if (raw[key] === undefined) continue
      if (!Number.isSafeInteger(raw[key]) || raw[key] < 0) invalid('Invalid usage field ' + key)
      counts[key] = raw[key]
    }
    const hit = counts.cache_read_input_tokens ?? 0, miss = (counts.input_tokens ?? 0) + (counts.cache_creation_input_tokens ?? 0)
    // Messages input_tokens excludes cache reads and writes; OpenAI-compatible
    // prompt_tokens includes both. Never bill a cached token twice.
    usage = { prompt_tokens: miss + hit, completion_tokens: counts.output_tokens ?? 0,
      total_tokens: miss + hit + (counts.output_tokens ?? 0), prompt_cache_hit_tokens: hit, prompt_cache_miss_tokens: miss }
  }
  const emit = delta => { try { onDelta?.(delta) } catch {} }
  const progress = () => onProgress?.({ responseId, usage, finish,
    outputBytes: Buffer.byteLength(text) + Buffer.byteLength(reasoning) + [...blocks.values()].reduce((n, b) =>
      n + (b.type === 'tool_use' ? Buffer.byteLength(b.name) + Buffer.byteLength(b.json || JSON.stringify(b.input)) + 16 : 0), 0) })
  const consume = lines => {
    const data = lines.filter(line => line.startsWith('data:')).map(line => line.slice(5).trimStart()).join('\n')
    if (!data) return
    if (done) fail('DIRECT_DATA_AFTER_DONE')
    let event
    try { event = JSON.parse(data) } catch { fail('DIRECT_INVALID_SSE_JSON') }
    object(event)
    const name = lines.findLast(line => line.startsWith('event:'))?.slice(6).trim()
    if (typeof event.type !== 'string' || name && name !== event.type) invalid('Event type mismatch')
    if (event.type === 'error') {
      const error = object(event.error), message = String(error.message ?? '').slice(0, 4096)
      const overflow = isContextWindowExceededError(`${error.type ?? ''} ${error.code ?? ''} ${message}`)
      const code = overflow ? 'DIRECT_CONTEXT_LENGTH_EXCEEDED' : 'DIRECT_BACKEND_ERROR'
      const rawMs = error.retry_after_ms ?? error.retryAfterMs
      const rawSec = error.retry_after ?? error.retryAfter ?? error.resets_in_seconds
      const retryAfterMs = typeof rawMs === 'number' && Number.isFinite(rawMs) && rawMs >= 0
        ? Math.min(Math.round(rawMs), 120000)
        : (typeof rawSec === 'number' && Number.isFinite(rawSec) && rawSec >= 0 ? Math.min(Math.round(rawSec * 1000), 120000) : null)
      throw Object.assign(Error(code), {
        code,
        httpStatus: response.status,
        providerError: {
          httpStatus: response.status,
          type: error.type,
          code: error.code,
          message,
          ...(retryAfterMs !== null ? { retryAfterMs } : {}),
        },
        ...(retryAfterMs !== null ? { retryAfterMs } : {}),
      })
    }
    if (event.type === 'ping') return
    if (event.type === 'message_start') {
      if (started) invalid('Duplicate message_start')
      const message = object(event.message)
      responseId = string(message.id)
      if (!responseId || responseId.length > 1024) invalid('Invalid response ID')
      if (message.role !== 'assistant') fail('DIRECT_INVALID_RESPONSE_ROLE')
      if (message.model !== model && !direct.responseModelAliases?.includes(message.model)) fail('DIRECT_RESPONSE_MODEL_MISMATCH')
      if (!Array.isArray(message.content) || message.content.length) invalid('Initial content must be empty')
      updateUsage(message.usage); started = true; progress(); return
    }
    if (!started) invalid('Event precedes message_start')
    if (event.type.startsWith('content_block_')) {
      if (!Number.isSafeInteger(event.index) || event.index < 0) invalid('Invalid block index')
      let block = blocks.get(event.index)
      if (event.type === 'content_block_start') {
        if (block || finish !== null) invalid('Repeated or late block')
        const value = object(event.content_block)
        if (!['text', 'thinking', 'tool_use'].includes(value.type)) invalid('Unsupported block type')
        block = { type: value.type, closed: false }
        if (value.type === 'text') { block.text = string(value.text); text += block.text; emit({ text: block.text, reasoning: '', tools: [] }) }
        if (value.type === 'thinking') {
          block.thinking = string(value.thinking); reasoning += block.thinking
          if (value.signature !== undefined) block.signature = string(value.signature)
          emit({ text: '', reasoning: block.thinking, tools: [] })
        }
        if (value.type === 'tool_use') {
          block.id = string(value.id); block.name = string(value.name); block.input = object(value.input); block.json = ''
          block.toolIndex = [...blocks.values()].filter(row => row.type === 'tool_use').length
          if (!block.id || block.id.length > 128 || !/^[a-zA-Z0-9_-]{1,128}$/.test(block.name)
              || [...blocks.values()].some(row => row.id === block.id)) fail('DIRECT_INVALID_TOOL_CALL')
          emit({ text: '', reasoning: '', tools: [{ index: block.toolIndex, id: block.id, type: 'function', function: { name: block.name, arguments: '' } }] })
        }
        blocks.set(event.index, block)
      } else {
        if (!block || block.closed || finish !== null) invalid('Delta or stop without an open block')
        if (event.type === 'content_block_stop') block.closed = true
        else if (event.type === 'content_block_delta') {
          const delta = object(event.delta)
          if (delta.type === 'text_delta' && block.type === 'text') {
            const part = string(delta.text); block.text += part; text += part; emit({ text: part, reasoning: '', tools: [] })
          } else if (delta.type === 'thinking_delta' && block.type === 'thinking') {
            const part = string(delta.thinking); block.thinking += part; reasoning += part; emit({ text: '', reasoning: part, tools: [] })
          } else if (delta.type === 'signature_delta' && block.type === 'thinking') block.signature = (block.signature ?? '') + string(delta.signature)
          else if (delta.type === 'input_json_delta' && block.type === 'tool_use') {
            const part = string(delta.partial_json); block.json += part
            emit({ text: '', reasoning: '', tools: [{ index: block.toolIndex, id: block.id, function: { arguments: part } }] })
          } else invalid('Delta does not match its block type')
        } else invalid('Unknown content event')
      }
    } else if (event.type === 'message_delta') {
      const delta = object(event.delta)
      if (delta.stop_reason != null) {
        if (finish !== null) fail('DIRECT_DUPLICATE_FINISH')
        if ([...blocks.values()].some(block => !block.closed)) invalid('Finish before block settlement')
        finish = { end_turn: 'stop', stop_sequence: 'stop', tool_use: 'tool_calls', max_tokens: 'length' }[delta.stop_reason]
        if (!finish) invalid('Unsupported stop reason')
      }
      if (event.usage) updateUsage(event.usage)
    } else if (event.type === 'message_stop') {
      if (finish === null || [...blocks.values()].some(block => !block.closed)) invalid('Unsettled message_stop')
      done = true
    } else invalid('Unsupported event type')
    progress()
  }
  const sse = createSseEventParser(consume)
  const reader = response.body.getReader()
  let timer
  const abort = () => { void reader.cancel(signal.reason).catch(() => {}) }
  signal.addEventListener('abort', abort, { once: true })
  try {
    for (;;) {
      signal.throwIfAborted()
      const pending = reader.read()
      const part = direct.streamIdleTimeoutMs === undefined ? await pending : await Promise.race([pending,
        new Promise((_, reject) => { timer = setTimeout(() => reject(Object.assign(Error('DIRECT_STREAM_IDLE_TIMEOUT'), { code: 'DIRECT_STREAM_IDLE_TIMEOUT' })), direct.streamIdleTimeoutMs) })])
      clearTimeout(timer); signal.throwIfAborted()
      if (part.done) break
      bytes += part.value.length
      if (maxResponseBytes !== null && bytes > maxResponseBytes) fail('DIRECT_RESPONSE_BYTE_LIMIT')
      sse.push(decoder.decode(part.value, { stream: true }))
    }
    const tail = decoder.decode()
    if (tail) sse.push(tail)
    sse.finish()
    if (!done || finish === null) fail('DIRECT_INCOMPLETE_SSE')
    if (!['stop', 'tool_calls'].includes(finish)) fail('DIRECT_REPORT_DID_NOT_STOP_NORMALLY')
    if (!blocks.size) fail('DIRECT_MESSAGES_EMPTY_RESPONSE')
    const toolCalls = [...blocks.values()].filter(block => block.type === 'tool_use').map(block => ({ id: block.id, type: 'function',
      function: { name: block.name, arguments: block.json || JSON.stringify(block.input) } }))
    if ((finish === 'tool_calls') !== Boolean(toolCalls.length)) fail('DIRECT_TOOL_FINISH_MISMATCH')
    const replay = [...blocks.values()].map(({ closed, json, toolIndex, ...block }) => block)
    return { message: { role: 'assistant', content: text || null, reasoning_content: reasoning,
      messagesReplay: { version: 1, blocks: replay }, ...(toolCalls.length ? { tool_calls: toolCalls } : {}) },
      text, reasoning, usage, providerUsage: { protocol: 'messages', ...counts }, finish, responseId, responseBytes: bytes }
  } catch (error) {
    error.directReceipt = { responseId, usage, providerUsage: { protocol: 'messages', ...counts }, responseBytes: bytes, finish, terminated: done, reasoningCharacters: reasoning.length }
    throw error
  } finally {
    clearTimeout(timer); signal.removeEventListener('abort', abort)
    await reader.cancel().catch(() => {}); reader.releaseLock()
  }
}
