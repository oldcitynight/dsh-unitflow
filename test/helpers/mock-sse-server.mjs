// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'

/**
 * Create a clean temporary workspace with separate projectRoot, storageRoot, and
 * workflow directory (satisfying both FileGraphStore/openWorkflowStorage and
 * direct-runtime private path isolation).
 */
function forceRemoveTree(target) {
  if (process.platform !== 'win32') {
    fs.rmSync(target, { recursive: true, force: true })
    return
  }
  const removeNow = () => {
    const walk = dir => {
      try { fs.chmodSync(dir, 0o700) } catch {}
      let entries = []
      try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
      for (const e of entries) {
        if (e.isSymbolicLink()) continue
        const p = path.join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else { try { fs.chmodSync(p, 0o600) } catch {} }
      }
    }
    const st = fs.lstatSync(target, { throwIfNoEntry: false })
    if (st && !st.isSymbolicLink()) {
      if (st.isDirectory()) walk(target)
      else { try { fs.chmodSync(target, 0o600) } catch {} }
    }
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  }
  try {
    removeNow()
  } catch (err) {
    if (err && (err.code === 'EPERM' || err.code === 'EBUSY')) {
      setTimeout(() => { try { removeNow() } catch {} }, 25).unref()
      process.once('exit', () => { try { removeNow() } catch {} })
      return
    }
    throw err
  }
}

export function createTempWorkspace(prefix = 'dsh-unitflow-test-') {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  const realBase = fs.realpathSync(base)
  const projectRoot = path.join(realBase, 'project')
  const storageRoot = path.join(realBase, 'storage')
  const directory = path.join(storageRoot, 'workflow')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(storageRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  return {
    base: realBase,
    projectRoot,
    storageRoot,
    directory,
    cleanup() {
      forceRemoveTree(realBase)
    },
  }
}

/**
 * Format an OpenAI-compatible SSE stream response matching dsh-unitflow's
 * direct-http.mjs strict parser.
 */
export function writeOpenAiSse(res, { id, model, text = '', reasoning = '', toolCalls = [], finish, usage } = {}) {
  const resolvedFinish = finish ?? (toolCalls.length > 0 ? 'tool_calls' : 'stop')
  const responseId = id ?? `chatcmpl_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache',
    connection: 'close',
    'x-request-id': `req_${responseId}`,
  })
  const send = payload => res.write(`data: ${JSON.stringify(payload)}\n\n`)
  if (reasoning) {
    send({
      id: responseId,
      model,
      choices: [{ index: 0, delta: { role: 'assistant', reasoning_content: reasoning }, finish_reason: null }],
    })
  }
  if (text) {
    send({
      id: responseId,
      model,
      choices: [{ index: 0, delta: { role: 'assistant', content: text }, finish_reason: null }],
    })
  }
  if (toolCalls.length > 0) {
    send({
      id: responseId,
      model,
      choices: [{
        index: 0,
        delta: {
          role: 'assistant',
          tool_calls: toolCalls.map((call, index) => ({
            index,
            id: call.id,
            type: 'function',
            function: {
              name: call.name,
              arguments: typeof call.arguments === 'string' ? call.arguments : JSON.stringify(call.arguments ?? {}),
            },
          })),
        },
        finish_reason: null,
      }],
    })
  }
  send({
    id: responseId,
    model,
    choices: [{ index: 0, delta: {}, finish_reason: resolvedFinish }],
    usage: usage ?? { prompt_tokens: 120, completion_tokens: 45, total_tokens: 165 },
  })
  res.write('data: [DONE]\n\n')
  res.end()
}

/**
 * Start a real local node:http SSE mock LLM server on an ephemeral 127.0.0.1 port.
 */
export async function startMockSseServer(handler) {
  const requests = []
  const server = http.createServer(async (req, res) => {
    try {
      const chunks = []
      for await (const chunk of req) chunks.push(chunk)
      const rawBody = Buffer.concat(chunks).toString('utf8')
      const body = rawBody ? JSON.parse(rawBody) : null
      const entry = {
        method: req.method,
        url: req.url,
        headers: req.headers,
        body,
      }
      requests.push(entry)
      const reply = await handler(body, entry, requests.length)
      if (reply && typeof reply === 'object' && reply.raw === true) {
        reply.write(res)
        return
      }
      writeOpenAiSse(res, {
        model: body?.model ?? 'mock-model',
        ...(reply ?? {}),
      })
    } catch (error) {
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: { message: error?.message ?? String(error), type: 'mock_server_error' } }))
      } else {
        res.end()
      }
    }
  })

  server.keepAliveTimeout = 60_000
  server.headersTimeout = 65_000

  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject)
      resolve()
    })
  })
  const address = server.address()
  const endpoint = `http://127.0.0.1:${address.port}/v1/chat/completions`

  return {
    server,
    endpoint,
    requests,
    async close() {
      await new Promise(resolve => {
        server.close(() => resolve())
        server.closeAllConnections?.()
      })
    },
  }
}

/**
 * Identify which UnitFlowCore role issued an OpenAI-compatible request body.
 */
export function detectRoleFromRequest(body) {
  const messages = body?.messages ?? []
  const system = String(messages[0]?.content ?? '')
  const user = String(messages[1]?.content ?? '')
  if (system.includes('<direct_host_facts>') || user.includes('DYNAMIC_CONTEXT_TASK_PROTOCOL')) {
    return 'executor'
  }
  let parsedUser = null
  try { parsedUser = JSON.parse(user) } catch {}
  if (parsedUser && typeof parsedUser === 'object') {
    if (parsedUser.unit && parsedUser.scope && Array.isArray(parsedUser.ancestors)) return 'unit_router'
    if (parsedUser.report && parsedUser.criteria && parsedUser.executionFacts) return 'result_check'
    if (parsedUser.reports && parsedUser.outcome && parsedUser.taskGraph) return 'task_reporter'
    if (parsedUser.proposal && parsedUser.ruleDrafts !== undefined) return 'reviewer'
    if (parsedUser.draft && parsedUser.rules !== undefined) return 'reviewer'
    if (parsedUser.taskGraph && parsedUser.contextGraph && !parsedUser.reports) return 'reviewer'
    if (parsedUser.blueprint && parsedUser.scope) return 'unit_planner'
    if (parsedUser.reports && parsedUser.scope && parsedUser.goalCoverage === undefined) return 'unit_audit'
  }
  if (/independent.*audit|rule.*audit|review.*submission/i.test(system)) return 'reviewer'
  if (/result_check|acceptance/i.test(system)) return 'result_check'
  if (/task_reporter|final report/i.test(system)) return 'task_reporter'
  if (/unit_router|PLAN.*EXECUTE/i.test(system)) return 'unit_router'
  return 'unknown'
}
