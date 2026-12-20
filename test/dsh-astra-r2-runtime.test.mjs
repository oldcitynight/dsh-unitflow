// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { MockAgent, getGlobalDispatcher, setGlobalDispatcher } from 'undici'
import { Context } from '@deepseek-ai/cordis'
import Llm, { LlmError } from '@deepseek-ai/dsh-llm'
import { SessionsPlugin as Sessions } from '../compat/dsh-shims.mjs'
import Projections from '@deepseek-ai/dsh-session-projection'
import * as LlmRetry from '@deepseek-ai/dsh-llm-retry'
import { DIRECTORY_SNAPSHOT_TOOL } from 'unitflow-core/engine/evidence/directory-digest.mjs'
import { createDshLlmAdapter } from '../adapter/llm-adapter.mjs'
import { createDshWorkspaceAdapter } from '../adapter/tools-adapter.mjs'
import { createDirectHost } from '../host.mjs'
import { buildClientBundle } from '../scripts/build-client.mjs'
import { loadLines, packLines, resolveSelectedLines } from '../scripts/pack-line.mjs'
import { createTempWorkspace, startMockSseServer } from './helpers/mock-sse-server.mjs'

const PACKAGE_ROOT = path.resolve(fileURLToPath(new URL('../', import.meta.url)))

async function createRetryCordisContext(providers) {
  const ctx = new Context()
  await ctx.plugin(Sessions)
  await ctx.plugin(Projections)
  await ctx.plugin(Llm)
  ctx.provide('agents', {})
  await ctx.plugin(LlmRetry)
  for (const [id, retryPolicy] of Object.entries(providers)) {
    const meta = (provider, model) => ({ provider, id: model, name: model, context: { contextWindow: 65536 }, defaultMaxTokens: 4096 })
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

function messagesSseBody(text = 'hello from messages', model = 'deepseek-chat') {
  const frames = [
    `event: message_start\ndata: ${JSON.stringify({
      type: 'message_start',
      message: {
        id: 'msg_r2_1',
        type: 'message',
        role: 'assistant',
        model,
        content: [],
        stop_reason: null,
        usage: { input_tokens: 12, output_tokens: 0 },
      },
    })}\n\n`,
    `event: content_block_start\ndata: ${JSON.stringify({
      type: 'content_block_start',
      index: 0,
      content_block: { type: 'text', text: '' },
    })}\n\n`,
    `event: content_block_delta\ndata: ${JSON.stringify({
      type: 'content_block_delta',
      index: 0,
      delta: { type: 'text_delta', text },
    })}\n\n`,
    `event: content_block_stop\ndata: ${JSON.stringify({
      type: 'content_block_stop',
      index: 0,
    })}\n\n`,
    `event: message_delta\ndata: ${JSON.stringify({
      type: 'message_delta',
      delta: { stop_reason: 'end_turn', stop_sequence: null },
      usage: { output_tokens: 4 },
    })}\n\n`,
    `event: message_stop\ndata: ${JSON.stringify({ type: 'message_stop' })}\n\n`,
  ]
  return frames.join('')
}

function chatCompletionsSseBody(text = 'hello from chat', model = 'deepseek-chat') {
  return [
    `data: ${JSON.stringify({
      id: 'chatcmpl_r2_1',
      model,
      choices: [{ index: 0, delta: { role: 'assistant', content: text }, finish_reason: null }],
    })}\n\n`,
    `data: ${JSON.stringify({
      id: 'chatcmpl_r2_1',
      model,
      choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
      usage: { prompt_tokens: 10, completion_tokens: 3, total_tokens: 13 },
    })}\n\n`,
    'data: [DONE]\n\n',
  ].join('')
}

function copyMinimalPackRoot(tmpBase) {
  const tmpPkg = path.join(tmpBase, 'pkg')
  fs.mkdirSync(tmpPkg, { recursive: true })
  const basePkg = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'package.json'), 'utf8'))
  const entriesToCopy = new Set([...(basePkg.files ?? []), 'package.json', 'LICENSE', 'README.md', 'scripts'])
  for (const pattern of entriesToCopy) {
    if (pattern.startsWith('*.')) {
      const ext = pattern.slice(1)
      for (const entry of fs.readdirSync(PACKAGE_ROOT, { withFileTypes: true })) {
        if (entry.isFile() && entry.name.endsWith(ext)) {
          fs.copyFileSync(path.join(PACKAGE_ROOT, entry.name), path.join(tmpPkg, entry.name))
        }
      }
      continue
    }
    const src = path.join(PACKAGE_ROOT, pattern)
    if (fs.existsSync(src)) {
      fs.cpSync(src, path.join(tmpPkg, pattern), { recursive: true })
    }
  }
  return tmpPkg
}

// ============================================================================
// 1. [R2 P1 #10] DeepSeek Messages route & complete() canonical wire endpoint
// ============================================================================

test('R2 P1 #10: DeepSeek api with official /v1/chat/completions or /chat/completions canonicalizes to /anthropic/v1/messages in both resolveRoute() and complete(), while chat-completions keeps /v1/chat/completions', async () => {
  const ws = createTempWorkspace('astra-r2-deepseek-endpoint-')
  const prevDispatcher = getGlobalDispatcher()
  const mockAgent = new MockAgent()
  mockAgent.disableNetConnect()
  const savedEnv = {
    HTTP_PROXY: process.env.HTTP_PROXY,
    HTTPS_PROXY: process.env.HTTPS_PROXY,
    http_proxy: process.env.http_proxy,
    https_proxy: process.env.https_proxy,
    SSL_CERT_FILE: process.env.SSL_CERT_FILE,
    TEST_DS_API_KEY: process.env.TEST_DS_API_KEY,
  }
  delete process.env.HTTP_PROXY
  delete process.env.HTTPS_PROXY
  delete process.env.http_proxy
  delete process.env.https_proxy
  delete process.env.SSL_CERT_FILE
  process.env.TEST_DS_API_KEY = 'sk-test-r2-key'
  setGlobalDispatcher(mockAgent)

  try {
    const pool = mockAgent.get('https://api.deepseek.com')
    const captured = []
    const stubCtx = { get: () => null }

    const makeConfig = ({ endpoint, protocol = 'auto' }) => ({
      projectRoot: ws.projectRoot,
      directory: ws.directory,
      provider: 'deepseek',
      model: 'deepseek-chat',
      direct: {
        endpoint,
        api: 'deepseek',
        protocol,
        apiKeyEnv: 'TEST_DS_API_KEY',
        responseModelAliases: [],
      },
    })

    // 1. Official /v1/chat/completions and /chat/completions with protocol='auto' -> Messages + /anthropic/v1/messages
    for (const rawEndpoint of [
      'https://api.deepseek.com/v1/chat/completions',
      'https://api.deepseek.com/chat/completions',
    ]) {
      const cfg = makeConfig({ endpoint: rawEndpoint, protocol: 'auto' })
      const llm = createDshLlmAdapter({ ctx: stubCtx, config: cfg })
      llm.validateBackend(cfg)

      const route = await llm.resolveRoute({ baseConfig: cfg })
      assert.equal(route.protocol, 'messages')
      assert.equal(
        route.endpoint,
        'https://api.deepseek.com/anthropic/v1/messages',
        `resolveRoute(${rawEndpoint}) must canonicalize to /anthropic/v1/messages`,
      )

      pool.intercept({ path: '/anthropic/v1/messages', method: 'POST' }).reply(opts => {
        captured.push({ path: opts.path, headers: opts.headers, body: JSON.parse(opts.body) })
        return {
          statusCode: 200,
          data: messagesSseBody('ok-messages'),
          responseOptions: { headers: { 'content-type': 'text/event-stream; charset=utf-8', 'x-request-id': 'req_msg_1' } },
        }
      })

      const wirePayload = llm.serializeRequest(
        { model: 'deepseek-chat', messages: [{ role: 'user', content: 'ping' }], max_tokens: 128, stream: true },
        route.config,
      )
      const completed = await llm.complete(wirePayload, {
        route,
        config: route.config,
        purpose: 'task',
        signal: new AbortController().signal,
      })
      assert.equal(completed.text, 'ok-messages')
      assert.equal(completed.endpoint, 'https://api.deepseek.com/anthropic/v1/messages')
    }

    assert.equal(captured.length, 2)
    for (const hit of captured) {
      assert.equal(hit.path, '/anthropic/v1/messages')
      assert.equal(hit.headers['anthropic-version'], '2023-06-01')
      assert.equal(hit.headers['x-api-key'], 'sk-test-r2-key')
      assert.equal(hit.headers.authorization, undefined)
    }

    // 2. Even if a stale/unmigrated route.endpoint is passed directly to complete(), it STILL canonicalizes to /anthropic/v1/messages!
    {
      const cfg = makeConfig({ endpoint: 'https://api.deepseek.com/v1/chat/completions', protocol: 'messages' })
      const llm = createDshLlmAdapter({ ctx: stubCtx, config: cfg })
      let staleHit = null
      pool.intercept({ path: '/anthropic/v1/messages', method: 'POST' }).reply(opts => {
        staleHit = { path: opts.path, headers: opts.headers }
        return {
          statusCode: 200,
          data: messagesSseBody('ok-stale-route'),
          responseOptions: { headers: { 'content-type': 'text/event-stream' } },
        }
      })
      const completed = await llm.complete(
        { model: 'deepseek-chat', stream: true, max_tokens: 64, messages: [{ role: 'user', content: [{ type: 'text', text: 'hi' }] }] },
        {
          route: { protocol: 'messages', endpoint: 'https://api.deepseek.com/v1/chat/completions' },
          config: cfg,
          purpose: 'task',
          signal: new AbortController().signal,
        },
      )
      assert.equal(completed.text, 'ok-stale-route')
      assert.equal(completed.endpoint, 'https://api.deepseek.com/anthropic/v1/messages')
      assert.equal(staleHit?.path, '/anthropic/v1/messages')
      assert.equal(staleHit?.headers['anthropic-version'], '2023-06-01')
    }

    // 3. Explicit protocol: 'chat-completions' retains /v1/chat/completions and sends Chat Completions headers
    {
      const cfg = makeConfig({ endpoint: 'https://api.deepseek.com/v1/chat/completions', protocol: 'chat-completions' })
      const llm = createDshLlmAdapter({ ctx: stubCtx, config: cfg })
      const route = await llm.resolveRoute({ baseConfig: cfg })
      assert.equal(route.protocol, 'chat-completions')
      assert.equal(route.endpoint, 'https://api.deepseek.com/v1/chat/completions')

      let chatHit = null
      pool.intercept({ path: '/v1/chat/completions', method: 'POST' }).reply(opts => {
        chatHit = { path: opts.path, headers: opts.headers }
        return {
          statusCode: 200,
          data: chatCompletionsSseBody('ok-chat'),
          responseOptions: { headers: { 'content-type': 'text/event-stream' } },
        }
      })
      const completed = await llm.complete(
        { model: 'deepseek-chat', stream: true, messages: [{ role: 'user', content: 'hi' }] },
        { route, config: route.config, purpose: 'task', signal: new AbortController().signal },
      )
      assert.equal(completed.text, 'ok-chat')
      assert.equal(completed.endpoint, 'https://api.deepseek.com/v1/chat/completions')
      assert.equal(chatHit?.path, '/v1/chat/completions')
      assert.equal(chatHit?.headers['anthropic-version'], undefined)
      assert.equal(chatHit?.headers.authorization, 'Bearer sk-test-r2-key')
    }

    // 4. Non-official /v1/chat/completions with protocol: 'messages' MUST fail with DIRECT_MESSAGES_ENDPOINT_REQUIRED
    {
      const badCfg = makeConfig({ endpoint: 'https://proxy.example.test/v1/chat/completions', protocol: 'messages' })
      const llm = createDshLlmAdapter({ ctx: stubCtx, config: badCfg })
      await assert.rejects(
        () => llm.resolveRoute({ baseConfig: badCfg }),
        err => err.code === 'DIRECT_MESSAGES_ENDPOINT_REQUIRED',
      )
      await assert.rejects(
        () => llm.complete(
          { model: 'deepseek-chat', stream: true, messages: [] },
          {
            route: { protocol: 'messages', endpoint: 'https://proxy.example.test/v1/chat/completions' },
            config: badCfg,
            signal: new AbortController().signal,
          },
        ),
        err => err.code === 'DIRECT_MESSAGES_ENDPOINT_REQUIRED',
      )
    }
  } finally {
    setGlobalDispatcher(prevDispatcher)
    await mockAgent.close()
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
    ws.cleanup()
  }
})

// ============================================================================
// 2. [R2 P2 #12] Sibling requests sharing sourceSessionId do not share retry budget
// ============================================================================

test('R2 P2 #12: independent sibling requests sharing sourceSessionId, provider, purpose, step, and requestHash never consume each other’s transport retry budget', async () => {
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
  const ws = createTempWorkspace('astra-r2-retry-siblings-')
  const sseServer = await startMockSseServer(() => ({
    id: 'chatcmpl_sibling_ok',
    text: 'sibling-recovered',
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
      sourceSessionId: 'parent_session_shared',
      endpoint: sseServer.endpoint,
    }

    // (a) Separate persist callbacks & separate signals sharing sourceSessionId, provider, purpose, logicalStep, requestHash
    const logA = []
    const logB = []
    const persistA = () => logA.push('A')
    const persistB = () => logB.push('B')
    const acA = new AbortController()
    const acB = new AbortController()

    const sibA1 = { purpose: 'reviewer', logicalStep: 1, sequence: 1, requestHash: 'same_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const sibB1 = { purpose: 'reviewer', logicalStep: 1, sequence: 1, requestHash: 'same_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }

    assert.equal(await llm.shouldRetryTransport(sibA1, transportErr(), { signal: acA.signal, persist: persistA, route: sharedRoute }), true)
    assert.equal(sibA1.retryEvents[0].data.retry, 1)

    // Sibling B MUST get its own retry #1 (NOT fail because Sibling A used maxRetries=1!)
    assert.equal(await llm.shouldRetryTransport(sibB1, transportErr(), { signal: acB.signal, persist: persistB, route: sharedRoute }), true)
    assert.equal(sibB1.retryEvents[0].data.retry, 1)
    assert.notEqual(sibB1.retryEvents[0].data.retryId, sibA1.retryEvents[0].data.retryId)
    assert.equal(logA.length, 2)
    assert.equal(logB.length, 2)

    // Sibling A's own retry #2 (same persistA, same acA.signal) exhausts maxRetries=1
    const sibA2 = { purpose: 'reviewer', logicalStep: 1, sequence: 2, retryOf: 1, requestHash: 'same_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    assert.equal(await llm.shouldRetryTransport(sibA2, transportErr(), { signal: acA.signal, persist: persistA, route: sharedRoute }), false)

    // Sibling B's own retry #2 (same persistB, same acB.signal) independently exhausts its maxRetries=1
    const sibB2 = { purpose: 'reviewer', logicalStep: 1, sequence: 2, retryOf: 1, requestHash: 'same_hash', endpoint: sseServer.endpoint, transportFailure: baseFail }
    assert.equal(await llm.shouldRetryTransport(sibB2, transportErr(), { signal: acB.signal, persist: persistB, route: sharedRoute }), false)

    // (b) Two siblings sharing BOTH sourceSessionId AND the EXACT SAME AbortSignal, differing ONLY by persist callback
    const sharedAc = new AbortController()
    const sharedLog = []
    const persistS1 = () => sharedLog.push('S1')
    const persistS2 = () => sharedLog.push('S2')
    const s1Attempt1 = { purpose: 'supervisor', logicalStep: 2, sequence: 1, requestHash: 'identical_body', endpoint: sseServer.endpoint, transportFailure: baseFail }
    const s2Attempt1 = { purpose: 'supervisor', logicalStep: 2, sequence: 1, requestHash: 'identical_body', endpoint: sseServer.endpoint, transportFailure: baseFail }

    const [okS1, okS2] = await Promise.all([
      llm.shouldRetryTransport(s1Attempt1, transportErr(), { signal: sharedAc.signal, persist: persistS1, route: sharedRoute }),
      llm.shouldRetryTransport(s2Attempt1, transportErr(), { signal: sharedAc.signal, persist: persistS2, route: sharedRoute }),
    ])
    assert.equal(okS1, true, 'Sibling 1 must receive its retry #1')
    assert.equal(okS2, true, 'Sibling 2 sharing AbortSignal + sourceSessionId must still receive its own retry #1')
    assert.equal(s1Attempt1.retryEvents[0].data.retry, 1)
    assert.equal(s2Attempt1.retryEvents[0].data.retry, 1)
    assert.notEqual(s1Attempt1.retryEvents[0].data.retryId, s2Attempt1.retryEvents[0].data.retryId)
    assert.equal(sharedLog.filter(x => x === 'S1').length, 2)
    assert.equal(sharedLog.filter(x => x === 'S2').length, 2)

    // Even if Sibling 1 succeeds in complete() (without persist), Sibling 2's retry state is NOT reset/clobbered
    const s1Attempt2Ok = { purpose: 'supervisor', logicalStep: 2, sequence: 2, retryOf: 1, requestHash: 'identical_body', endpoint: sseServer.endpoint }
    const completed = await llm.complete(
      { model: 'mock-model', messages: [{ role: 'user', content: 'hi' }], stream: true },
      { signal: sharedAc.signal, request: s1Attempt2Ok, purpose: 'supervisor', route: sharedRoute },
    )
    assert.equal(completed.text, 'sibling-recovered')

    const s2Attempt2Fail = { purpose: 'supervisor', logicalStep: 2, sequence: 2, retryOf: 1, requestHash: 'identical_body', endpoint: sseServer.endpoint, transportFailure: baseFail }
    assert.equal(
      await llm.shouldRetryTransport(s2Attempt2Fail, transportErr(), { signal: sharedAc.signal, persist: persistS2, route: sharedRoute }),
      false,
      'Sibling 2 must still observe its exhausted maxRetries=1 budget',
    )

    // (c) Actual retries of the SAME logical request with explicit requestId share budget even across new persist/signal
    const routeTwo = { provider: 'provTwo', sourceSessionId: 'parent_session_shared', endpoint: sseServer.endpoint }
    const reqId1 = { requestId: 'req_unique_42', purpose: 'task', taskOrdinal: 1, ordinal: 1, transportFailure: baseFail }
    const reqId2 = { requestId: 'req_unique_42', purpose: 'task', taskOrdinal: 1, ordinal: 2, transportFailure: baseFail }
    const reqId3 = { requestId: 'req_unique_42', purpose: 'task', taskOrdinal: 1, ordinal: 3, transportFailure: baseFail }
    assert.equal(await llm.shouldRetryTransport(reqId1, transportErr(), { signal: new AbortController().signal, persist: () => {}, route: routeTwo }), true)
    assert.equal(reqId1.retryEvents[0].data.retry, 1)
    assert.equal(await llm.shouldRetryTransport(reqId2, transportErr(), { signal: new AbortController().signal, persist: () => {}, route: routeTwo }), true)
    assert.equal(reqId2.retryEvents[0].data.retry, 2)
    assert.equal(reqId2.retryEvents[0].data.retryId, reqId1.retryEvents[0].data.retryId)
    assert.equal(await llm.shouldRetryTransport(reqId3, transportErr(), { signal: new AbortController().signal, persist: () => {}, route: routeTwo }), false)
  } finally {
    await sseServer.close()
    await ctx.dispose?.()
    ws.cleanup()
  }
})

// ============================================================================
// 3. [R2 P2 #17] Nested-cwd DIRECTORY_SNAPSHOT_TOOL preflight matches registered tool
// ============================================================================

test('R2 P2 #17: Direct preflight & authorize for DIRECTORY_SNAPSHOT_TOOL match dshSnapshotDirectory under nested runtime.cwd="web" while rejecting escapes and private paths', async () => {
  const ws = createTempWorkspace('astra-r2-nested-snap-')
  let host = null
  let scope = null
  try {
    const webDir = path.join(ws.projectRoot, 'web')
    const subDir = path.join(webDir, 'sub')
    const privateVault = path.join(webDir, 'private-vault')
    fs.mkdirSync(subDir, { recursive: true })
    fs.mkdirSync(privateVault, { recursive: true })
    fs.writeFileSync(path.join(ws.projectRoot, 'outside.txt'), 'OUTSIDE_SECRET\n', 'utf8')
    fs.writeFileSync(path.join(webDir, 'index.txt'), 'WEB_ROOT_FILE\n', 'utf8')
    fs.writeFileSync(path.join(subDir, 'leaf.txt'), 'WEB_SUB_FILE\n', 'utf8')
    fs.writeFileSync(path.join(privateVault, 'secret.txt'), 'VAULT_SECRET\n', 'utf8')
    fs.symlinkSync(ws.projectRoot, path.join(webDir, 'escape-dir'))

    host = await createDirectHost({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      provider: 'mock-provider',
      model: 'mock-model',
      transport: 'direct',
      systemPrompt: 'Nested cwd directory snapshot preflight test.',
      allowedTools: ['read', DIRECTORY_SNAPSHOT_TOOL],
      supervision: false,
      preplanningAcceptance: false,
      direct: {
        endpoint: 'http://127.0.0.1:1/unused',
        api: 'openai-compatible',
        protocol: 'chat-completions',
        durable: true,
        runtime: {
          cwd: 'web',
          modules: ['filesystem', 'state'],
          sandboxMode: 'read-only',
          approvalPolicy: 'never',
          instructions: false,
          protectPrivatePaths: true,
          privateReadRoots: [privateVault],
        },
      },
      maxOutputTokens: 2048,
      maxRequestsPerTask: 8,
      timeoutMs: 30000,
    })

    const toolsAdapter = host.runner.host.tools
    scope = await toolsAdapter.createExecutionScope({
      config: host.runner.config,
      sessionId: 'nested_snap_scope',
      assembly: {
        task: { id: 'task_snap', key: 'snap', instruction: 'Snapshot web deliverables.' },
        contextVersion: 1,
        inheritedReports: [],
        tools: ['read', DIRECTORY_SNAPSHOT_TOOL],
      },
      allowedTools: ['read', DIRECTORY_SNAPSHOT_TOOL],
      control: new AbortController(),
    })

    const snapCall = (id, targetPath) => ({
      id,
      type: 'function',
      function: { name: DIRECTORY_SNAPSHOT_TOOL, arguments: JSON.stringify({ path: targetPath }) },
    })

    // 1. "." passes preflight (returns null, NOT DEFERRED_NOT_EXECUTED) and executes cleanly returning path: 'web'
    // Note: web/ contains private-vault and escape-dir, so snapshot on sub & web/sub returns full digest;
    // verify preflight accepts ".", "sub", "web/sub", "web"!
    assert.equal(await scope.preflight([snapCall('c_dot', '.')]), null, 'preflight must accept "." under runtime.cwd="web"')
    assert.equal(await scope.preflight([snapCall('c_web', 'web')]), null, 'preflight must accept "web" under runtime.cwd="web"')
    assert.equal(await scope.preflight([snapCall('c_sub', 'sub')]), null, 'preflight must accept "sub" under runtime.cwd="web"')
    assert.equal(await scope.preflight([snapCall('c_web_sub', 'web/sub')]), null, 'preflight must accept "web/sub" under runtime.cwd="web"')

    // Execute registered DIRECTORY_SNAPSHOT_TOOL for BOTH "sub" and "web/sub" -> identical snapshot
    const resSub = await scope.executeTool({ callId: 'exec_sub', name: DIRECTORY_SNAPSHOT_TOOL, args: { path: 'sub' } })
    assert.equal(resSub.isError, false)
    const parsedSub = JSON.parse(resSub.content[0].text)
    assert.equal(parsedSub.directory.path, 'web/sub')
    assert.equal(parsedSub.counts.files, 1)

    const resWebSub = await scope.executeTool({ callId: 'exec_web_sub', name: DIRECTORY_SNAPSHOT_TOOL, args: { path: 'web/sub' } })
    assert.equal(resWebSub.isError, false)
    const parsedWebSub = JSON.parse(resWebSub.content[0].text)
    assert.equal(parsedWebSub.directory.path, 'web/sub')
    assert.equal(parsedWebSub.directory.sha256, parsedSub.directory.sha256)
    assert.equal(parsedWebSub.snapshotId, parsedSub.snapshotId)

    // Remove private-vault & escape-dir temporarily to verify registered tool executes "." -> path: 'web' cleanly too!
    fs.rmSync(path.join(webDir, 'escape-dir'))
    const wsClean = createTempWorkspace('astra-r2-nested-snap-dot-')
    let hostClean = null
    let scopeClean = null
    try {
      const cleanWeb = path.join(wsClean.projectRoot, 'web')
      fs.mkdirSync(cleanWeb, { recursive: true })
      fs.writeFileSync(path.join(cleanWeb, 'hello.txt'), 'HELLO_WEB\n', 'utf8')
      hostClean = await createDirectHost({
        storageFormat: 'files',
        projectRoot: wsClean.projectRoot,
        storageRoot: wsClean.storageRoot,
        directory: wsClean.directory,
        provider: 'mock-provider',
        model: 'mock-model',
        transport: 'direct',
        systemPrompt: 'Clean nested dot test.',
        allowedTools: [DIRECTORY_SNAPSHOT_TOOL],
        supervision: false,
        preplanningAcceptance: false,
        direct: {
          endpoint: 'http://127.0.0.1:1/unused',
          api: 'openai-compatible',
          protocol: 'chat-completions',
          durable: true,
          runtime: {
            cwd: 'web',
            modules: ['state'],
            sandboxMode: 'read-only',
            approvalPolicy: 'never',
            instructions: false,
            protectPrivatePaths: true,
          },
        },
        maxOutputTokens: 2048,
        maxRequestsPerTask: 8,
        timeoutMs: 30000,
      })
      const cleanAdapter = hostClean.runner.host.tools
      scopeClean = await cleanAdapter.createExecutionScope({
        config: hostClean.runner.config,
        sessionId: 'nested_snap_dot_scope',
        assembly: {
          task: { id: 'task_dot', key: 'dot', instruction: 'Snapshot dot.' },
          contextVersion: 1,
          inheritedReports: [],
          tools: [DIRECTORY_SNAPSHOT_TOOL],
        },
        allowedTools: [DIRECTORY_SNAPSHOT_TOOL],
        control: new AbortController(),
      })
      assert.equal(await scopeClean.preflight([snapCall('c_clean_dot', '.')]), null)
      const resDot = await scopeClean.executeTool({ callId: 'exec_dot', name: DIRECTORY_SNAPSHOT_TOOL, args: { path: '.' } })
      assert.equal(resDot.isError, false)
      const parsedDot = JSON.parse(resDot.content[0].text)
      assert.equal(parsedDot.directory.path, 'web')
      assert.equal(parsedDot.counts.files, 1)
    } finally {
      await scopeClean?.close?.()
      await hostClean?.close?.()
      wsClean.cleanup()
    }

    // Re-create symlink for escape rejection checks
    fs.symlinkSync(ws.projectRoot, path.join(webDir, 'escape-dir'))

    // 2. Escapes outside cwd MUST be deferred with DIRECT_RUNTIME_PATH_OUTSIDE_WORKSPACE
    for (const escaped of ['../', '../outside', 'sub/../../outside', ws.projectRoot, 'escape-dir']) {
      const deferredRaw = await scope.preflight([snapCall(`c_esc_${escaped}`, escaped)])
      assert.ok(deferredRaw, `preflight must reject escape path "${escaped}"`)
      const deferred = JSON.parse(deferredRaw)
      assert.equal(deferred.execution, 'DEFERRED_NOT_EXECUTED')
      assert.equal(deferred.code, 'DIRECT_RUNTIME_PATH_OUTSIDE_WORKSPACE')
    }

    // 3. Private root inside cwd MUST be rejected in BOTH preflight AND authorize with DIRECT_RUNTIME_PRIVATE_PATH_DENIED
    for (const priv of ['private-vault', 'web/private-vault']) {
      const deferredRaw = await scope.preflight([snapCall(`c_priv_${priv}`, priv)])
      assert.ok(deferredRaw, `preflight must reject private path "${priv}"`)
      const deferred = JSON.parse(deferredRaw)
      assert.equal(deferred.execution, 'DEFERRED_NOT_EXECUTED')
      assert.equal(deferred.code, 'DIRECT_RUNTIME_PRIVATE_PATH_DENIED')
      assert.throws(
        () => scope.authorize(DIRECTORY_SNAPSHOT_TOOL, { path: priv }),
        err => err.code === 'DIRECT_RUNTIME_PRIVATE_PATH_DENIED',
      )
    }
  } finally {
    await scope?.close?.()
    await host?.close?.()
    ws.cleanup()
  }
})

// ============================================================================
// 4. [R2 P2 #18] packLines({ slots: [9], check: true, skipClientBuild: true }) rejects mismatched client.js
// ============================================================================

test('R2 P2 #18: packLines with skipClientBuild=true enforces assertClientRpcMode identically in check, dryRun, and pack modes', () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'astra-r2-pack-check-'))
  try {
    const tmpPkg = copyMinimalPackRoot(tmpBase)
    const clientPath = path.join(tmpPkg, 'client.js')
    const resourceClient = buildClientBundle({ rpcMode: 'resource' })
    const lookupClient = buildClientBundle({ rpcMode: 'lookup' })

    // With "resource" client.js: pack slot 0 first so --check verifies published dist (R10 #11),
    // then confirm slot 0 passes check while slot 9 (and [0, 9]) MUST fail in check AND dryRun modes!
    fs.writeFileSync(clientPath, resourceClient, 'utf8')
    const packedSlot0 = packLines({ packageRoot: tmpPkg, slots: [0], skipClientBuild: true })
    assert.equal(packedSlot0.ok, true)
    const okSlot0Check = packLines({ packageRoot: tmpPkg, slots: [0], check: true, skipClientBuild: true })
    assert.equal(okSlot0Check.ok, true)
    assert.equal(okSlot0Check.mode, 'check')

    for (const modeFlags of [{ check: true }, { dryRun: true }]) {
      for (const badSlots of [[9], [7], [0, 9]]) {
        assert.throws(
          () => packLines({ packageRoot: tmpPkg, slots: badSlots, skipClientBuild: true, ...modeFlags }),
          err => err.code === 'CLIENT_RPC_MODE_MISMATCH',
          `skipClientBuild + ${JSON.stringify(modeFlags)} with resource client.js must reject slots=${JSON.stringify(badSlots)}`,
        )
      }
    }

    // With "lookup" client.js: pack slot 9 into dist, confirm slot 9 passes check while slot 0 MUST fail check!
    fs.writeFileSync(clientPath, lookupClient, 'utf8')
    const packedSlot9 = packLines({ packageRoot: tmpPkg, slots: [9], skipClientBuild: true })
    assert.equal(packedSlot9.ok, true)
    const okSlot9Check = packLines({ packageRoot: tmpPkg, slots: [9], check: true, skipClientBuild: true })
    assert.equal(okSlot9Check.ok, true)
    assert.equal(okSlot9Check.lines[0].rpcMode, 'lookup')

    assert.throws(
      () => packLines({ packageRoot: tmpPkg, slots: [0], check: true, skipClientBuild: true }),
      err => err.code === 'CLIENT_RPC_MODE_MISMATCH',
    )

    // Missing client.js with check: true, skipClientBuild: true -> CLIENT_BUNDLE_MISSING
    fs.unlinkSync(clientPath)
    assert.throws(
      () => packLines({ packageRoot: tmpPkg, slots: [9], check: true, skipClientBuild: true }),
      err => err.code === 'CLIENT_BUNDLE_MISSING',
    )
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true })
  }
})

// ============================================================================
// 5. [R2 P2 #19] --all and loadLines() enforce the complete 10-slot release matrix (0..9)
// ============================================================================

test('R2 P2 #19: loadLines() and packLines({ all: true }) reject incomplete release matrices missing any slot in 0..9 or containing out-of-range slots', () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'astra-r2-lines-matrix-'))
  try {
    const fullLines = loadLines()
    assert.equal(fullLines.length, 10)
    assert.deepEqual(fullLines.map(l => l.slot), [0, 1, 2, 3, 4, 5, 6, 7, 8, 9])

    // Remove slot 9 -> 9 slots only -> MUST throw INCOMPLETE_LINES_MATRIX in both loadLines() and packLines({ all: true })
    const missingSlot9Path = path.join(tmpBase, 'lines-missing-9.json')
    fs.writeFileSync(missingSlot9Path, JSON.stringify(fullLines.filter(l => l.slot !== 9), null, 2), 'utf8')
    assert.throws(() => loadLines(missingSlot9Path), err => err.code === 'INCOMPLETE_LINES_MATRIX')
    assert.throws(
      () => packLines({ all: true, check: true, linesPath: missingSlot9Path }),
      err => err.code === 'INCOMPLETE_LINES_MATRIX',
    )

    // Remove middle slot 4 -> MUST throw INCOMPLETE_LINES_MATRIX
    const missingSlot4Path = path.join(tmpBase, 'lines-missing-4.json')
    fs.writeFileSync(missingSlot4Path, JSON.stringify(fullLines.filter(l => l.slot !== 4), null, 2), 'utf8')
    assert.throws(() => loadLines(missingSlot4Path), err => err.code === 'INCOMPLETE_LINES_MATRIX')

    // Direct resolveSelectedLines(truncated, { all: true }) -> MUST throw INCOMPLETE_LINES_MATRIX
    assert.throws(
      () => resolveSelectedLines(fullLines.slice(0, 9), { all: true }),
      err => err.code === 'INCOMPLETE_LINES_MATRIX',
    )

    // Extra out-of-range slot 10 -> MUST throw INVALID_LINE_SLOT
    const extraSlot10Path = path.join(tmpBase, 'lines-extra-10.json')
    const clone0 = structuredClone(fullLines[0])
    clone0.slot = 10
    clone0.host = '0.9.9'
    clone0.hosts = ['0.9.9']
    clone0.dshRange = '0.9.9'
    clone0.hostPatches = { '0.9.9': ['dsh-client-ui-renderer'] }
    fs.writeFileSync(extraSlot10Path, JSON.stringify([...fullLines, clone0], null, 2), 'utf8')
    assert.throws(() => loadLines(extraSlot10Path), err => err.code === 'INVALID_LINE_SLOT')
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true })
  }
})

// ============================================================================
// 6. [R2 P2 #21] Standalone host.close() always disposes root Cordis context even on runner.close() failure
// ============================================================================

test('R2 P2 #21: createDirectHost().close() always runs ctx.fiber.dispose() on runner.close() failure, combines dual failures via AggregateError, and serializes concurrent closes', async () => {
  const makeHost = async prefix => {
    const ws = createTempWorkspace(prefix)
    const host = await createDirectHost({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      provider: 'mock-provider',
      model: 'mock-model',
      transport: 'direct',
      systemPrompt: 'Host close cleanup test.',
      allowedTools: ['read'],
      supervision: false,
      preplanningAcceptance: false,
      direct: {
        endpoint: 'http://127.0.0.1:1/unused',
        api: 'openai-compatible',
        protocol: 'chat-completions',
        durable: true,
        runtime: {
          modules: ['filesystem', 'state'],
          sandboxMode: 'read-only',
          approvalPolicy: 'never',
          instructions: false,
          protectPrivatePaths: true,
        },
      },
      maxOutputTokens: 1024,
      maxRequestsPerTask: 4,
      timeoutMs: 15000,
    })
    return { ws, host }
  }

  // Case A: runner.close() rejects -> ctx.fiber.dispose() MUST still execute; subsequent close() is idempotent
  {
    const { ws, host } = await makeHost('astra-r2-host-close-a-')
    try {
      let disposeCalls = 0
      const origDispose = host.ctx.fiber.dispose.bind(host.ctx.fiber)
      host.ctx.fiber.dispose = async (...args) => {
        disposeCalls++
        return origDispose(...args)
      }
      host.runner.close = async () => {
        throw new Error('RUNNER_CLOSE_FAILED')
      }

      await assert.rejects(() => host.close(), /RUNNER_CLOSE_FAILED/)
      assert.equal(disposeCalls, 1, 'ctx.fiber.dispose() must run even when runner.close() rejects')

      // Subsequent close() returns cleanly without leaking or double-disposing
      await host.close()
      assert.equal(disposeCalls, 1)
    } finally {
      ws.cleanup()
    }
  }

  // Case B: BOTH runner.close() and ctx.fiber.dispose() reject -> AggregateError containing both, and retry disposes cleanly
  {
    const { ws, host } = await makeHost('astra-r2-host-close-b-')
    try {
      let disposeAttempts = 0
      const origDispose = host.ctx.fiber.dispose.bind(host.ctx.fiber)
      host.ctx.fiber.dispose = async (...args) => {
        disposeAttempts++
        if (disposeAttempts === 1) throw new Error('DISPOSE_FAILED_ONCE')
        return origDispose(...args)
      }
      let runnerAttempts = 0
      host.runner.close = async () => {
        runnerAttempts++
        if (runnerAttempts === 1) throw new Error('RUNNER_FAILED_ONCE')
      }

      await assert.rejects(
        () => host.close(),
        err =>
          err instanceof AggregateError
          && err.errors.length === 2
          && /RUNNER_FAILED_ONCE/.test(err.errors[0].message)
          && /DISPOSE_FAILED_ONCE/.test(err.errors[1].message),
      )
      assert.equal(disposeAttempts, 1)

      // Because fiber disposal failed on attempt 1, a retry can still complete disposal!
      await host.close()
      assert.equal(disposeAttempts, 2)
      await host.close()
      assert.equal(disposeAttempts, 2)
    } finally {
      ws.cleanup()
    }
  }

  // Case C: Concurrent close() calls share single-flight promise
  {
    const { ws, host } = await makeHost('astra-r2-host-close-c-')
    try {
      let runnerCalls = 0
      let disposeCalls = 0
      const origRunnerClose = host.runner.close.bind(host.runner)
      const origDispose = host.ctx.fiber.dispose.bind(host.ctx.fiber)
      host.runner.close = async () => {
        runnerCalls++
        await new Promise(resolve => setTimeout(resolve, 15))
        return origRunnerClose()
      }
      host.ctx.fiber.dispose = async (...args) => {
        disposeCalls++
        return origDispose(...args)
      }

      await Promise.all([host.close(), host.close(), host.close()])
      assert.equal(runnerCalls, 1)
      assert.equal(disposeCalls, 1)
    } finally {
      ws.cleanup()
    }
  }
})

// ============================================================================
// 7. [R2 P2 #25] Text pagination advances cleanly on surrogate pairs with limit: 1
// ============================================================================

test('R2 P2 #25: workspace.readTextPage makes strict forward progress on UTF-16 surrogate pairs with limit=1 without splitting characters or looping forever', () => {
  const ws = createTempWorkspace('astra-r2-surrogate-page-')
  try {
    const samples = {
      'emoji-x.txt': '😀x',
      'a-emoji-b.txt': 'a😀b',
      'single-emoji.txt': '😀',
      'double-emoji.txt': '😀😀',
    }
    for (const [name, content] of Object.entries(samples)) {
      fs.writeFileSync(path.join(ws.projectRoot, name), content, 'utf8')
    }

    const workspace = createDshWorkspaceAdapter({
      ctx: null,
      config: {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        directory: ws.directory,
      },
    })

    const drainPages = (file, limit) => {
      const pages = []
      let cursor = 0
      let guard = 0
      while (cursor !== null) {
        assert.ok(++guard <= 20, `Pagination of ${file} (limit=${limit}) must terminate and never stall`)
        const page = workspace.readTextPage(file, { start: cursor, limit })
        pages.push(page)
        if (page.next !== null) {
          assert.ok(page.next > page.start, `next (${page.next}) must strictly exceed start (${page.start})`)
          assert.equal(page.next, page.end)
        }
        cursor = page.next
      }
      return pages
    }

    // '😀x' with limit=1 -> Page 1: '😀' (0..2, next=2), Page 2: 'x' (2..3, next=null)
    const p1 = drainPages('emoji-x.txt', 1)
    assert.deepEqual(
      p1.map(({ start, end, next, text }) => ({ start, end, next, text })),
      [
        { start: 0, end: 2, next: 2, text: '😀' },
        { start: 2, end: 3, next: null, text: 'x' },
      ],
    )
    assert.equal(p1.map(p => p.text).join(''), '😀x')

    // 'a😀b' with limit=1 and limit=2 -> exact full reconstruction, never splits surrogate pair
    for (const lim of [1, 2]) {
      const pages = drainPages('a-emoji-b.txt', lim)
      assert.deepEqual(pages.map(p => p.text), ['a', '😀', 'b'])
      assert.equal(pages.map(p => p.text).join(''), 'a😀b')
    }

    // '😀' with limit=1 -> single page (0..2, next=null)
    const pSingle = drainPages('single-emoji.txt', 1)
    assert.deepEqual(
      pSingle.map(({ start, end, next, text }) => ({ start, end, next, text })),
      [{ start: 0, end: 2, next: null, text: '😀' }],
    )

    // '😀😀' with limit=1 -> two pages of one emoji each
    const pDouble = drainPages('double-emoji.txt', 1)
    assert.deepEqual(
      pDouble.map(({ start, end, next, text }) => ({ start, end, next, text })),
      [
        { start: 0, end: 2, next: 2, text: '😀' },
        { start: 2, end: 4, next: null, text: '😀' },
      ],
    )

    // Invalid split start (middle of surrogate pair) and non-positive limit still reject cleanly
    assert.throws(
      () => workspace.readTextPage('emoji-x.txt', { start: 1, limit: 1 }),
      err => err.code === 'WORKSPACE_PAGE_RANGE_INVALID',
    )
    assert.throws(
      () => workspace.readTextPage('emoji-x.txt', { start: 0, limit: 0 }),
      err => err.code === 'WORKSPACE_PAGE_RANGE_INVALID',
    )
    assert.throws(
      () => workspace.readTextPage('emoji-x.txt', { start: 0, limit: -1 }),
      err => err.code === 'WORKSPACE_PAGE_RANGE_INVALID',
    )
  } finally {
    ws.cleanup()
  }
})
