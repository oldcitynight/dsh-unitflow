// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { Context } from '@deepseek-ai/cordis'
import Llm, { createUserMessage, LlmError, ToolCallId } from '@deepseek-ai/dsh-llm'
import { SessionsPlugin as Sessions } from '../compat/dsh-shims.mjs'
import Projections from '@deepseek-ai/dsh-session-projection'
import * as LlmRetry from '@deepseek-ai/dsh-llm-retry'
import { inspectDelivery } from 'unitflow-core/engine/evidence/delivery-evidence.mjs'
import { inspectExecutionReport } from 'unitflow-core/engine/evidence/report-evidence.mjs'
import { createDshHost } from '../adapter/dsh-host.mjs'
import { createDshLlmAdapter } from '../adapter/llm-adapter.mjs'
import { createDshWorkspaceAdapter } from '../adapter/tools-adapter.mjs'
import {
  createSseEventParser,
  isEventStreamContentType,
  modelTransportRetry,
  readCompletion,
} from '../direct-http.mjs'
import { readMessages } from '../messages-stream.mjs'
import { runPreplanning } from '../preplanning.mjs'
import { createDirectHost } from '../host.mjs'
import { buildClientBundle } from '../scripts/build-client.mjs'
import { assertClientRpcMode, loadLines, packLines, readClientRpcMode } from '../scripts/pack-line.mjs'
import { createTempWorkspace, startMockSseServer } from './helpers/mock-sse-server.mjs'

const PACKAGE_ROOT = path.resolve(fileURLToPath(new URL('../', import.meta.url)))
const sha256 = value => createHash('sha256').update(value).digest('hex')

function makeStreamResponse(chunks, { status = 200, contentType = 'text/event-stream; charset=utf-8' } = {}) {
  const encoder = new TextEncoder()
  const stream = new ReadableStream({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(typeof chunk === 'string' ? encoder.encode(chunk) : chunk)
      }
      controller.close()
    },
  })
  return new Response(stream, {
    status,
    headers: contentType === null ? {} : { 'content-type': contentType },
  })
}

async function createRetryCordisContext(providers) {
  const ctx = new Context()
  await ctx.plugin(Sessions)
  await ctx.plugin(Projections)
  await ctx.plugin(Llm)
  // Minimal agents stub required by LlmRetry's inject: ['agents', 'sessionProjections']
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

// ============================================================================
// 1. [P1 #10] Transport retry isolation, per-call binding & terminal retirement
// ============================================================================

test('P1 #10: transport retry isolates concurrent/sequential tasks sharing ordinals, binds current call signal/provider/persist, and retires on completion/abort/error', async () => {
  const fastPolicy = (maxRetries = 1) => ({
    mode: 'normal',
    maxRetries,
    retryableCodes: ['TRANSPORT'],
    initialDelayMs: 1,
    maxDelayMs: 5,
    jitterRatio: 0,
  })
  const ctx = await createRetryCordisContext({
    provA: fastPolicy(1),
    provB: fastPolicy(1),
    provMulti: fastPolicy(2),
  })
  const ws = createTempWorkspace('astra-r1-retry-')
  const sseServer = await startMockSseServer(() => ({
    id: 'chatcmpl_retire_ok',
    text: 'recovered',
    finish: 'stop',
  }))

  try {
    const llm = createDshLlmAdapter({
      ctx,
      config: {
        projectRoot: ws.projectRoot,
        directory: ws.directory,
        provider: 'provA',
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

    // --- (a) Task A & Task B reuse ordinal=1/taskOrdinal=1 with different owning identities ---
    const persistCalls = []
    const acA = new AbortController()
    const acB = new AbortController()
    const persistA = () => persistCalls.push('A')
    const persistB = () => persistCalls.push('B')

    const reqA1 = {
      purpose: 'task',
      ordinal: 1,
      taskOrdinal: 1,
      contractHash: 'contract_task_A',
      bodySha256: 'body_task_A',
      transportFailure: baseFail,
    }
    const reqB1 = {
      purpose: 'task',
      ordinal: 1,
      taskOrdinal: 1,
      contractHash: 'contract_task_B',
      bodySha256: 'body_task_B',
      transportFailure: baseFail,
    }

    // Task A consumes its 1 retry on ordinal 1 (leaving session active until attempt 2 settles)
    const retryA1 = await llm.shouldRetryTransport(reqA1, transportErr(), {
      signal: acA.signal,
      persist: persistA,
      route: { provider: 'provA' },
    })
    assert.equal(retryA1, true)
    assert.equal(reqA1.retryEvents?.length, 2)
    assert.equal(reqA1.retryEvents[0].data.provider, 'provA')
    assert.deepEqual(persistCalls, ['A', 'A'])

    // Abort Task A's signal BEFORE Task B retries -> MUST NOT interfere with Task B!
    acA.abort(new Error('TASK_A_CANCELLED'))

    // Task B fails at the SAME purpose='task', taskOrdinal=1, ordinal=1!
    const retryB1 = await llm.shouldRetryTransport(reqB1, transportErr(), {
      signal: acB.signal,
      persist: persistB,
      route: { provider: 'provB' },
    })
    assert.equal(retryB1, true, 'Task B must get its own independent retry budget')
    assert.equal(reqB1.retryEvents?.length, 2)
    assert.equal(reqB1.retryEvents[0].data.provider, 'provB', 'Task B must bind provB, not provA')
    assert.notEqual(reqB1.retryEvents[0].data.retryId, reqA1.retryEvents[0].data.retryId)
    assert.deepEqual(persistCalls, ['A', 'A', 'B', 'B'], 'Task B retry MUST invoke ONLY persistB, NEVER persistA')

    // Concurrent sibling calls sharing even the SAME AbortSignal (revision-runtime style) isolate via persist/requestHash
    const sharedAc = new AbortController()
    const roleLog = []
    const rev1 = { purpose: 'supervisor', logicalStep: 1, sequence: 1, transportFailure: baseFail }
    const rev2 = { purpose: 'supervisor', logicalStep: 1, sequence: 1, transportFailure: baseFail }
    const [ok1, ok2] = await Promise.all([
      llm.shouldRetryTransport(rev1, transportErr(), { signal: sharedAc.signal, persist: () => roleLog.push('R1'), route: { provider: 'provA' } }),
      llm.shouldRetryTransport(rev2, transportErr(), { signal: sharedAc.signal, persist: () => roleLog.push('R2'), route: { provider: 'provB' } }),
    ])
    assert.equal(ok1, true)
    assert.equal(ok2, true)
    assert.equal(roleLog.filter(x => x === 'R1').length, 2)
    assert.equal(roleLog.filter(x => x === 'R2').length, 2)
    assert.equal(rev1.retryEvents[0].data.provider, 'provA')
    assert.equal(rev2.retryEvents[0].data.provider, 'provB')

    // --- (b) Rebinding current call's signal & persist on retry #2 of the SAME logical request ---
    const rebindLog = []
    const sig1 = new AbortController()
    const sig2 = new AbortController()
    const rebindReq1 = { taskId: 'task_rebind', purpose: 'task', taskOrdinal: 1, ordinal: 1, transportFailure: baseFail }
    const rebindReq2 = { taskId: 'task_rebind', purpose: 'task', taskOrdinal: 1, ordinal: 2, retryOf: 1, transportFailure: baseFail }
    const rebindReq3 = { taskId: 'task_rebind', purpose: 'task', taskOrdinal: 1, ordinal: 3, retryOf: 2, transportFailure: baseFail }

    assert.equal(
      await llm.shouldRetryTransport(rebindReq1, transportErr(), {
        signal: sig1.signal,
        persist: () => rebindLog.push('call1'),
        route: { provider: 'provMulti' },
      }),
      true,
    )
    assert.equal(rebindReq1.retryEvents[0].data.retry, 1)

    // Attempt 2 passes a brand-new persist callback and signal -> MUST call call2 (NEVER call1!) while continuing retry=2
    assert.equal(
      await llm.shouldRetryTransport(rebindReq2, transportErr(), {
        signal: sig2.signal,
        persist: () => rebindLog.push('call2'),
        route: { provider: 'provMulti' },
      }),
      true,
    )
    assert.equal(rebindReq2.retryEvents[0].data.retry, 2)
    assert.equal(rebindReq2.retryEvents[0].data.retryId, rebindReq1.retryEvents[0].data.retryId)
    assert.deepEqual(rebindLog, ['call1', 'call1', 'call2', 'call2'], 'Attempt 2 must bind current persist, never stale call1 closure')

    // Attempt 3 exhausts maxRetries=2 -> returns false and retires the retry state
    assert.equal(
      await llm.shouldRetryTransport(rebindReq3, transportErr(), {
        signal: sig2.signal,
        persist: () => rebindLog.push('call3'),
        route: { provider: 'provMulti' },
      }),
      false,
    )

    // Verify aborting the NEW signal suppresses a retry even while the original signal stays un-aborted
    const sigAlive = new AbortController()
    const sigAborted = new AbortController()
    const abortRebindReq1 = { taskId: 'task_abort_rebind', purpose: 'task', taskOrdinal: 1, ordinal: 1, transportFailure: baseFail }
    const abortRebindReq2 = { taskId: 'task_abort_rebind', purpose: 'task', taskOrdinal: 1, ordinal: 2, retryOf: 1, transportFailure: baseFail }
    assert.equal(
      await llm.shouldRetryTransport(abortRebindReq1, transportErr(), {
        signal: sigAlive.signal,
        persist: () => {},
        route: { provider: 'provMulti' },
      }),
      true,
    )
    sigAborted.abort(new Error('CURRENT_CALL_ABORTED'))
    assert.equal(
      await llm.shouldRetryTransport(abortRebindReq2, transportErr(), {
        signal: sigAborted.signal,
        persist: () => { throw new Error('aborted call must not persist') },
        route: { provider: 'provMulti' },
      }),
      false,
      'Current call aborted signal must suppress retry even when first call signal is still alive',
    )

    // --- (c) Successful llm.complete() retires the retry session for that logical request ---
    const acRetire = new AbortController()
    const retireReq1 = {
      purpose: 'task',
      ordinal: 1,
      taskOrdinal: 1,
      contractHash: 'contract_retire',
      bodySha256: 'body_retire',
      endpoint: sseServer.endpoint,
      transportFailure: baseFail,
    }
    assert.equal(
      await llm.shouldRetryTransport(retireReq1, transportErr(), {
        signal: acRetire.signal,
        persist: () => {},
        route: { provider: 'provA', endpoint: sseServer.endpoint },
      }),
      true,
    )
    // Attempt 2 succeeds via llm.complete() -> MUST retire retry session!
    const retireReq2 = {
      purpose: 'task',
      ordinal: 2,
      retryOf: 1,
      taskOrdinal: 1,
      contractHash: 'contract_retire',
      bodySha256: 'body_retire',
      endpoint: sseServer.endpoint,
    }
    const completed = await llm.complete(
      { model: 'mock-model', messages: [{ role: 'user', content: 'hi' }], stream: true },
      {
        signal: acRetire.signal,
        request: retireReq2,
        purpose: 'task',
        route: { provider: 'provA', endpoint: sseServer.endpoint },
      },
    )
    assert.equal(completed.text, 'recovered')

    // If a new request with the same key later fails, it gets a FRESH retry #1 (proving old exhausted session was retired!)
    const retireReqAfter = {
      purpose: 'task',
      ordinal: 3,
      taskOrdinal: 1,
      contractHash: 'contract_retire',
      bodySha256: 'body_retire',
      endpoint: sseServer.endpoint,
      transportFailure: baseFail,
    }
    assert.equal(
      await llm.shouldRetryTransport(retireReqAfter, transportErr(), {
        signal: acRetire.signal,
        persist: () => {},
        route: { provider: 'provA', endpoint: sseServer.endpoint },
      }),
      true,
      'Retry state must have been retired on terminal complete()',
    )
    assert.equal(retireReqAfter.retryEvents[0].data.retry, 1)

    // --- (d) Direct modelTransportRetry supports per-call overrides without leaking stale closures ---
    const directLog = []
    const directRetry = modelTransportRetry(ctx, 'provA', new AbortController().signal, () => directLog.push('default'))
    const directReceipt = { taskOrdinal: 1, transportFailure: baseFail }
    const directAc = new AbortController()
    assert.equal(
      await directRetry(directReceipt, transportErr(), {
        provider: 'provB',
        signal: directAc.signal,
        persist: () => directLog.push('override'),
      }),
      true,
    )
    assert.equal(directReceipt.retryEvents[0].data.provider, 'provB')
    assert.deepEqual(directLog, ['override', 'override'])
  } finally {
    await sseServer.close()
    await ctx.dispose?.()
    ws.cleanup()
  }
})

// ============================================================================
// 2. [P1 #11] Nested Direct working directory (runtime.cwd = "web") + Core delivery verification
// ============================================================================

test('P1 #11: nested Direct runtime.cwd="web" resolves ".", "web/remote.mjs", and "remote.mjs" cleanly through Core inspectDelivery & inspectExecutionReport while rejecting escapes', async () => {
  const ws = createTempWorkspace('astra-r1-nested-cwd-')
  let host = null
  try {
    const webDir = path.join(ws.projectRoot, 'web')
    const distDir = path.join(webDir, 'dist')
    const consumerDir = path.join(webDir, 'consumer')
    const consumerDistDir = path.join(webDir, 'consumer-dist')
    fs.mkdirSync(distDir, { recursive: true })
    fs.mkdirSync(consumerDir, { recursive: true })
    fs.mkdirSync(consumerDistDir, { recursive: true })

    const secretContent = 'TOP_SECRET_OUTSIDE_WEB\n'
    const remoteContent = 'export const remote = "ok"\n'
    const bundleContent = 'bundled output\n'
    fs.writeFileSync(path.join(ws.projectRoot, 'secret.txt'), secretContent, 'utf8')
    fs.writeFileSync(path.join(webDir, 'remote.mjs'), remoteContent, 'utf8')
    fs.writeFileSync(path.join(consumerDir, 'remote.mjs'), remoteContent, 'utf8')
    fs.writeFileSync(path.join(distDir, 'bundle.txt'), bundleContent, 'utf8')
    fs.writeFileSync(path.join(consumerDistDir, 'bundle.txt'), bundleContent, 'utf8')
    fs.symlinkSync(path.join(ws.projectRoot, 'secret.txt'), path.join(webDir, 'escape-link'))

    const config = {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      storageFormat: 'files',
      direct: {
        runtime: {
          cwd: 'web',
        },
      },
    }

    host = createDshHost({ ctx: null, config, storage: null })
    const workspace = host.workspace
    const realWeb = fs.realpathSync(webDir)
    const realRemote = fs.realpathSync(path.join(webDir, 'remote.mjs'))

    // 1. "." resolves to allowedRoot (projectRoot/web), NOT failing with WORKSPACE_PATH_OUTSIDE_PROJECT!
    assert.equal(workspace.resolvePublicPath('.'), realWeb)
    assert.equal(workspace.resolvePublicPath('web'), realWeb)
    assert.equal(workspace.resolvePublicPath('web/remote.mjs'), realRemote)
    assert.equal(workspace.resolvePublicPath('remote.mjs'), realRemote)

    // 2. Listing & snapshotting "." and nested subdirectories work consistently
    const listed = workspace.listDirectory('.')
    assert.equal(listed.path, 'web')
    assert.ok(listed.entries.some(entry => entry.name === 'remote.mjs'))

    const snapWebDist = await workspace.snapshotDirectory('web/dist')
    const snapRelDist = await workspace.snapshotDirectory('dist')
    assert.equal(snapWebDist.sha256, snapRelDist.sha256)
    assert.equal(snapWebDist.path, 'web/dist')

    // 3. Full Core inspectDelivery (WITH host.storage.evidence!) passes for BOTH project-relative AND cwd-relative paths!
    const remoteSha = sha256(remoteContent)
    for (const [label, itemPath, consumerRoot] of [
      ['project-relative', 'web/remote.mjs', 'web/consumer'],
      ['cwd-relative', 'remote.mjs', 'consumer'],
    ]) {
      const checks = await inspectDelivery(host, {
        tests: [{ id: 't_remote', status: 'PASS' }],
        delivery: {
          items: [
            {
              id: 'd_remote',
              kind: 'file',
              path: itemPath,
              sha256: remoteSha,
              entrypoints: [],
              requiredFiles: [],
              testIds: ['t_remote'],
              consumerCheck: { testId: 't_remote', root: consumerRoot, isolation: 'copy' },
            },
          ],
        },
      })
      assert.equal(checks.length, 1, `${label} delivery must succeed`)
      assert.equal(checks[0].path, realRemote, `${label} delivery path must resolve to projectRoot/web/remote.mjs`)
      assert.equal(checks[0].consumer?.inputBytesMatched, true, `${label} consumer check must match`)
    }

    // Directory delivery with requiredFiles & consumerCheck passes for BOTH "web/dist" and "dist"
    for (const [dirPath, consumerRoot] of [['web/dist', 'web/consumer-dist'], ['dist', 'consumer-dist']]) {
      const checks = await inspectDelivery(host, {
        tests: [{ id: 't_dist', status: 'PASS' }],
        delivery: {
          items: [
            {
              id: 'd_dist',
              kind: 'directory',
              path: dirPath,
              sha256: snapWebDist.sha256,
              entrypoints: ['bundle.txt'],
              requiredFiles: [],
              testIds: ['t_dist'],
              consumerCheck: { testId: 't_dist', root: consumerRoot, isolation: 'copy' },
            },
          ],
        },
      })
      assert.equal(checks[0].consumer?.inputBytesMatched, true)
    }

    // Core inspectDelivery still rejects using "." or "web" (the workspace root) as consumerCheck.root!
    for (const badConsumer of ['.', 'web']) {
      await assert.rejects(
        () => inspectDelivery(host, {
          tests: [{ id: 't_bad', status: 'PASS' }],
          delivery: {
            items: [
              {
                id: 'd_bad',
                kind: 'file',
                path: 'web/remote.mjs',
                sha256: remoteSha,
                entrypoints: [],
                requiredFiles: [],
                testIds: ['t_bad'],
                consumerCheck: { testId: 't_bad', root: badConsumer, isolation: 'copy' },
              },
            ],
          },
        }),
        err => err.code === 'DELIVERY_EVIDENCE_INVALID',
        `consumerCheck.root=${badConsumer} must still be rejected as workspace root`,
      )
    }

    // Core inspectExecutionReport (which also calls workspace.resolvePublicPath('.')) works cleanly!
    const reportAudit = await inspectExecutionReport(
      host,
      {
        outcome: 'PASS',
        summary: 'Delivered web/remote.mjs',
        artifacts: [{ kind: 'artifact', ref: 'web/remote.mjs', sha256: remoteSha }],
        executionReport: {
          workHistory: ['Created web/remote.mjs'],
          results: [{ criterion: 'remote.mjs delivered', result: 'ok', artifactRefs: ['remote.mjs'], testIds: ['t_exec'] }],
          directories: [{ path: 'web/dist', hashScheme: snapWebDist.hashScheme, sha256: snapWebDist.sha256 }],
          tests: [{ id: 't_exec', criterion: 'remote.mjs delivered', status: 'PASS', expected: 'ok', observed: 'ok', callId: 'c1', quote: 'ok' }],
          limitations: [],
          delivery: {
            items: [
              {
                id: 'd_exec',
                kind: 'file',
                path: 'web/remote.mjs',
                sha256: remoteSha,
                entrypoints: [],
                requiredFiles: [],
                externalRequirements: [],
                testIds: ['t_exec'],
                userSteps: ['Import web/remote.mjs'],
              },
            ],
          },
        },
      },
      {
        tools: [{ callId: 'c1', name: 'read', arguments: { file_path: 'remote.mjs' }, outcome: 'SUCCESS', content: 'ok' }],
      },
    )
    assert.equal(reportAudit.programValidation.directories.length, 1)
    assert.ok(reportAudit.programValidation.verifiedArtifacts.some(item => item.source.ref === realRemote))

    // 4. Escapes outside allowedRoot MUST still be strictly rejected!
    for (const escaped of [
      '../secret.txt',
      '../web/remote.mjs',
      'sub/../../secret.txt',
      path.join(ws.projectRoot, 'secret.txt'),
      ws.projectRoot,
    ]) {
      assert.throws(
        () => workspace.resolvePublicPath(escaped),
        err => err.code === 'WORKSPACE_PATH_OUTSIDE_PROJECT',
        `Escape path "${escaped}" must throw WORKSPACE_PATH_OUTSIDE_PROJECT`,
      )
    }
    assert.throws(
      () => workspace.resolvePublicPath('escape-link'),
      err => err.code === 'PROJECT_SYMLINK_REJECTED',
    )
    await assert.rejects(
      () => workspace.snapshotDirectory('../'),
      err => err.code === 'DIRECTORY_OUTSIDE_WORKSPACE',
    )
    await assert.rejects(
      () => inspectDelivery(host, {
        tests: [{ id: 't_sec', status: 'PASS' }],
        delivery: {
          items: [
            {
              id: 'd_sec',
              kind: 'file',
              path: '../secret.txt',
              sha256: sha256(secretContent),
              entrypoints: [],
              requiredFiles: [],
              testIds: ['t_sec'],
            },
          ],
        },
      }),
      err => err.code === 'WORKSPACE_PATH_OUTSIDE_PROJECT',
    )

    // Standalone createDshWorkspaceAdapter also behaves identically
    const standalone = createDshWorkspaceAdapter({ ctx: null, config })
    assert.equal(standalone.resolvePublicPath('.'), realWeb)
    assert.equal(standalone.resolvePublicPath('remote.mjs'), realRemote)
    assert.equal(standalone.resolvePublicPath('web/remote.mjs'), realRemote)
    assert.throws(() => standalone.resolvePublicPath('../secret.txt'), err => err.code === 'WORKSPACE_PATH_OUTSIDE_PROJECT')
  } finally {
    await host?.close?.()
    ws.cleanup()
  }
})

// ============================================================================
// 3. [P2 #18] Preplanning checks relative paths against effective plannerCwd
// ============================================================================

test('P2 #18: preplanning resolves relative tool path arguments against plannerCwd (allows public leaf/drafts/note, denies leaf/secret and ../drafts)', async () => {
  const ws = createTempWorkspace('astra-r1-preplan-cwd-')
  let host = null
  let ownerHandle = null
  try {
    const projectDrafts = path.join(ws.projectRoot, 'drafts')
    const leafDir = path.join(ws.projectRoot, 'leaf')
    const leafDrafts = path.join(leafDir, 'drafts')
    const leafSecret = path.join(leafDir, 'secret')
    fs.mkdirSync(projectDrafts, { recursive: true })
    fs.mkdirSync(leafDrafts, { recursive: true })
    fs.mkdirSync(leafSecret, { recursive: true })

    fs.writeFileSync(path.join(projectDrafts, 'private.txt'), 'PROJECT_ROOT_PRIVATE_DRAFT\n', 'utf8')
    fs.writeFileSync(path.join(leafDrafts, 'note.txt'), 'LEAF_PUBLIC_NOTE_CONTENT\n', 'utf8')
    fs.writeFileSync(path.join(leafSecret, 'token.txt'), 'LEAF_PRIVATE_SECRET_TOKEN\n', 'utf8')

    host = await createDirectHost({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      provider: 'mock-preplan',
      model: 'mock-planner-model',
      transport: 'direct',
      systemPrompt: 'Preplanning plannerCwd test.',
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
          privateReadRoots: [projectDrafts, leafSecret],
        },
      },
      maxOutputTokens: 2048,
      maxRequestsPerTask: 8,
      timeoutMs: 30000,
    })

    const { ctx, runner } = host
    const proposal = {
      taskGraph: {
        title: 'Planner CWD privacy verification',
        nodes: [
          { key: 'root', kind: 'container', label: 'Root' },
          { key: 'work', kind: 'leaf', label: 'Work', parent: 'root' },
        ],
        edges: [],
      },
      contextGraph: {
        nodes: [{ key: 'n1', content: 'Verified public note under leaf/drafts/note.txt', parents: [] }],
        bindings: [{ task: 'work', instruction: 'Use verified note', contexts: ['n1'], inheritReports: [], tools: ['read'] }],
      },
    }

    let turn = 0
    const observedToolResults = new Map()
    const streamFn = async function* (req) {
      turn++
      for (const msg of req?.messages ?? []) {
        if (msg.role === 'tool' && msg.toolCallId) {
          observedToolResults.set(msg.toolCallId, msg)
        }
      }
      if (turn === 1) {
        // 1. Public path under plannerCwd ("drafts/note.txt" -> leaf/drafts/note.txt), collides with private projectRoot/drafts!
        // 2. Private path under plannerCwd ("secret/token.txt" -> leaf/secret/token.txt), NOT private under projectRoot!
        // 3. Private path via parent traversal ("../drafts/private.txt" -> projectRoot/drafts/private.txt)!
        const calls = [
          { id: 'call_public_leaf_draft', name: 'read', args: { file_path: 'drafts/note.txt' } },
          { id: 'call_private_leaf_secret', name: 'read', args: { file_path: 'secret/token.txt' } },
          { id: 'call_private_parent_draft', name: 'read', args: { file_path: '../drafts/private.txt' } },
        ]
        for (const [index, call] of calls.entries()) {
          const argsJson = JSON.stringify(call.args)
          yield { type: 'block-start', index, blockType: 'tool-call' }
          yield { type: 'tool-call-delta', index, id: ToolCallId(call.id), name: call.name, argumentsDelta: argsJson }
          yield { type: 'block-end', index, block: { type: 'tool-call', id: ToolCallId(call.id), name: call.name, arguments: argsJson } }
        }
        yield { type: 'finish', reason: { kind: 'tool-calls' } }
        return
      }
      if (turn === 2) {
        const argsJson = JSON.stringify({ proposal })
        yield { type: 'block-start', index: 0, blockType: 'tool-call' }
        yield { type: 'tool-call-delta', index: 0, id: ToolCallId('call_submit_plan'), name: 'dynamic_context_submit', argumentsDelta: argsJson }
        yield { type: 'block-end', index: 0, block: { type: 'tool-call', id: ToolCallId('call_submit_plan'), name: 'dynamic_context_submit', arguments: argsJson } }
        yield { type: 'finish', reason: { kind: 'tool-calls' } }
        return
      }
      yield { type: 'block-start', index: 0, blockType: 'text' }
      yield { type: 'text-delta', index: 0, text: 'Done.' }
      yield { type: 'block-end', index: 0, block: { type: 'text', text: 'Done.' } }
      yield { type: 'finish', reason: { kind: 'stop' } }
    }

    const modelMeta = (provider, model) => ({ provider, id: model, name: model, context: { contextWindow: 65536 }, defaultMaxTokens: 4096 })
    ctx.llm.registerAdapter(['mock-preplan'], {
      providerInfo: provider => ({ id: provider, name: 'Mock Preplan' }),
      providerRetryPolicy: () => undefined,
      listModels: async () => [modelMeta('mock-preplan', 'mock-planner-model')],
      resolveModel: async (provider, model) => modelMeta(provider, model),
      prepareCall: async (provider, model) => ({ model: modelMeta(provider, model), stream: streamFn }),
      stream: streamFn,
    })

    // Owner session cwd is projectRoot/leaf (NOT projectRoot!)
    ownerHandle = await ctx.agents.create({
      sessionId: 'owner_leaf_cwd',
      meta: { cwd: leafDir },
      agentOptions: { provider: 'mock-preplan', model: 'mock-planner-model' },
    })
    const owner = ownerHandle.agent
    owner.session.append('user/message', createUserMessage({
      source: { kind: 'user' },
      content: [{ type: 'text', text: 'Inspect drafts/note.txt under leaf and submit a plan.' }],
    }), { surfaceOp: 'append' })

    const result = await runPreplanning({
      ctx,
      config: runner.config,
      workflowId: runner.workflowId,
      agent: owner,
      owner,
      signal: new AbortController().signal,
      plannerSessionId: 'dynamic-plan-leaf-cwd',
      historySnapshot: null,
      resuming: false,
      previousLifecycle: null,
    })

    assert.equal(result.committed, true)
    const toolResultEvents = result.events.filter(ev => ev.type === 'tool/result')
    const byCallId = new Map(toolResultEvents.map(ev => [ev.data.message.toolCallId, ev.data.message]))

    const publicRes = byCallId.get('call_public_leaf_draft')
    assert.ok(publicRes, 'public drafts/note.txt call must have a tool/result')
    assert.equal(publicRes.isError, false, 'public leaf/drafts/note.txt MUST NOT be falsely rejected by projectRoot/drafts privacy rule')
    assert.match(JSON.stringify(publicRes.content), /LEAF_PUBLIC_NOTE_CONTENT/)

    const leafSecretRes = byCallId.get('call_private_leaf_secret')
    assert.ok(leafSecretRes, 'private leaf/secret/token.txt call must have a tool/result')
    assert.equal(leafSecretRes.isError, true, 'private leaf/secret/token.txt MUST be rejected')
    assert.doesNotMatch(JSON.stringify(leafSecretRes.content), /LEAF_PRIVATE_SECRET_TOKEN/)
    assert.match(JSON.stringify(leafSecretRes.content), /DIRECT_RUNTIME_PRIVATE_PATH_DENIED/)

    const parentDraftRes = byCallId.get('call_private_parent_draft')
    assert.ok(parentDraftRes, 'private ../drafts/private.txt call must have a tool/result')
    assert.equal(parentDraftRes.isError, true, 'private ../drafts/private.txt MUST be rejected')
    assert.doesNotMatch(JSON.stringify(parentDraftRes.content), /PROJECT_ROOT_PRIVATE_DRAFT/)
    assert.match(JSON.stringify(parentDraftRes.content), /DIRECT_RUNTIME_PRIVATE_PATH_DENIED/)
  } finally {
    await ownerHandle?.dispose?.()
    await host?.close?.()
    ws.cleanup()
  }
})

// ============================================================================
// 4. [P2 #19] WHATWG SSE framing (\r, \r\n, \n, split chunks, discard EOF)
// ============================================================================

test('P2 #19: both OpenAI and Messages SSE decoders accept standalone CR and chunk-split CRLF/CR framing and discard unterminated final events at EOF', async () => {
  // 1. Unit-level parser check across mixed EOLs & 1-char chunking
  {
    const events = []
    const parser = createSseEventParser(lines => events.push(lines))
    const stream = 'data: one\r\rdata: two\r\ndata: two-b\r\n\r\ndata: three\n\rdata: dropped-at-eof\r'
    for (const ch of stream) parser.push(ch)
    parser.finish()
    assert.deepEqual(events, [
      ['data: one'],
      ['data: two', 'data: two-b'],
      ['data: three'],
    ])
  }

  const directChat = { api: 'openai-compatible', protocol: 'chat-completions', responseModelAliases: [] }
  const directMessages = { api: 'deepseek', protocol: 'messages', responseModelAliases: [] }
  const chatChunk1 = JSON.stringify({
    id: 'resp_cr_1',
    model: 'test-model',
    choices: [{ index: 0, delta: { role: 'assistant', content: 'hello CR' }, finish_reason: null }],
  })
  const chatChunk2 = JSON.stringify({
    id: 'resp_cr_1',
    model: 'test-model',
    choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
    usage: { prompt_tokens: 10, completion_tokens: 2, total_tokens: 12 },
  })

  // 2. OpenAI SSE with pure standalone CR (\r) framing -> MUST succeed!
  {
    const raw = `data: ${chatChunk1}\r\rdata: ${chatChunk2}\r\rdata: [DONE]\r\r`
    const completed = await readCompletion(makeStreamResponse([raw]), {
      signal: new AbortController().signal,
      model: 'test-model',
      direct: directChat,
      maxResponseBytes: null,
    })
    assert.equal(completed.text, 'hello CR')
    assert.equal(completed.finish, 'stop')
  }

  // 3. OpenAI SSE split byte-by-byte across \r\n and standalone \r boundaries -> MUST succeed!
  {
    const raw = `data: ${chatChunk1}\r\n\r\ndata: ${chatChunk2}\r\rdata: [DONE]\n\r`
    const byteChunks = [...Buffer.from(raw, 'utf8')].map(b => Uint8Array.of(b))
    const completed = await readCompletion(makeStreamResponse(byteChunks), {
      signal: new AbortController().signal,
      model: 'test-model',
      direct: directChat,
      maxResponseBytes: null,
    })
    assert.equal(completed.text, 'hello CR')
    assert.equal(completed.finish, 'stop')
  }

  // 4. OpenAI SSE with unterminated final [DONE] event (missing blank line) -> MUST reject with DIRECT_INCOMPLETE_SSE!
  for (const suffix of ['', '\n', '\r', '\r\n']) {
    const raw = `data: ${chatChunk1}\n\ndata: ${chatChunk2}\n\ndata: [DONE]${suffix}`
    await assert.rejects(
      () => readCompletion(makeStreamResponse([raw]), {
        signal: new AbortController().signal,
        model: 'test-model',
        direct: directChat,
        maxResponseBytes: null,
      }),
      err => err.code === 'DIRECT_INCOMPLETE_SSE',
      `Unterminated OpenAI [DONE] with suffix ${JSON.stringify(suffix)} must be discarded and fail DIRECT_INCOMPLETE_SSE`,
    )
  }

  // 5. OpenAI SSE with complete [DONE]\n\n followed by unterminated trailing garbage -> trailing partial event MUST be discarded!
  {
    const raw = `data: ${chatChunk1}\n\ndata: ${chatChunk2}\n\ndata: [DONE]\n\ndata: {"truncated_unterminated":`
    const completed = await readCompletion(makeStreamResponse([raw]), {
      signal: new AbortController().signal,
      model: 'test-model',
      direct: directChat,
      maxResponseBytes: null,
    })
    assert.equal(completed.text, 'hello CR')
  }

  // 6. Messages SSE helper payloads
  const msgFrames = [
    ['message_start', { type: 'message_start', message: { id: 'msg_cr_1', role: 'assistant', model: 'test-model', content: [], usage: { input_tokens: 10, output_tokens: 0 } } }],
    ['content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }],
    ['content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'messages CR ok' } }],
    ['content_block_stop', { type: 'content_block_stop', index: 0 }],
    ['message_delta', { type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 3 } }],
    ['message_stop', { type: 'message_stop' }],
  ]

  // 6a. Messages SSE with pure standalone CR (\r) framing -> MUST succeed!
  {
    const raw = msgFrames.map(([name, obj]) => `event: ${name}\rdata: ${JSON.stringify(obj)}\r\r`).join('')
    const completed = await readMessages(makeStreamResponse([raw]), {
      signal: new AbortController().signal,
      model: 'test-model',
      direct: directMessages,
      maxResponseBytes: null,
    })
    assert.equal(completed.text, 'messages CR ok')
    assert.equal(completed.finish, 'stop')
  }

  // 6b. Messages SSE split byte-by-byte with mixed \r\n, \r, \n -> MUST succeed!
  {
    const raw = msgFrames.map(([name, obj], i) => {
      const eol = i % 3 === 0 ? '\r\n' : i % 3 === 1 ? '\r' : '\n'
      return `event: ${name}${eol}data: ${JSON.stringify(obj)}${eol}${eol}`
    }).join('')
    const byteChunks = [...Buffer.from(raw, 'utf8')].map(b => Uint8Array.of(b))
    const completed = await readMessages(makeStreamResponse(byteChunks), {
      signal: new AbortController().signal,
      model: 'test-model',
      direct: directMessages,
      maxResponseBytes: null,
    })
    assert.equal(completed.text, 'messages CR ok')
    assert.equal(completed.finish, 'stop')
  }

  // 6c. Messages SSE with unterminated final message_stop (no blank line) -> MUST reject with DIRECT_INCOMPLETE_SSE!
  for (const suffix of ['', '\n', '\r', '\r\n']) {
    const prefix = msgFrames.slice(0, -1).map(([name, obj]) => `event: ${name}\ndata: ${JSON.stringify(obj)}\n\n`).join('')
    const last = `event: message_stop\ndata: {"type":"message_stop"}${suffix}`
    await assert.rejects(
      () => readMessages(makeStreamResponse([prefix + last]), {
        signal: new AbortController().signal,
        model: 'test-model',
        direct: directMessages,
        maxResponseBytes: null,
      }),
      err => err.code === 'DIRECT_INCOMPLETE_SSE',
      `Unterminated Messages message_stop with suffix ${JSON.stringify(suffix)} must be discarded and fail DIRECT_INCOMPLETE_SSE`,
    )
  }
})

// ============================================================================
// 5. [P2 #20] RFC 9110 exact case-insensitive SSE content-type matching
// ============================================================================

test('P2 #20: direct-http matches SSE content-type case-insensitively and rejects non-exact media types like text/event-stream-extra', async () => {
  assert.equal(isEventStreamContentType('text/event-stream'), true)
  assert.equal(isEventStreamContentType('Text/Event-Stream'), true)
  assert.equal(isEventStreamContentType('  TEXT/EVENT-STREAM ; charset=utf-8 '), true)
  assert.equal(isEventStreamContentType('text/event-stream-extra'), false)
  assert.equal(isEventStreamContentType('text/event-stream-extra; charset=utf-8'), false)
  assert.equal(isEventStreamContentType('application/json; note=text/event-stream'), false)
  assert.equal(isEventStreamContentType('application/text/event-stream'), false)
  assert.equal(isEventStreamContentType(null), false)

  const direct = { api: 'openai-compatible', protocol: 'chat-completions', responseModelAliases: [] }
  const validStream = [
    `data: ${JSON.stringify({ id: 'resp_ct', model: 'm1', choices: [{ index: 0, delta: { role: 'assistant', content: 'ok' }, finish_reason: 'stop' }] })}\n\n`,
    'data: [DONE]\n\n',
  ]

  // Valid mixed-case media types with/without parameters MUST succeed
  for (const ct of ['Text/Event-Stream', 'TEXT/EVENT-STREAM; charset=utf-8', '  tExT/eVeNt-StReAm ; version=1']) {
    const completed = await readCompletion(makeStreamResponse(validStream, { contentType: ct }), {
      signal: new AbortController().signal,
      model: 'm1',
      direct,
      maxResponseBytes: null,
    })
    assert.equal(completed.text, 'ok')
  }

  // Non-exact media types containing "text/event-stream" as substring MUST reject with DIRECT_EXPECTED_SSE
  for (const badCt of [
    'text/event-stream-extra',
    'text/event-stream-extra; charset=utf-8',
    'application/json; note=text/event-stream',
    'application/text/event-stream',
    null,
  ]) {
    await assert.rejects(
      () => readCompletion(makeStreamResponse(validStream, { contentType: badCt }), {
        signal: new AbortController().signal,
        model: 'm1',
        direct,
        maxResponseBytes: null,
      }),
      err => err.code === 'DIRECT_EXPECTED_SSE',
      `content-type=${JSON.stringify(badCt)} must be rejected with DIRECT_EXPECTED_SSE`,
    )
  }
})

// ============================================================================
// 6. [P2 #22] pack-line --skip-client-build verifies staged client.js rpcMode
// ============================================================================

test('P2 #22: pack-line verifies staged client.js rpcMode and rejects mismatched --skip-client-build bundles for slots 6-9 (and 0-5)', () => {
  assert.equal(readClientRpcMode('const __UNITFLOW_RPC_MODE__ = "resource";\n'), 'resource')
  assert.equal(readClientRpcMode('const __UNITFLOW_RPC_MODE__ = "lookup";\n'), 'lookup')
  assert.equal(readClientRpcMode('// no declaration\n'), null)

  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'astra-r1-packline-'))
  try {
    // Copy minimal package root needed by packLines so we can mutate client.js in total isolation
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

    const resourceClient = buildClientBundle({ rpcMode: 'resource' })
    const lookupClient = buildClientBundle({ rpcMode: 'lookup' })
    const pkgClientPath = path.join(tmpPkg, 'client.js')

    // Case 1: Prebuilt "resource" client.js + --skip-client-build
    fs.writeFileSync(pkgClientPath, resourceClient, 'utf8')
    const outResourceOk = path.join(tmpBase, 'out-resource-ok')
    const resSlot0 = packLines({ packageRoot: tmpPkg, slots: [0], outDir: outResourceOk, skipClientBuild: true })
    assert.equal(resSlot0.ok, true)
    const packedClient0 = execFileSync('tar', ['-xzOf', resSlot0.lines[0].path, 'package/client.js'], { encoding: 'utf8' })
    assert.equal(readClientRpcMode(packedClient0), 'resource')

    // Slots 7..9 require rpcMode="lookup" -> MUST reject with CLIENT_RPC_MODE_MISMATCH and leave ZERO tarballs!
    for (const badSlots of [[7], [9], [0, 9]]) {
      const outMismatch = path.join(tmpBase, `out-mismatch-${badSlots.join('-')}`)
      assert.throws(
        () => packLines({ packageRoot: tmpPkg, slots: badSlots, outDir: outMismatch, skipClientBuild: true }),
        err => err.code === 'CLIENT_RPC_MODE_MISMATCH',
        `--skip-client-build with resource client.js must reject slots=${JSON.stringify(badSlots)}`,
      )
      assert.equal(fs.existsSync(outMismatch), false, 'Mismatch must fail before emitting partial tarballs')
    }

    // Case 2: Prebuilt "lookup" client.js + --skip-client-build
    fs.writeFileSync(pkgClientPath, lookupClient, 'utf8')
    const outLookupOk = path.join(tmpBase, 'out-lookup-ok')
    const resSlot7 = packLines({ packageRoot: tmpPkg, slots: [7], outDir: outLookupOk, skipClientBuild: true })
    assert.equal(resSlot7.ok, true)
    const packedClient7 = execFileSync('tar', ['-xzOf', resSlot7.lines[0].path, 'package/client.js'], { encoding: 'utf8' })
    assert.equal(readClientRpcMode(packedClient7), 'lookup')

    // Slot 0 requires rpcMode="resource" -> MUST reject when prebuilt client.js is "lookup"!
    assert.throws(
      () => packLines({ packageRoot: tmpPkg, slots: [0], outDir: path.join(tmpBase, 'out-lookup-slot0'), skipClientBuild: true }),
      err => err.code === 'CLIENT_RPC_MODE_MISMATCH',
    )

    // Case 3: Missing or untagged client.js + --skip-client-build
    fs.writeFileSync(pkgClientPath, '// corrupted bundle without mode\n', 'utf8')
    assert.throws(
      () => packLines({ packageRoot: tmpPkg, slots: [0], outDir: path.join(tmpBase, 'out-corrupt'), skipClientBuild: true }),
      err => err.code === 'CLIENT_RPC_MODE_MISMATCH',
    )
    fs.unlinkSync(pkgClientPath)
    assert.throws(
      () => packLines({ packageRoot: tmpPkg, slots: [0], outDir: path.join(tmpBase, 'out-missing'), skipClientBuild: true }),
      err => err.code === 'CLIENT_BUNDLE_MISSING',
    )
    assert.throws(
      () => assertClientRpcMode(pkgClientPath, 'resource', 'slot 0'),
      err => err.code === 'CLIENT_BUNDLE_MISSING',
    )

    // Case 4: Full pack (without --skip-client-build) across slots 0 (resource), 6 (lookup), 9 (lookup) builds & verifies every slot!
    const outFull = path.join(tmpBase, 'out-full')
    const fullReport = packLines({ packageRoot: PACKAGE_ROOT, slots: [0, 6, 9], outDir: outFull })
    assert.equal(fullReport.ok, true)
    const lines = loadLines()
    for (const row of fullReport.lines) {
      const lineSpec = lines.find(l => l.slot === row.slot)
      const packedClient = execFileSync('tar', ['-xzOf', row.path, 'package/client.js'], { encoding: 'utf8' })
      assert.equal(readClientRpcMode(packedClient), lineSpec.rpcMode)
    }
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true })
  }
})
