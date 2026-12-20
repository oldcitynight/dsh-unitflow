// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { Context } from '@deepseek-ai/cordis'
import AgentLoop from '@deepseek-ai/dsh-agent-loop'
import Projections from '@deepseek-ai/dsh-session-projection'
import { terminalEnvironment } from '../platform/terminal.mjs'
import {
  SESSION_STORE_PACKAGE,
  SessionsPlugin,
  createSessionCompat,
  resolveAgentLoopPluginConfig,
} from '../compat/dsh-shims.mjs'
import {
  extractProviderRetryAfterMs,
  isRetryableDirectHttpOrSseError,
  isRetryableDirectTransportError,
  parseRetryAfterMs,
  readCompletion,
} from '../direct-http.mjs'
import { readMessages } from '../messages-stream.mjs'
import { createDshLlmAdapter } from '../adapter/llm-adapter.mjs'
import { createDshWorkspaceAdapter } from '../adapter/tools-adapter.mjs'
import {
  SWE_UNITFLOW_PROFILE,
  attachSweWorkspaceAuditSnapshot,
  registerSweUnitFlowTools,
} from '../adapter/swe-unitflow.mjs'
import nativeDefaults from '../policies/dsh-native-tool-defaults.json' with { type: 'json' }
import { createTempWorkspace, startMockSseServer } from './helpers/mock-sse-server.mjs'

function initTempGitRepo(ws) {
  const git = args => execFileSync('git', ['-C', ws.projectRoot, ...args], { encoding: 'utf8' })
  git(['init', '-q'])
  git(['config', 'user.email', 'test@unitflow.local'])
  git(['config', 'user.name', 'UnitFlow Test'])
  fs.mkdirSync(path.join(ws.projectRoot, 'src'), { recursive: true })
  fs.writeFileSync(path.join(ws.projectRoot, 'src', 'app.js'), 'export const value = 1\n', 'utf8')
  git(['add', '.'])
  git(['commit', '-q', '-m', 'init'])
}

test('Tier 2: terminalEnvironment preserves developer toolchain vars while scrubbing credentials', () => {
  const env = terminalEnvironment({
    PATH: '/usr/bin',
    HOME: '/home/dev',
    GOPATH: '/opt/go',
    GOMODCACHE: '/opt/go/pkg/mod',
    GOCACHE: '/opt/go-cache',
    PYTHONPATH: '/opt/py',
    CARGO_HOME: '/opt/cargo',
    NODE_PATH: '/opt/node_modules',
    XDG_CACHE_HOME: '/opt/xdg-cache',
    OPENAI_API_KEY: 'sk-dsh-secret-1',
    API_TOKEN: 'tok-dsh-secret-2',
    AWS_SECRET_ACCESS_KEY: 'aws-dsh-secret-3',
  }, [], 'linux')
  assert.equal(env.GOPATH, '/opt/go')
  assert.equal(env.GOMODCACHE, '/opt/go/pkg/mod')
  assert.equal(env.GOCACHE, '/opt/go-cache')
  assert.equal(env.PYTHONPATH, '/opt/py')
  assert.equal(env.CARGO_HOME, '/opt/cargo')
  assert.equal(env.NODE_PATH, '/opt/node_modules')
  assert.equal(env.XDG_CACHE_HOME, '/opt/xdg-cache')
  assert.equal(env.OPENAI_API_KEY, undefined)
  assert.equal(env.API_TOKEN, undefined)
  assert.equal(env.AWS_SECRET_ACCESS_KEY, undefined)
})

test('Tier 2: opt-in SWE UnitFlow equips digest/diff/read/search/blackbox-probe with credential scrub, privacyMode, & repo immutability', async t => {
  const ws = createTempWorkspace('dsh-mainline-swe-')
  t.after(ws.cleanup)
  initTempGitRepo(ws)
  const appPath = path.join(ws.projectRoot, 'src', 'app.js')
  fs.writeFileSync(appPath, 'export const value = 77\n// DSH_SWE_MARKER\n', 'utf8')
  fs.mkdirSync(path.join(ws.projectRoot, 'src', 'credentials'), { recursive: true })
  const credSource = path.join(ws.projectRoot, 'src', 'credentials', 'provider.js')
  fs.writeFileSync(credSource, 'export const ok = true\n', 'utf8')
  fs.writeFileSync(path.join(ws.projectRoot, '.env'), 'SECRET=top\n', 'utf8')
  const expectedSha = createHash('sha256').update(fs.readFileSync(appPath)).digest('hex')

  const config = {
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    sweUnitFlow: true,
    direct: { runtime: { privacyMode: 'repository' } },
  }
  const workspace = createDshWorkspaceAdapter({ ctx: null, config })
  attachSweWorkspaceAuditSnapshot(workspace, config)
  const snap = await workspace.auditDiffSnapshot()
  assert.equal(snap.profile, SWE_UNITFLOW_PROFILE)
  assert.equal(snap.available, true)
  const paths = snap.changedFiles.map(f => f.path)
  assert.ok(paths.includes('src/app.js'))
  assert.ok(paths.includes('src/credentials/provider.js'), 'repository mode allows source file under src/credentials/')
  assert.ok(!paths.includes('.env'), '.env must always remain private even in repository mode')
  assert.equal(snap.changedFiles.find(f => f.path === 'src/app.js').sha256, expectedSha)

  const registered = new Map()
  const fakeEngine = {
    roleTools: {
      registerTool(spec) {
        for (const role of spec.roles) {
          if (!registered.has(role)) registered.set(role, new Map())
          registered.get(role).set(spec.toolId, spec)
        }
        return () => {}
      },
    },
  }
  registerSweUnitFlowTools(fakeEngine, { workspace, config })
  const ctx = { unitId: 'u-dsh-swe', runtime: { cwd: ws.projectRoot } }

  const digRes = await registered.get('executor').get('swe_changed_files_digest').execute({}, ctx)
  assert.equal(digRes.changedFiles.find(f => f.path === 'src/app.js').sha256, expectedSha)
  const diffRes = await registered.get('result_check').get('swe_workspace_diff').execute({ path: 'src/app.js' }, ctx)
  assert.ok(JSON.stringify(diffRes).includes('value = 77'))
  const readRes = await registered.get('result_check').get('swe_workspace_read').execute({ filePath: 'src/app.js' }, ctx)
  assert.ok(JSON.stringify(readRes).includes('DSH_SWE_MARKER'))
  const searchRes = await registered.get('result_check').get('swe_workspace_search').execute({ pattern: 'DSH_SWE_MARKER' }, ctx)
  assert.ok(JSON.stringify(searchRes).includes('src/app.js'))

  const origKey = process.env.OPENAI_API_KEY
  process.env.OPENAI_API_KEY = 'sk-dsh-must-not-leak'
  try {
    const probeOk = await registered.get('result_check').get('swe_blackbox_probe').execute({
      command: 'echo "KEY=${OPENAI_API_KEY:-SCRUBBED}"',
    }, ctx)
    assert.equal(probeOk.exitCode, 0)
    assert.equal(probeOk.treeUnchanged, true)
    assert.ok(probeOk.stdout.includes('KEY=SCRUBBED'))
  } finally {
    if (origKey === undefined) delete process.env.OPENAI_API_KEY
    else process.env.OPENAI_API_KEY = origKey
  }

  const probeDirty = await registered.get('result_check').get('swe_blackbox_probe').execute({
    command: 'echo dirty > src/dirty-dsh.txt',
  }, ctx)
  assert.equal(probeDirty.treeUnchanged, false)
  assert.equal(probeDirty.warning, 'WORKSPACE_MUTATED_DURING_PROBE')
})

test('Tier 3: DSH HTTP/SSE transient retry covers ChatCompletions & Anthropic Messages SSE overload while preserving non-retryable guards', async t => {
  assert.equal(parseRetryAfterMs('4'), 4000)
  assert.equal(extractProviderRetryAfterMs({ retry_after_ms: 900 }), 900)

  // OpenAI-compatible HTTP 200 SSE backend error
  const oaiStream = new ReadableStream({
    start(ctrl) {
      ctrl.enqueue(new TextEncoder().encode(
        'data: ' + JSON.stringify({ error: { type: 'server_error', code: 'server_is_overloaded', message: 'overloaded', retry_after_ms: 30 } }) + '\n\n',
      ))
      ctrl.close()
    },
  })
  let oaiErr = null
  try {
    await readCompletion(new Response(oaiStream, { status: 200, headers: { 'content-type': 'text/event-stream' } }), { model: 'demo' })
  } catch (err) {
    oaiErr = err
  }
  assert.ok(oaiErr)
  assert.equal(oaiErr.code, 'DIRECT_BACKEND_ERROR')
  assert.equal(oaiErr.retryAfterMs, 30)
  assert.equal(isRetryableDirectHttpOrSseError(oaiErr), true)
  assert.equal(isRetryableDirectTransportError(oaiErr), true)

  // Anthropic Messages HTTP 200 SSE error event
  const msgStream = new ReadableStream({
    start(ctrl) {
      ctrl.enqueue(new TextEncoder().encode(
        'event: error\ndata: ' + JSON.stringify({ type: 'error', error: { type: 'overloaded_error', message: 'overloaded' } }) + '\n\n',
      ))
      ctrl.close()
    },
  })
  let msgErr = null
  try {
    await readMessages(new Response(msgStream, { status: 200, headers: { 'content-type': 'text/event-stream' } }), { model: 'demo' })
  } catch (err) {
    msgErr = err
  }
  assert.ok(msgErr)
  assert.equal(msgErr.code, 'DIRECT_BACKEND_ERROR')
  assert.equal(isRetryableDirectHttpOrSseError(msgErr), true)

  // Non-retryables
  assert.equal(isRetryableDirectHttpOrSseError(Object.assign(new Error('quota'), { httpStatus: 429, providerError: { code: 'insufficient_quota' } })), false)
  assert.equal(isRetryableDirectHttpOrSseError(Object.assign(new Error('limit'), { httpStatus: 429, providerError: { type: 'usage_limit' } })), false)
  assert.equal(isRetryableDirectHttpOrSseError(Object.assign(new Error('413'), { httpStatus: 413 })), false)
  assert.equal(isRetryableDirectHttpOrSseError(Object.assign(new Error('ctx'), { code: 'DIRECT_CONTEXT_LENGTH_EXCEEDED' })), false)

  // End-to-end bounded retry on DSH adapter
  const ws = createTempWorkspace('dsh-mainline-retry-')
  t.after(ws.cleanup)
  const server = await startMockSseServer(() => ({ text: 'ok' }))
  t.after(() => server.close())
  const adapter = createDshLlmAdapter({
    ctx: null,
    config: {
      projectRoot: ws.projectRoot,
      directory: ws.directory,
      provider: 'demo',
      model: 'demo',
      direct: {
        endpoint: server.endpoint,
        transportRetry: { maxRetries: 2, baseDelayMs: 5, maxDelayMs: 20 },
      },
    },
  })
  const req = { logicalStep: 1, purpose: 'task' }
  const err429 = Object.assign(new Error('429'), { httpStatus: 429, retryAfterMs: 5 })
  assert.equal(await adapter.shouldRetryTransport(req, err429), true)
  assert.equal(await adapter.shouldRetryTransport(req, err429), true)
  assert.equal(await adapter.shouldRetryTransport(req, err429), false)
  assert.equal(await adapter.shouldRetryTransport({ logicalStep: 2 }, Object.assign(new Error('quota'), { httpStatus: 429, providerError: { code: 'insufficient_quota' } })), false)
})

test('Upstream DSH 0.3.0-rc.1 + Cordis 4.2.0: dsh-session-store, dsh-session-data-persisted, AgentLoop z.never(), and list_host/change_host policy', async () => {
  assert.equal(SESSION_STORE_PACKAGE, '@deepseek-ai/dsh-session-store')
  assert.equal(resolveAgentLoopPluginConfig(AgentLoop), undefined, '0.3.0-rc.1 AgentLoop.Config.agents is z.never() -> must resolve to undefined')

  const ctx = new Context()
  try {
    await ctx.plugin(SessionsPlugin)
    await ctx.plugin(Projections)
    assert.ok(ctx.get('sessions'), 'SessionsPlugin must provide sessions service')
    assert.ok(ctx.get('sessionData'), 'SessionsPlugin must provide sessionData service on 0.3.0-rc.1')
    const detached = createSessionCompat('mainline-030-session', [], undefined, 0, { ctx })
    assert.equal(detached.id, 'mainline-030-session')
    assert.equal(ctx.get('sessionProjections').stateOf(detached, 'nonexistentKey'), undefined)
  } finally {
    await ctx.fiber.dispose()
  }

  // Verify 0.3.0-rc.1 exec-host tools are classified under denied-by-default exec_host_switching family
  const fam = nativeDefaults.nativeTools?.find(entry => entry.family === 'exec_host_switching')
  assert.ok(fam, 'exec_host_switching family must exist in policies/dsh-native-tool-defaults.json')
  assert.deepEqual(fam.roles, [], 'exec_host_switching must be denied by default across all UnitFlow roles')
  assert.ok(fam.tools.includes('list_host'))
  assert.ok(fam.tools.includes('change_host'))
})
