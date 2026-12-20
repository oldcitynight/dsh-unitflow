// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { Worker } from 'node:worker_threads'
import { randomUUID } from 'node:crypto'
import { Context } from '@deepseek-ai/cordis'
import Llm, { LlmError } from '@deepseek-ai/dsh-llm'
import { SessionsPlugin as Sessions } from '../compat/dsh-shims.mjs'
import Projections from '@deepseek-ai/dsh-session-projection'
import * as LlmRetry from '@deepseek-ai/dsh-llm-retry'
import { digest } from 'unitflow-core/graph'
import { DirectJournal } from 'unitflow-core/engine/execution/direct-journal.mjs'
import { createDshLlmAdapter } from '../adapter/llm-adapter.mjs'
import { createDshBlobStore } from '../adapter/blob-store.mjs'
import { ExecutionOutput } from '../execution-output.mjs'
import { importWorkflowPerformance } from '../performance-history.mjs'
import { PERFORMANCE_KEY } from '../performance-common.mjs'
import { advancePerformanceState, initialPerformanceState } from '../performance-state.mjs'
import { openWorkflowStorage, storageBinding, writeStored } from '../workflow-io.mjs'
import {
  convertWorkflowInstance,
  resolveTargetRelease,
  verifyContinuationJournal,
} from '../scripts/convert.mjs'
import { createTempWorkspace } from './helpers/mock-sse-server.mjs'

const seal = value => {
  const body = JSON.parse(JSON.stringify(value))
  return { ...body, checksum: digest(body) }
}
const encodeSealed = value => Buffer.from(JSON.stringify(seal(value)) + '\n', 'utf8')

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

function fastPolicy(maxRetries = 2, initialDelayMs = 2) {
  return {
    mode: 'normal',
    maxRetries,
    retryableCodes: ['TRANSPORT'],
    initialDelayMs,
    maxDelayMs: Math.max(5, initialDelayMs * 2),
    jitterRatio: 0,
  }
}

function createFilesWorkflowFixture(prefix) {
  const ws = createTempWorkspace(prefix)
  const binding = storageBinding(ws.storageRoot, ws.directory)
  const release = resolveTargetRelease()
  fs.writeFileSync(
    path.join(ws.directory, '.workflow-storage-v1'),
    'files-compatibility-v1\n' + JSON.stringify({ binding, release }) + '\n',
    { mode: 0o600 },
  )
  return { ws, binding, release }
}

function makePerfRunner(directory, workflowId = 'wf_r7_12') {
  const owner = { id: 'owner-session-r7-12', snapshotEvents: () => [] }
  let perfState = initialPerformanceState()
  const published = []
  let order = 0
  const monitor = {
    ancestors: () => [],
    publish: (_targets, sample) => {
      published.push(sample)
      perfState = advancePerformanceState(perfState, sample, ++order)
    },
  }
  const runner = {
    workflowId,
    config: { directory },
    controller: { session: owner },
    ctx: {
      get: key => (key === 'dynamicContextPerformance' ? monitor : undefined),
      sessionProjections: {
        stateOf: (_session, key) => (key === PERFORMANCE_KEY ? perfState : undefined),
      },
    },
  }
  return { runner, published, getPerfState: () => perfState }
}

// ============================================================================
// 1. [R7 P2 #12] SQLite-only attempt & revision history MUST be discovered by
//    both performance-history.mjs and execution-output.mjs with ZERO physical dirs
// ============================================================================

test('R7 P2 #12: SQLite-only attempt_demo/trace.json and revisions/rev_demo/role.json produce full performance samples and display events with zero physical directories on disk', async () => {
  const ws = createTempWorkspace('astra-r7-12-sqlite-history-')
  const storage = openWorkflowStorage({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    storageFormat: 'sqlite',
  })

  try {
    const blobs = createDshBlobStore({ directory: ws.directory }, storage)
    const trace = {
      schema: 3,
      sessionId: 'sess-direct-demo',
      assembly: { task: { id: 'task-demo-1', attemptId: 'attempt_demo' } },
      requests: [
        {
          ordinal: 1,
          status: 'COMPLETE',
          purpose: 'task',
          usage: {
            prompt_tokens: 120,
            completion_tokens: 45,
            prompt_cache_hit_tokens: 20,
          },
        },
        {
          ordinal: 2,
          status: 'PREPARED',
          purpose: 'task',
        },
      ],
      events: [
        {
          type: 'assistant/response',
          time: 1_700_000_001_000,
          data: {
            text: 'Checking workspace files.',
            reasoning: 'Inspecting demo state.',
            finish: 'tool_calls',
          },
        },
        {
          type: 'tool/call',
          time: 1_700_000_001_100,
          data: {
            callId: 'call_demo_1',
            name: 'read',
            arguments: { path: 'README.md' },
          },
        },
        {
          type: 'tool/result',
          time: 1_700_000_001_350,
          data: {
            callId: 'call_demo_1',
            name: 'read',
            content: [{ type: 'text', text: 'hello world' }],
          },
        },
      ],
    }
    const roleRecord = {
      runId: 'rev_demo',
      role: 'reviewer',
      createdAt: '2026-01-01T00:00:02.000Z',
      calls: [
        {
          sequence: 1,
          phase: 'COMPLETE',
          purpose: 'review',
          response: {
            text: 'Looks good.',
            finish: 'stop',
            usage: { prompt_tokens: 80, completion_tokens: 15 },
          },
        },
      ],
    }

    // Write SQLite-only logical records (no physical parent directories created)
    blobs.writeBytes('attempt_demo/trace.json', Buffer.from(JSON.stringify(trace), 'utf8'))
    blobs.writeBytes('revisions/rev_demo/role.json', Buffer.from(JSON.stringify(roleRecord), 'utf8'))
    // Also place a plain SQLite blob & a plain physical file whose names match attempt_*
    // to verify neither triggers ENOTDIR or false warnings.
    writeStored(path.join(ws.directory, 'attempt_plain_blob'), Buffer.from('not-a-dir', 'utf8'))
    fs.writeFileSync(path.join(ws.directory, 'attempt_plain_file'), 'plain-disk-file', { mode: 0o600 })

    // Confirm ZERO physical attempt_demo/ or revisions/ directories exist on disk
    assert.equal(fs.existsSync(path.join(ws.directory, 'attempt_demo')), false)
    assert.equal(fs.existsSync(path.join(ws.directory, 'revisions')), false)

    // (a) performance-history.mjs imports direct request, direct tool, AND role request samples
    const cutoff = Date.now() + 60_000
    const sqliteOnlyPerf = makePerfRunner(ws.directory)
    await importWorkflowPerformance(sqliteOnlyPerf.runner, cutoff)

    assert.equal(sqliteOnlyPerf.published.length, 3, 'Expected 1 direct model sample + 1 direct tool sample + 1 role sample')
    const directReq = sqliteOnlyPerf.published.find(s => s.id === 'wf_r7_12:direct:attempt_demo:model:1')
    const directTool = sqliteOnlyPerf.published.find(s => s.id === 'tool:direct:attempt_demo:call_demo_1')
    const roleReq = sqliteOnlyPerf.published.find(s => s.id === 'wf_r7_12:role:rev_demo:1')
    assert.ok(directReq, 'Direct model request sample must be imported from SQLite-only attempt_demo/trace.json')
    assert.deepEqual(directReq.usage, {
      uncachedInputTokens: 100,
      outputTokens: 45,
      cacheReadTokens: 20,
      cacheWriteTokens: 0,
    })
    assert.ok(directTool, 'Direct tool sample must be imported from SQLite-only attempt_demo/trace.json')
    assert.equal(directTool.toolMs, 250)
    assert.ok(roleReq, 'Role request sample must be imported from SQLite-only revisions/rev_demo/role.json')
    assert.equal(roleReq.source, 'reviewer')
    assert.equal(roleReq.usage.uncachedInputTokens, 80)

    // (b) execution-output.mjs imports display events with zero warnings
    const outputSqliteOnly = new ExecutionOutput(ws.directory)
    await outputSqliteOnly.importHistory(sqliteOnlyPerf.runner)
    const viewSqliteOnly = outputSqliteOnly.read()
    assert.equal(viewSqliteOnly.warning, null, 'SQLite-only history import must not set a warning')
    const kindsSqliteOnly = viewSqliteOnly.items.map(item => `${item.stage}:${item.kind}:${item.title}`)
    assert.ok(kindsSqliteOnly.includes('EXECUTING:model:Model request'), 'Direct model display row must be imported')
    assert.ok(kindsSqliteOnly.includes('EXECUTING:tool:read'), 'Direct tool display row must be imported')
    assert.ok(kindsSqliteOnly.includes('reviewer:model:Model request'), 'Role model display row must be imported')

    // (c) Creating empty physical attempt_demo/ and revisions/rev_demo/ directories must produce
    //     identical deduplicated performance samples and identical display rows (zero duplication)
    fs.mkdirSync(path.join(ws.directory, 'attempt_demo'), { recursive: true, mode: 0o700 })
    fs.mkdirSync(path.join(ws.directory, 'revisions', 'rev_demo'), { recursive: true, mode: 0o700 })

    const withPhysicalDirsPerf = makePerfRunner(ws.directory)
    await importWorkflowPerformance(withPhysicalDirsPerf.runner, cutoff)
    assert.deepEqual(
      withPhysicalDirsPerf.published,
      sqliteOnlyPerf.published,
      'SQLite-only and physical-directory discovery must produce identical deduplicated performance samples',
    )

    // Fresh ExecutionOutput on a second DB would import the same items; test fresh display import
    // on a clean directory copy that has physical dirs from the start to compare exact row counts.
    const wsControl = createTempWorkspace('astra-r7-12-sqlite-control-')
    const controlStorage = openWorkflowStorage({
      projectRoot: wsControl.projectRoot,
      storageRoot: wsControl.storageRoot,
      directory: wsControl.directory,
      storageFormat: 'sqlite',
    })
    try {
      const controlBlobs = createDshBlobStore({ directory: wsControl.directory }, controlStorage)
      fs.mkdirSync(path.join(wsControl.directory, 'attempt_demo'), { recursive: true, mode: 0o700 })
      fs.mkdirSync(path.join(wsControl.directory, 'revisions', 'rev_demo'), { recursive: true, mode: 0o700 })
      controlBlobs.writeBytes('attempt_demo/trace.json', Buffer.from(JSON.stringify(trace), 'utf8'))
      controlBlobs.writeBytes('revisions/rev_demo/role.json', Buffer.from(JSON.stringify(roleRecord), 'utf8'))

      const controlPerf = makePerfRunner(wsControl.directory)
      const controlOutput = new ExecutionOutput(wsControl.directory)
      await controlOutput.importHistory(controlPerf.runner)
      const viewControl = controlOutput.read()
      assert.equal(viewControl.warning, null)
      assert.deepEqual(
        viewSqliteOnly.items.map(i => ({ stage: i.stage, kind: i.kind, title: i.title, state: i.state, preview: i.preview })),
        viewControl.items.map(i => ({ stage: i.stage, kind: i.kind, title: i.title, state: i.state, preview: i.preview })),
        'SQLite-only attempt/revision history must produce identical display events as when physical directories exist',
      )
    } finally {
      controlStorage.close()
      wsControl.cleanup()
    }
  } finally {
    storage.close()
    ws.cleanup()
  }
})

// ============================================================================
// 2. [R7 P2 #15] Files-mode conversion must NOT misclassify an active append
//    as DIRECT_JOURNAL_UNCOMMITTED_TAIL, while genuine crashed tails STILL fail
// ============================================================================

test('R7 P2 #15 (files mode): paused live DirectJournal.append reports DIRECT_EXECUTION_LEASE_HELD (never uncommitted tail), live concurrent head publication verifies at seq 2, and genuine crashed tails still throw DIRECT_JOURNAL_UNCOMMITTED_TAIL', async () => {
  const { ws } = createFilesWorkflowFixture('astra-r7-15-files-append-')
  const blobs = createDshBlobStore({ directory: ws.directory })
  const identity = { workflowId: 'wf_r7_15', runId: 'run_r7_15', attemptId: 'attempt_1' }
  const journal = new DirectJournal(blobs, 'attempt_1', identity)

  try {
    // Seed committed sequence 1
    const rec1 = journal.append('DISPATCHED', { step: 1 })
    assert.equal(rec1.sequence, 1)

    // (a) Pause inside a real DirectJournal.append() right after record-2.json becomes visible
    //     and BEFORE head.json (seq 2) is published (holding .blobs-tx.lock).
    const origWriteBytes = blobs.writeBytes.bind(blobs)
    let pausedChecked = false
    let observedPauseError = null
    blobs.writeBytes = function interceptedWriteBytes(key, bytes, opts) {
      const result = origWriteBytes(key, bytes, opts)
      if (!pausedChecked && key === 'attempt_1/continuation/record-2.json') {
        pausedChecked = true
        assert.equal(fs.existsSync(path.join(ws.directory, 'attempt_1/continuation/record-2.json')), true)
        assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), true)
        const filesBeforeDryRun = fs.readdirSync(ws.directory).sort()
        try {
          convertWorkflowInstance(ws.directory, {
            projectRoot: ws.projectRoot,
            storageRoot: ws.storageRoot,
            dryRun: true,
          })
          assert.fail('Expected paused active append dry-run to report active writer contention')
        } catch (err) {
          observedPauseError = err
        }
        assert.deepEqual(
          fs.readdirSync(ws.directory).sort(),
          filesBeforeDryRun,
          'Read-only dry-run during active append must not create or delete any files',
        )
      }
      return result
    }

    let rec2
    try {
      rec2 = journal.append('TOOL_FINISHED', { step: 2 })
    } finally {
      blobs.writeBytes = origWriteBytes
    }
    assert.equal(pausedChecked, true)
    assert.equal(rec2.sequence, 2)
    assert.equal(
      observedPauseError?.code,
      'DIRECT_EXECUTION_LEASE_HELD',
      `Paused live append MUST throw DIRECT_EXECUTION_LEASE_HELD, not ${observedPauseError?.code}`,
    )

    // Once head 2 is published and lease released, the exact same journal verifies at seq 2!
    const afterPublish = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      dryRun: true,
    })
    assert.equal(afterPublish.ok, true)
    assert.equal(afterPublish.checkpoints.length, 1)
    assert.equal(afterPublish.checkpoints[0].headPhase, 'TOOL_FINISHED')
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock.owner')), false)

    // (b) Live concurrent Worker holding .blobs-tx.lock, pausing ~25ms between record-3.json
    //     and head.json (seq 3): dry-run MUST wait briefly, retry cleanly, and verify at seq 3!
    const rec3Obj = seal({
      schema: 1,
      sequence: 3,
      previous: rec2.checksum,
      identity,
      phase: 'TOOL_FINISHED',
      data: { step: 3 },
    })
    const head3Obj = seal({ schema: 1, sequence: 3, record: rec3Obj.checksum })
    const syncSab = new SharedArrayBuffer(8)
    const syncArr = new Int32Array(syncSab)

    const workerScript = `
      import fs from 'node:fs'
      import path from 'node:path'
      import { workerData } from 'node:worker_threads'
      import { acquireFileLease } from ${JSON.stringify(new URL('../platform/store.mjs', import.meta.url).href)}

      const { workflowDir, contDir, recFile, recContent, headContent, holdLease, delayMs, syncSab } = workerData
      const sync = new Int32Array(syncSab)
      const lease = holdLease ? acquireFileLease(path.join(workflowDir, '.blobs-tx.lock')) : null
      try {
        fs.writeFileSync(path.join(contDir, recFile), recContent, { mode: 0o600 })
        Atomics.store(sync, 0, 1)
        Atomics.notify(sync, 0)
        Atomics.wait(sync, 1, 0, delayMs)
        const tmp = path.join(contDir, '.head-worker.tmp')
        fs.writeFileSync(tmp, headContent, { mode: 0o600 })
        fs.renameSync(tmp, path.join(contDir, 'head.json'))
      } finally {
        lease?.release()
      }
    `

    const contDir = path.join(ws.directory, 'attempt_1', 'continuation')
    const runConcurrentWorker = async ({ recFile, recObj, headObj, holdLease, delayMs }) => {
      Atomics.store(syncArr, 0, 0)
      const worker = new Worker(workerScript, {
        eval: true,
        workerData: {
          workflowDir: ws.directory,
          contDir,
          recFile,
          recContent: JSON.stringify(recObj) + '\n',
          headContent: JSON.stringify(headObj) + '\n',
          holdLease,
          delayMs,
          syncSab,
        },
      })
      const workerDone = new Promise((resolve, reject) => {
        worker.once('error', reject)
        worker.once('exit', code => (code === 0 ? resolve() : reject(new Error(`Worker exited ${code}`))))
      })
      // Block until worker has published record-(N+1).json BEFORE head-(N+1).json
      while (Atomics.load(syncArr, 0) === 0) {
        Atomics.wait(syncArr, 0, 0, 10)
      }
      const report = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        dryRun: true,
      })
      await workerDone
      return report
    }

    const lockedWorkerReport = await runConcurrentWorker({
      recFile: 'record-3.json',
      recObj: rec3Obj,
      headObj: head3Obj,
      holdLease: true,
      delayMs: 30,
    })
    assert.equal(lockedWorkerReport.ok, true)
    assert.equal(lockedWorkerReport.checkpoints.length, 1)
    assert.equal(lockedWorkerReport.checkpoints[0].headPhase, 'TOOL_FINISHED')
    const verifiedAfter3 = verifyContinuationJournal(
      {
        mode: 'files',
        workflowDir: ws.directory,
        exists: k => fs.existsSync(path.join(ws.directory, k)),
        readBytes: k => fs.readFileSync(path.join(ws.directory, k)),
        resolveSnapshotRelKey: (p, r) => `${p}/${path.basename(r)}`,
      },
      'attempt_1/continuation',
    )
    assert.equal(verifiedAfter3.head.sequence, 3)

    // Unlocked concurrent worker publishing head 4 ~15ms after valid chained record 4
    const rec4Obj = seal({
      schema: 1,
      sequence: 4,
      previous: rec3Obj.checksum,
      identity,
      phase: 'TOOL_FINISHED',
      data: { step: 4 },
    })
    const head4Obj = seal({ schema: 1, sequence: 4, record: rec4Obj.checksum })
    const unlockedWorkerReport = await runConcurrentWorker({
      recFile: 'record-4.json',
      recObj: rec4Obj,
      headObj: head4Obj,
      holdLease: false,
      delayMs: 15,
    })
    assert.equal(unlockedWorkerReport.ok, true)
    assert.equal(unlockedWorkerReport.checkpoints.length, 1)

    // (c) Genuine crashed uncommitted tail MUST STILL throw DIRECT_JOURNAL_UNCOMMITTED_TAIL:
    //     c1) No lease held (both dryRun: true AND dryRun: false where converter holds .direct-execution.lock!)
    const rec5Bytes = encodeSealed({
      schema: 1,
      sequence: 5,
      previous: rec4Obj.checksum,
      identity,
      phase: 'BLOCKED',
      data: { step: 5 },
    })
    fs.writeFileSync(path.join(contDir, 'record-5.json'), rec5Bytes, { mode: 0o600 })

    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        dryRun: true,
      }),
      err => err?.code === 'DIRECT_JOURNAL_UNCOMMITTED_TAIL',
      'Genuine crashed uncommitted tail (no lease) must throw DIRECT_JOURNAL_UNCOMMITTED_TAIL on dryRun',
    )
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        dryRun: false,
      }),
      err => err?.code === 'DIRECT_JOURNAL_UNCOMMITTED_TAIL',
      'Genuine crashed uncommitted tail must still throw DIRECT_JOURNAL_UNCOMMITTED_TAIL during non-dry-run (converter owns .direct-execution.lock)',
    )

    //     c2) Dead/stale .blobs-tx.lock.owner left by a crashed process MUST NOT mask an uncommitted tail!
    const deadChild = spawnSync(process.execPath, ['-e', 'process.exit(0)'])
    assert.ok(Number.isInteger(deadChild.pid) && deadChild.pid > 0)
    const staleOwner = {
      host: os.hostname(),
      pid: deadChild.pid,
      token: randomUUID(),
      acquiredAt: Date.now() - 10_000,
      backend: 'wx',
    }
    if (process.platform === 'linux') {
      try { staleOwner.boot = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim() } catch {}
      try { staleOwner.pidNamespace = fs.readlinkSync('/proc/self/ns/pid') } catch {}
      try { staleOwner.machine = fs.readFileSync('/etc/machine-id', 'utf8').trim() } catch {}
    }
    const staleSentinel = path.join(ws.directory, '.blobs-tx.lock.owner')
    fs.writeFileSync(staleSentinel, JSON.stringify(staleOwner), { mode: 0o600 })
    try {
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          dryRun: true,
        }),
        err => err?.code === 'DIRECT_JOURNAL_UNCOMMITTED_TAIL',
        'Stale dead-PID lease sentinel must still classify a crashed tail as DIRECT_JOURNAL_UNCOMMITTED_TAIL',
      )
    } finally {
      fs.rmSync(staleSentinel, { force: true })
    }
  } finally {
    ws.cleanup()
  }
})

// ============================================================================
// 3. [R7 P2 #16] Rebinding synchronously inside llm/retry-started (or llm/retry)
//    persistence callback MUST preserve retryId and spent budget [1, 2]
// ============================================================================

test('R7 P2 #16: aborting and rebinding synchronously inside llm/retry-started persistence callback preserves retryId and spent explicit budget [1, 2] and declines retry #3', async () => {
  const ctx = await createRetryCordisContext({
    provOne: fastPolicy(1),
    provTwo: fastPolicy(2),
  })
  const ws = createTempWorkspace('astra-r7-16-rebind-persist-')

  try {
    const endpoint = 'http://127.0.0.1:9/v1/chat/completions'
    const llm = createDshLlmAdapter({
      ctx,
      config: {
        projectRoot: ws.projectRoot,
        directory: ws.directory,
        provider: 'provTwo',
        model: 'mock-model',
        direct: {
          endpoint,
          api: 'openai-compatible',
          protocol: 'chat-completions',
          responseModelAliases: [],
        },
      },
    })

    const transportErr = () => new LlmError('fetch failed (ECONNRESET)', 'TRANSPORT')
    const baseFail = { phase: 'NO_HTTP_RESPONSE', code: 'ECONNRESET' }
    const routeTwo = { provider: 'provTwo', sourceSessionId: 'parent_r7_16', endpoint }
    const routeOne = { provider: 'provOne', sourceSessionId: 'parent_r7_16', endpoint }

    // (a) Exact Codex #16 counterexample:
    //     maxRetries = 2; inside llm/retry-started persistence callback, abort old signal and
    //     synchronously rebind with the SAME requestId and emitted retryId!
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const ac3 = new AbortController()
      const persistedRetryOrdinals = []
      const persistedRetryIds = []
      let emittedRetryId = null
      let reboundCall2Promise = null

      const r1 = {
        purpose: 'task',
        requestId: 'req-r7-16-exact',
        logicalStep: 1,
        sequence: 1,
        endpoint,
        transportFailure: baseFail,
      }
      const r2 = {
        purpose: 'task',
        requestId: 'req-r7-16-exact',
        logicalStep: 1,
        sequence: 2,
        retryOf: 1,
        endpoint,
        transportFailure: baseFail,
      }
      const r3 = {
        purpose: 'task',
        requestId: 'req-r7-16-exact',
        logicalStep: 1,
        sequence: 3,
        retryOf: 2,
        endpoint,
        transportFailure: baseFail,
      }

      const recordEvents = req => {
        const last = req.retryEvents?.at(-1)
        if (!last) return null
        if (last.type === 'llm/retry') {
          persistedRetryOrdinals.push(last.data.retry)
          persistedRetryIds.push(last.data.retryId)
        }
        return last
      }

      const persist1 = () => {
        const last = recordEvents(r1)
        if (last?.type === 'llm/retry-started' && !reboundCall2Promise) {
          emittedRetryId = last.data.retryId
          r2.retryId = emittedRetryId
          // Abort old signal AND synchronously rebind from inside llm/retry-started persistence callback!
          ac1.abort(new Error('ABORT_INSIDE_RETRY_STARTED'))
          reboundCall2Promise = llm.shouldRetryTransport(r2, transportErr(), {
            signal: ac2.signal,
            persist: () => { recordEvents(r2) },
            route: routeTwo,
          })
        }
      }

      await assert.rejects(
        () => llm.shouldRetryTransport(r1, transportErr(), {
          signal: ac1.signal,
          persist: persist1,
          route: routeTwo,
        }),
        err => err?.name === 'AbortError' || err?.message === 'ABORT_INSIDE_RETRY_STARTED',
        'Old aborted call must settle in AbortError',
      )

      assert.ok(emittedRetryId, 'Expected llm/retry-started to emit retryId')
      assert.ok(reboundCall2Promise, 'Expected synchronous rebind to have started inside llm/retry-started persist')

      const d2 = await reboundCall2Promise
      assert.equal(d2, true, 'Rebound call #2 must use remaining retry #2 of 2')

      r3.retryId = emittedRetryId
      const d3 = await llm.shouldRetryTransport(r3, transportErr(), {
        signal: ac3.signal,
        persist: () => { recordEvents(r3) },
        route: routeTwo,
      })
      assert.equal(d3, false, 'Call #3 must decline retry (budget exhausted at 2), NEVER returning true!')
      assert.deepEqual(
        persistedRetryOrdinals,
        [1, 2],
        'Persisted retry ordinals across the request MUST be [1, 2], NEVER [1, 1, 2]',
      )
      assert.deepEqual(
        persistedRetryIds,
        [emittedRetryId, emittedRetryId],
        'Rebound call must keep the exact same retryId without allocating a fresh one',
      )
      assert.equal(r3.retryEvents, undefined)
    }

    // (b) Synchronous abort + rebind inside llm/retry persistence callback (even before backoff delay!)
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const ac3 = new AbortController()
      let id1 = null
      let p2 = null
      const q1 = { purpose: 'task', requestId: 'req-r7-16-on-retry', logicalStep: 2, sequence: 1, endpoint, transportFailure: baseFail }
      const q2 = { purpose: 'task', requestId: 'req-r7-16-on-retry', logicalStep: 2, sequence: 2, retryOf: 1, endpoint, transportFailure: baseFail }

      const persistOnRetry = () => {
        const last = q1.retryEvents?.at(-1)
        if (last?.type === 'llm/retry' && !p2) {
          id1 = last.data.retryId
          q2.retryId = id1
          ac1.abort(new Error('ABORT_ON_LLM_RETRY'))
          p2 = llm.shouldRetryTransport(q2, transportErr(), { signal: ac2.signal, route: routeTwo })
        }
      }

      const d1 = await llm.shouldRetryTransport(q1, transportErr(), { signal: ac1.signal, persist: persistOnRetry, route: routeTwo })
        .catch(err => ({ aborted: true, err }))
      assert.ok(d1 === false || d1?.aborted === true)
      assert.equal(await p2, true)
      assert.equal(q2.retryEvents[0].data.retry, 2)
      assert.equal(q2.retryEvents[0].data.retryId, id1)

      const q3 = { purpose: 'task', requestId: 'req-r7-16-on-retry', logicalStep: 2, sequence: 3, retryOf: 2, retryId: id1, endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(q3, transportErr(), { signal: ac3.signal, route: routeTwo }), false)
    }

    // (c) Synchronous abort + rebind inside llm/retry-started using ONLY requestId (no retryId passed)
    //     AND using ONLY retryId (no requestId passed)
    {
      // requestId-only rebind
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const ac3 = new AbortController()
      let idOnlyReq = null
      let p2 = null
      const u1 = { purpose: 'task', requestId: 'req-r7-16-reqid-only', logicalStep: 3, sequence: 1, endpoint, transportFailure: baseFail }
      const u2 = { purpose: 'task', requestId: 'req-r7-16-reqid-only', logicalStep: 3, sequence: 2, retryOf: 1, endpoint, transportFailure: baseFail }

      await assert.rejects(
        () => llm.shouldRetryTransport(u1, transportErr(), {
          signal: ac1.signal,
          persist: () => {
            const last = u1.retryEvents?.at(-1)
            if (last?.type === 'llm/retry-started' && !p2) {
              idOnlyReq = last.data.retryId
              ac1.abort(new Error('ABORT_REQID_ONLY'))
              p2 = llm.shouldRetryTransport(u2, transportErr(), { signal: ac2.signal, route: routeTwo })
            }
          },
          route: routeTwo,
        }),
      )
      assert.equal(await p2, true)
      assert.equal(u2.retryEvents[0].data.retry, 2)
      assert.equal(u2.retryEvents[0].data.retryId, idOnlyReq)
      const u3 = { purpose: 'task', requestId: 'req-r7-16-reqid-only', logicalStep: 3, sequence: 3, retryOf: 2, endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(u3, transportErr(), { signal: ac3.signal, route: routeTwo }), false)

      // retryId-only rebind (without requestId)
      const bac1 = new AbortController()
      const bac2 = new AbortController()
      const bac3 = new AbortController()
      let idOnlyRetry = null
      let bp2 = null
      const b1 = { purpose: 'reviewer', logicalStep: 4, sequence: 1, requestHash: 'r7_16_retryid_only', endpoint, transportFailure: baseFail }
      const b2 = { purpose: 'reviewer', logicalStep: 4, sequence: 2, retryOf: 1, requestHash: 'r7_16_retryid_only', endpoint, transportFailure: baseFail }

      await assert.rejects(
        () => llm.shouldRetryTransport(b1, transportErr(), {
          signal: bac1.signal,
          persist: () => {
            const last = b1.retryEvents?.at(-1)
            if (last?.type === 'llm/retry-started' && !bp2) {
              idOnlyRetry = last.data.retryId
              b2.retryId = idOnlyRetry
              bac1.abort(new Error('ABORT_RETRYID_ONLY'))
              bp2 = llm.shouldRetryTransport(b2, transportErr(), { signal: bac2.signal, route: routeTwo })
            }
          },
          route: routeTwo,
        }),
      )
      assert.equal(await bp2, true)
      assert.equal(b2.retryEvents[0].data.retry, 2)
      assert.equal(b2.retryEvents[0].data.retryId, idOnlyRetry)
      const b3 = { purpose: 'reviewer', logicalStep: 4, sequence: 3, retryOf: 2, retryId: idOnlyRetry, requestHash: 'r7_16_retryid_only', endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(b3, transportErr(), { signal: bac3.signal, route: routeTwo }), false)
    }

    // (d) Chained synchronous abort + rebind across BOTH retry #1 AND retry #2 (maxRetries = 2)
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const ac3 = new AbortController()
      const ordinals = []
      let idChain = null
      let p2 = null
      let p3 = null

      const c1 = { purpose: 'task', requestId: 'req-r7-16-chained', logicalStep: 5, sequence: 1, endpoint, transportFailure: baseFail }
      const c2 = { purpose: 'task', requestId: 'req-r7-16-chained', logicalStep: 5, sequence: 2, retryOf: 1, endpoint, transportFailure: baseFail }
      const c3 = { purpose: 'task', requestId: 'req-r7-16-chained', logicalStep: 5, sequence: 3, retryOf: 2, endpoint, transportFailure: baseFail }

      const persist2 = () => {
        const last = c2.retryEvents?.at(-1)
        if (last?.type === 'llm/retry') ordinals.push(last.data.retry)
        if (last?.type === 'llm/retry-started' && !p3) {
          c3.retryId = last.data.retryId
          ac2.abort(new Error('ABORT_CHAIN_2'))
          p3 = llm.shouldRetryTransport(c3, transportErr(), { signal: ac3.signal, route: routeTwo })
        }
      }
      const persist1 = () => {
        const last = c1.retryEvents?.at(-1)
        if (last?.type === 'llm/retry') ordinals.push(last.data.retry)
        if (last?.type === 'llm/retry-started' && !p2) {
          idChain = last.data.retryId
          c2.retryId = idChain
          ac1.abort(new Error('ABORT_CHAIN_1'))
          p2 = llm.shouldRetryTransport(c2, transportErr(), { signal: ac2.signal, persist: persist2, route: routeTwo })
        }
      }

      await assert.rejects(() => llm.shouldRetryTransport(c1, transportErr(), { signal: ac1.signal, persist: persist1, route: routeTwo }))
      await assert.rejects(() => p2)
      assert.equal(await p3, false, 'Third chained rebind after 2 spent retries must return false')
      assert.deepEqual(ordinals, [1, 2])
      assert.equal(c2.retryEvents[0].data.retryId, idChain)
      assert.equal(c3.retryEvents, undefined)
    }

    // (e) maxRetries = 1: abort + rebind inside llm/retry-started must immediately decline retry #2
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      let p2 = null
      const s1 = { purpose: 'task', requestId: 'req-r7-16-max1', logicalStep: 6, sequence: 1, endpoint, transportFailure: baseFail }
      const s2 = { purpose: 'task', requestId: 'req-r7-16-max1', logicalStep: 6, sequence: 2, retryOf: 1, endpoint, transportFailure: baseFail }

      await assert.rejects(
        () => llm.shouldRetryTransport(s1, transportErr(), {
          signal: ac1.signal,
          persist: () => {
            const last = s1.retryEvents?.at(-1)
            if (last?.type === 'llm/retry-started' && !p2) {
              s2.retryId = last.data.retryId
              ac1.abort(new Error('ABORT_MAX1'))
              p2 = llm.shouldRetryTransport(s2, transportErr(), { signal: ac2.signal, route: routeOne })
            }
          },
          route: routeOne,
        }),
      )
      assert.equal(await p2, false, 'With maxRetries=1, rebinding inside retry #1 must decline retry #2')
      assert.equal(s2.retryEvents, undefined)
    }

    // (f) Rebind-then-abort order inside llm/retry-started: old call's AbortError must NOT retire
    //     the rebound live entry out from under call #2!
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const ac3 = new AbortController()
      let idOrder = null
      let p2 = null
      const o1 = { purpose: 'task', requestId: 'req-r7-16-rebind-first', logicalStep: 7, sequence: 1, endpoint, transportFailure: baseFail }
      const o2 = { purpose: 'task', requestId: 'req-r7-16-rebind-first', logicalStep: 7, sequence: 2, retryOf: 1, endpoint, transportFailure: baseFail }

      await assert.rejects(
        () => llm.shouldRetryTransport(o1, transportErr(), {
          signal: ac1.signal,
          persist: () => {
            const last = o1.retryEvents?.at(-1)
            if (last?.type === 'llm/retry-started' && !p2) {
              idOrder = last.data.retryId
              o2.retryId = idOrder
              // Rebind FIRST, THEN abort ac1!
              p2 = llm.shouldRetryTransport(o2, transportErr(), { signal: ac2.signal, route: routeTwo })
              ac1.abort(new Error('ABORT_AFTER_REBIND'))
            }
          },
          route: routeTwo,
        }),
      )
      assert.equal(await p2, true)
      assert.equal(o2.retryEvents[0].data.retry, 2)
      assert.equal(o2.retryEvents[0].data.retryId, idOrder)

      const o3 = { purpose: 'task', requestId: 'req-r7-16-rebind-first', logicalStep: 7, sequence: 3, retryOf: 2, retryId: idOrder, endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(o3, transportErr(), { signal: ac3.signal, route: routeTwo }), false)
    }
  } finally {
    await ctx.dispose?.()
    ws.cleanup()
  }
})
