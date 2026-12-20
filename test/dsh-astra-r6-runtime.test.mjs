// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { Context } from '@deepseek-ai/cordis'
import Llm, { LlmError } from '@deepseek-ai/dsh-llm'
import { SessionsPlugin as Sessions } from '../compat/dsh-shims.mjs'
import Projections from '@deepseek-ai/dsh-session-projection'
import * as LlmRetry from '@deepseek-ai/dsh-llm-retry'
import { digest } from 'unitflow-core/graph'
import { createDshLlmAdapter } from '../adapter/llm-adapter.mjs'
import { createDshBlobStore } from '../adapter/blob-store.mjs'
import { lookupProviderRetryPolicy, modelTransportRetry } from '../direct-http.mjs'
import { WorkflowDatabase } from '../workflow-database.mjs'
import { storageBinding } from '../workflow-io.mjs'
import {
  convertWorkflowInstance,
  resolveTargetRelease,
  verifyContinuationJournal,
} from '../scripts/convert.mjs'
import { createTempWorkspace, startMockSseServer } from './helpers/mock-sse-server.mjs'

const sha256 = value => createHash('sha256').update(value).digest('hex')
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

function createSqliteWorkflowFixture(prefix) {
  const ws = createTempWorkspace(prefix)
  const binding = storageBinding(ws.storageRoot, ws.directory)
  const release = resolveTargetRelease()
  const db = new WorkflowDatabase(ws.directory, binding, { create: true })
  try {
    db.transaction(() => {
      db.db.exec('ALTER TABLE instance ADD COLUMN workflow_release TEXT; PRAGMA user_version=2')
      db.q('UPDATE instance SET workflow_release=? WHERE id=1').run(JSON.stringify(release))
    })
  } finally {
    db.close()
  }
  return { ws, binding, release }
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

function buildStandaloneJournalRevisions(attemptId = 'attempt_1') {
  const identity = {
    workflowId: 'wf_r6_test',
    runId: 'run_r6_test',
    attemptId,
  }
  const rec1 = seal({
    schema: 1,
    sequence: 1,
    previous: null,
    identity,
    phase: 'DISPATCHED',
    data: { step: 1 },
  })
  const head1 = seal({
    schema: 1,
    sequence: 1,
    record: rec1.checksum,
  })
  const rec2 = seal({
    schema: 1,
    sequence: 2,
    previous: rec1.checksum,
    identity,
    phase: 'TOOL_FINISHED',
    data: { step: 2 },
  })
  const head2 = seal({
    schema: 1,
    sequence: 2,
    record: rec2.checksum,
  })
  return {
    rec1,
    head1,
    rec2,
    head2,
    rec1Bytes: Buffer.from(JSON.stringify(rec1) + '\n', 'utf8'),
    head1Bytes: Buffer.from(JSON.stringify(head1) + '\n', 'utf8'),
    rec2Bytes: Buffer.from(JSON.stringify(rec2) + '\n', 'utf8'),
    head2Bytes: Buffer.from(JSON.stringify(head2) + '\n', 'utf8'),
  }
}

async function getUnusedLocalEndpoint() {
  const server = http.createServer()
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()
  await new Promise(resolve => server.close(resolve))
  return `http://127.0.0.1:${port}/v1/chat/completions`
}

// ============================================================================
// 1. [R6 P2 #13] Converter must NOT parse a public `graph/state` blob as ledger JSON
// ============================================================================

test('R6 P2 #13: SQLite dry-run conversion ignores plain-bytes public graph/state blob while still reading genuine legacy graph/state ledgers', () => {
  const { ws, binding } = createSqliteWorkflowFixture('astra-r6-public-graph-state-')
  try {
    // (a) Store plain non-JSON bytes at valid public key `graph/state` via BlobStore
    const plainBytes = Buffer.from('plain artifact bytes', 'utf8')
    const writeDb = new WorkflowDatabase(ws.directory, binding)
    try {
      const blobs = createDshBlobStore({ directory: ws.directory }, writeDb)
      blobs.writeBytes('graph/state', plainBytes)
      assert.deepEqual(Buffer.from(blobs.readBytes('graph/state')), plainBytes)
    } finally {
      writeDb.close()
    }

    // Dry-run conversion MUST succeed without throwing SyntaxError!
    const report = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      dryRun: true,
    })
    assert.equal(report.ok, true)
    assert.equal(report.mode, 'sqlite')
    assert.equal(report.dryRun, true)
    assert.deepEqual(report.checkpoints, [])

    // (b) If the database schema includes an `origin` column on `files` (sibling storage fix),
    //     verify `origin === 'public'` is ignored EVEN when `versions` has a deduplicated `graph` tag!
    const dbCheck = new WorkflowDatabase(ws.directory, binding)
    try {
      const blobs = createDshBlobStore({ directory: ws.directory }, dbCheck)
      const cols = dbCheck.q('PRAGMA table_info(files)').all().map(c => c.name)
      const hasOrigin = cols.includes('origin')
      if (hasOrigin) {
        const fakeLedgerBytes = Buffer.from(JSON.stringify({
          graph: { state: { active: { attemptId: 'attempt_ghost' } } },
        }) + '\n', 'utf8')
        // Commit a named ledger with the exact same bytes (deduplicating document + versions.kind='graph'),
        // then write identical bytes to public `graph/state`
        dbCheck.put('.unitflow-ledger/by-name/f-second.json/state', fakeLedgerBytes)
        blobs.writeBytes('graph/state', fakeLedgerBytes)
        const info = dbCheck.info('graph/state')
        assert.equal(info.origin, 'public')
      }

      // Now add a real standalone continuation journal `attempt_1/continuation` while public `graph/state` exists.
      // Because public `graph/state` is NOT a ledger, standalone discovery MUST still find `attempt_1/continuation`!
      const rev = buildStandaloneJournalRevisions('attempt_1')
      dbCheck.transaction(() => {
        dbCheck.put('attempt_1/continuation/record-1.json', rev.rec1Bytes)
        dbCheck.put('attempt_1/continuation/head.json', rev.head1Bytes)
      })
    } finally {
      dbCheck.close()
    }

    const reportWithStandalone = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      dryRun: true,
    })
    assert.equal(reportWithStandalone.ok, true)
    assert.equal(reportWithStandalone.checkpoints.length, 1)
    assert.equal(reportWithStandalone.checkpoints[0].continuationPrefix, 'attempt_1/continuation')
  } finally {
    ws.cleanup()
  }

  // (c) Genuine legacy ledger at `graph/state` (non-public provenance) IS still read and respected
  const legacyFixture = createSqliteWorkflowFixture('astra-r6-legacy-graph-state-')
  try {
    const db = new WorkflowDatabase(legacyFixture.ws.directory, legacyFixture.binding)
    try {
      const rev1 = buildStandaloneJournalRevisions('attempt_1')
      const rev2 = buildStandaloneJournalRevisions('attempt_2')
      const legacyLedger = Buffer.from(JSON.stringify({
        revision: 1,
        graph: {
          state: {
            active: { attemptId: 'attempt_2' },
          },
        },
      }) + '\n', 'utf8')
      db.transaction(() => {
        db.put('graph/state', legacyLedger) // non-public legacy ledger write
        db.put('attempt_1/continuation/record-1.json', rev1.rec1Bytes)
        db.put('attempt_1/continuation/head.json', rev1.head1Bytes)
        db.put('attempt_2/continuation/record-1.json', rev2.rec1Bytes)
        db.put('attempt_2/continuation/head.json', rev2.head1Bytes)
      })
    } finally {
      db.close()
    }

    const report = convertWorkflowInstance(legacyFixture.ws.directory, {
      projectRoot: legacyFixture.ws.projectRoot,
      storageRoot: legacyFixture.ws.storageRoot,
      dryRun: true,
    })
    assert.equal(report.ok, true)
    assert.equal(report.checkpoints.length, 1, 'Legacy ledger at graph/state must select only the active attempt')
    assert.equal(report.checkpoints[0].continuationPrefix, 'attempt_2/continuation')
  } finally {
    legacyFixture.ws.cleanup()
  }
})

// ============================================================================
// 2. [R6 P2 #14] SQLite conversion must NOT mistake `attemptX/continuation` for an attempt
// ============================================================================

test('R6 P2 #14: SQLite conversion ignores ordinary blob dirs like attemptX/continuation, Attempt_1/continuation, and attempt_1/nested/continuation', () => {
  const { ws, binding } = createSqliteWorkflowFixture('astra-r6-attempt-like-')
  try {
    const blobDb = new WorkflowDatabase(ws.directory, binding)
    try {
      const blobs = createDshBlobStore({ directory: ws.directory }, blobDb)
      // Ordinary public blobs whose parent previously matched unescaped SQL `LIKE 'attempt_%/continuation'`
      blobs.writeBytes('attemptX/continuation/notes.txt', Buffer.from('ordinary notes', 'utf8'))
      blobs.writeBytes('attempt1/continuation/info.txt', Buffer.from('digit instead of underscore', 'utf8'))
      blobs.writeBytes('Attempt_1/continuation/case.txt', Buffer.from('uppercase prefix', 'utf8'))
      blobs.writeBytes('attempt_1/nested/continuation/deep.txt', Buffer.from('nested continuation dir', 'utf8'))
      blobs.writeBytes('attempt_1/Continuation/cap.txt', Buffer.from('capitalized continuation', 'utf8'))
    } finally {
      blobDb.close()
    }

    const report = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      dryRun: true,
    })
    assert.equal(report.ok, true)
    assert.deepEqual(report.checkpoints, [])

    const reportAll = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      dryRun: true,
      allAttempts: true,
    })
    assert.equal(reportAll.ok, true)
    assert.deepEqual(reportAll.checkpoints, [])

    // Adding a real `attempt_real/continuation` journal coexists cleanly and IS discovered
    const db = new WorkflowDatabase(ws.directory, binding)
    try {
      const rev = buildStandaloneJournalRevisions('attempt_real')
      db.transaction(() => {
        db.put('attempt_real/continuation/record-1.json', rev.rec1Bytes)
        db.put('attempt_real/continuation/head.json', rev.head1Bytes)
      })
    } finally {
      db.close()
    }

    const reportWithReal = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      dryRun: true,
      allAttempts: true,
    })
    assert.equal(reportWithReal.ok, true)
    assert.deepEqual(
      reportWithReal.checkpoints.map(c => c.continuationPrefix),
      ['attempt_real/continuation'],
    )
  } finally {
    ws.cleanup()
  }
})

// ============================================================================
// 3. [R6 P2 #15] Converter dry-run must NOT falsely report DIRECT_JOURNAL_UNCOMMITTED_TAIL
//    when a healthy writer concurrently advances the journal head (SQLite & files modes)
// ============================================================================

test('R6 P2 #15 (SQLite mode): dry-run and verifyContinuationJournal isolate head + next-record check in one atomic read snapshot during concurrent commit', () => {
  const { ws, binding } = createSqliteWorkflowFixture('astra-r6-sqlite-snapshot-')
  const rev = buildStandaloneJournalRevisions('attempt_1')
  const origRead = WorkflowDatabase.prototype.read

  try {
    // Seed valid revision 1
    const seedDb = new WorkflowDatabase(ws.directory, binding)
    try {
      seedDb.transaction(() => {
        seedDb.put('attempt_1/continuation/record-1.json', rev.rec1Bytes)
        seedDb.put('attempt_1/continuation/head.json', rev.head1Bytes)
      })
    } finally {
      seedDb.close()
    }

    // Dry-run succeeds cleanly on revision 1
    const baseline = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      dryRun: true,
    })
    assert.equal(baseline.ok, true)
    assert.equal(baseline.checkpoints[0].headPhase, 'DISPATCHED')

    // Inject a concurrent healthy writer commit to revision 2 immediately AFTER `head.json` is read!
    let concurrentCommitFired = false
    WorkflowDatabase.prototype.read = function patchedRead(name, ...rest) {
      const bytes = origRead.call(this, name, ...rest)
      if (!concurrentCommitFired && this.readOnly && name === 'attempt_1/continuation/head.json') {
        concurrentCommitFired = true
        const writerDb = new WorkflowDatabase(ws.directory, binding)
        try {
          writerDb.transaction(() => {
            writerDb.put('attempt_1/continuation/record-2.json', rev.rec2Bytes)
            writerDb.put('attempt_1/continuation/head.json', rev.head2Bytes)
          })
        } finally {
          writerDb.close()
        }
      }
      return bytes
    }

    let concurrentReport
    try {
      concurrentReport = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        dryRun: true,
      })
    } finally {
      WorkflowDatabase.prototype.read = origRead
    }

    assert.equal(concurrentCommitFired, true, 'Concurrent writer commit must have fired right after head.json read')
    assert.equal(concurrentReport.ok, true, 'SQLite dry-run must NOT throw DIRECT_JOURNAL_UNCOMMITTED_TAIL on concurrent commit')
    assert.equal(concurrentReport.checkpoints.length, 1)
    assert.equal(concurrentReport.checkpoints[0].headPhase, 'DISPATCHED')

    // Subsequent dry-run cleanly observes the committed revision 2
    const afterReport = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      dryRun: true,
    })
    assert.equal(afterReport.ok, true)
    assert.equal(afterReport.checkpoints[0].headPhase, 'TOOL_FINISHED')

    // Genuine uncommitted tail (record-3 without advancing head past seq 2) MUST STILL fail!
    const corruptDb = new WorkflowDatabase(ws.directory, binding)
    try {
      const rec3 = encodeSealed({
        schema: 1,
        sequence: 3,
        previous: rev.rec2.checksum,
        identity: rev.rec1.identity,
        phase: 'BLOCKED',
        data: { step: 3 },
      })
      corruptDb.put('attempt_1/continuation/record-3.json', rec3)
    } finally {
      corruptDb.close()
    }

    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        dryRun: true,
      }),
      err => err?.code === 'DIRECT_JOURNAL_UNCOMMITTED_TAIL',
      'Genuine uncommitted tail in SQLite mode must still throw DIRECT_JOURNAL_UNCOMMITTED_TAIL',
    )
  } finally {
    WorkflowDatabase.prototype.read = origRead
    ws.cleanup()
  }
})

test('R6 P2 #15 (files mode): dry-run and verifyContinuationJournal retry on concurrent healthy head advance without false DIRECT_JOURNAL_UNCOMMITTED_TAIL', () => {
  const { ws } = createFilesWorkflowFixture('astra-r6-files-snapshot-')
  const rev = buildStandaloneJournalRevisions('attempt_1')
  const contDir = path.join(ws.directory, 'attempt_1', 'continuation')
  fs.mkdirSync(contDir, { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(contDir, 'record-1.json'), rev.rec1Bytes, { mode: 0o600 })
  fs.writeFileSync(path.join(contDir, 'head.json'), rev.head1Bytes, { mode: 0o600 })

  try {
    // (a) Direct verifyContinuationJournal with a files-mode adapter where a concurrent writer
    //     advances to revision 2 immediately after head.json (seq 1) is read
    let firedDirect = false
    const filesAdapter = {
      mode: 'files',
      exists(relKey) {
        return fs.existsSync(path.join(ws.directory, relKey))
      },
      readBytes(relKey) {
        const bytes = fs.readFileSync(path.join(ws.directory, relKey))
        if (!firedDirect && relKey === 'attempt_1/continuation/head.json') {
          firedDirect = true
          fs.writeFileSync(path.join(contDir, 'record-2.json'), rev.rec2Bytes, { mode: 0o600 })
          const tmpHead = path.join(contDir, `.head-${randomUUID()}.tmp`)
          fs.writeFileSync(tmpHead, rev.head2Bytes, { mode: 0o600 })
          fs.renameSync(tmpHead, path.join(contDir, 'head.json'))
        }
        return bytes
      },
      resolveSnapshotRelKey(prefix, ref) {
        return `${prefix}/${path.basename(ref)}`
      },
    }

    const verified = verifyContinuationJournal(filesAdapter, 'attempt_1/continuation')
    assert.equal(firedDirect, true)
    assert.equal(verified.head.sequence, 2)
    assert.equal(verified.headRecord.phase, 'TOOL_FINISHED')

    // (b) Full convertWorkflowInstance(..., { dryRun: true }) in files mode with concurrent
    //     advance from revision 2 -> revision 3 injected immediately after reading head.json
    const rec3 = seal({
      schema: 1,
      sequence: 3,
      previous: rev.rec2.checksum,
      identity: rev.rec1.identity,
      phase: 'TOOL_FINISHED',
      data: { step: 3 },
    })
    const head3 = seal({ schema: 1, sequence: 3, record: rec3.checksum })
    const rec3Bytes = Buffer.from(JSON.stringify(rec3) + '\n', 'utf8')
    const head3Bytes = Buffer.from(JSON.stringify(head3) + '\n', 'utf8')

    const origReadFileSync = fs.readFileSync
    let firedConvert = false
    const headFullPath = path.join(fs.realpathSync(ws.directory), 'attempt_1', 'continuation', 'head.json')
    fs.readFileSync = function patchedReadFileSync(filePath, ...rest) {
      const data = origReadFileSync.call(this, filePath, ...rest)
      if (!firedConvert && typeof filePath === 'string' && filePath === headFullPath) {
        firedConvert = true
        fs.writeFileSync(path.join(contDir, 'record-3.json'), rec3Bytes, { mode: 0o600 })
        const tmpHead = path.join(contDir, `.head-${randomUUID()}.tmp`)
        fs.writeFileSync(tmpHead, head3Bytes, { mode: 0o600 })
        fs.renameSync(tmpHead, path.join(contDir, 'head.json'))
      }
      return data
    }

    let report
    try {
      report = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        dryRun: true,
      })
    } finally {
      fs.readFileSync = origReadFileSync
    }

    assert.equal(firedConvert, true)
    assert.equal(report.ok, true)
    assert.equal(report.checkpoints.length, 1)

    // (c) Genuine uncommitted tail in files mode (record-4 without advancing head) MUST STILL fail!
    const rec4 = encodeSealed({
      schema: 1,
      sequence: 4,
      previous: rec3.checksum,
      identity: rev.rec1.identity,
      phase: 'BLOCKED',
      data: { step: 4 },
    })
    fs.writeFileSync(path.join(contDir, 'record-4.json'), rec4, { mode: 0o600 })
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        dryRun: true,
      }),
      err => err?.code === 'DIRECT_JOURNAL_UNCOMMITTED_TAIL',
      'Genuine uncommitted tail in files mode must still throw DIRECT_JOURNAL_UNCOMMITTED_TAIL',
    )
  } finally {
    ws.cleanup()
  }
})

// ============================================================================
// 4. [R6 P2 #18] Aborting prior AbortSignal MUST NOT reset a partially spent explicit retry budget
// ============================================================================

test('R6 P2 #18: aborting prior AbortSignal preserves partially spent explicit retry budget across rebinds (retryId, repeated aborts, requestId/attemptId, options.retryId, retryEvents, sibling isolation, and completion cleanup)', async () => {
  const ctx = await createRetryCordisContext({
    provTwo: fastPolicy(2),
    provThree: fastPolicy(3),
  })
  const ws = createTempWorkspace('astra-r6-abort-budget-18-')
  const sseServer = await startMockSseServer(() => ({
    id: 'chatcmpl_r6_18_ok',
    text: 'r6-18-recovered',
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
    const routeTwo = { provider: 'provTwo', sourceSessionId: 'parent_r6_18', endpoint: sseServer.endpoint }
    const routeThree = { provider: 'provThree', sourceSessionId: 'parent_r6_18', endpoint: sseServer.endpoint }

    // (a) Exact R6 #18 counterexample vs control:
    //     maxRetries = 2; abort old signal after retry #1, then rebind with explicit retryId on fresh signal.
    //     MUST produce decisions [true, true, false] and retry counters [1, 2] under ONE single retryId!
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const ac3 = new AbortController()
      const persistA = () => {}

      const r1 = { purpose: 'reviewer', logicalStep: 1, sequence: 1, requestHash: 'r6_18_exact', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const d1 = await llm.shouldRetryTransport(r1, transportErr(), { signal: ac1.signal, persist: persistA, route: routeTwo })
      assert.equal(d1, true)
      assert.equal(r1.retryEvents[0].data.retry, 1)
      const id1 = r1.retryEvents[0].data.retryId
      assert.equal(typeof id1, 'string')

      // Abort the old per-attempt signal BEFORE rebinding onto ac2!
      ac1.abort(new Error('ATTEMPT_1_SIGNAL_ABORTED'))

      const r2 = { purpose: 'reviewer', logicalStep: 1, sequence: 2, retryOf: 1, retryId: id1, requestHash: 'r6_18_exact', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const d2 = await llm.shouldRetryTransport(r2, transportErr(), { signal: ac2.signal, persist: persistA, route: routeTwo })
      assert.equal(d2, true)
      assert.equal(r2.retryEvents[0].data.retry, 2, 'Retry after aborting old signal must continue at retry #2, not reset to #1')
      assert.equal(r2.retryEvents[0].data.retryId, id1, 'Retry after aborting old signal must keep the exact same retryId')

      const r3 = { purpose: 'reviewer', logicalStep: 1, sequence: 3, retryOf: 2, retryId: id1, requestHash: 'r6_18_exact', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const d3 = await llm.shouldRetryTransport(r3, transportErr(), { signal: ac3.signal, persist: persistA, route: routeTwo })
      assert.equal(d3, false, 'Chain must exhaust after 2 total retries [true, true, false], NEVER [true, true, true, false]')
      assert.equal(r3.retryEvents, undefined)
      assert.deepEqual([d1, d2, d3], [true, true, false])
    }

    // (b) Repeated abort-before-rebind on maxRetries = 3 -> [true, true, true, false] with counters [1, 2, 3] under ONE retryId
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const ac3 = new AbortController()
      const ac4 = new AbortController()

      const m1 = { purpose: 'reviewer', logicalStep: 2, sequence: 1, requestHash: 'r6_18_three', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const d1 = await llm.shouldRetryTransport(m1, transportErr(), { signal: ac1.signal, route: routeThree })
      const idM = m1.retryEvents[0].data.retryId
      ac1.abort(new Error('ABORT_1'))

      const m2 = { purpose: 'reviewer', logicalStep: 2, sequence: 2, retryOf: 1, retryId: idM, requestHash: 'r6_18_three', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const d2 = await llm.shouldRetryTransport(m2, transportErr(), { signal: ac2.signal, route: routeThree })
      ac2.abort(new Error('ABORT_2'))

      const m3 = { purpose: 'reviewer', logicalStep: 2, sequence: 3, retryOf: 2, retryId: idM, requestHash: 'r6_18_three', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const d3 = await llm.shouldRetryTransport(m3, transportErr(), { signal: ac3.signal, route: routeThree })
      ac3.abort(new Error('ABORT_3'))

      const m4 = { purpose: 'reviewer', logicalStep: 2, sequence: 4, retryOf: 3, retryId: idM, requestHash: 'r6_18_three', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const d4 = await llm.shouldRetryTransport(m4, transportErr(), { signal: ac4.signal, route: routeThree })

      assert.deepEqual([d1, d2, d3, d4], [true, true, true, false])
      assert.deepEqual(
        [m1.retryEvents[0].data.retry, m2.retryEvents[0].data.retry, m3.retryEvents[0].data.retry],
        [1, 2, 3],
      )
      assert.equal(m2.retryEvents[0].data.retryId, idM)
      assert.equal(m3.retryEvents[0].data.retryId, idM)
      assert.equal(m4.retryEvents, undefined)
    }

    // (c) Explicit requestId and attemptId chains preserve spent budget on abort even WITHOUT passing retryId
    {
      // requestId chain
      const rac1 = new AbortController()
      const rac2 = new AbortController()
      const rac3 = new AbortController()
      const q1 = { purpose: 'task', requestId: 'req-r6-18', logicalStep: 3, sequence: 1, endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(q1, transportErr(), { signal: rac1.signal, route: routeTwo }), true)
      const qId = q1.retryEvents[0].data.retryId
      rac1.abort(new Error('REQ_1_ABORT'))

      const q2 = { purpose: 'task', requestId: 'req-r6-18', logicalStep: 3, sequence: 2, retryOf: 1, endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(q2, transportErr(), { signal: rac2.signal, route: routeTwo }), true)
      assert.equal(q2.retryEvents[0].data.retry, 2)
      assert.equal(q2.retryEvents[0].data.retryId, qId)

      const q3 = { purpose: 'task', requestId: 'req-r6-18', logicalStep: 3, sequence: 3, retryOf: 2, endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(q3, transportErr(), { signal: rac3.signal, route: routeTwo }), false)

      // attemptId chain
      const aac1 = new AbortController()
      const aac2 = new AbortController()
      const aac3 = new AbortController()
      const a1 = { purpose: 'task', attemptId: 'att-r6-18', logicalStep: 4, sequence: 1, endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(a1, transportErr(), { signal: aac1.signal, route: routeTwo }), true)
      const aId = a1.retryEvents[0].data.retryId
      aac1.abort(new Error('ATT_1_ABORT'))

      const a2 = { purpose: 'task', attemptId: 'att-r6-18', logicalStep: 4, sequence: 2, retryOf: 1, endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(a2, transportErr(), { signal: aac2.signal, route: routeTwo }), true)
      assert.equal(a2.retryEvents[0].data.retry, 2)
      assert.equal(a2.retryEvents[0].data.retryId, aId)

      const a3 = { purpose: 'task', attemptId: 'att-r6-18', logicalStep: 4, sequence: 3, retryOf: 2, endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(a3, transportErr(), { signal: aac3.signal, route: routeTwo }), false)
    }

    // (d) options.retryId + cloned retryEvents also restore partially spent budget after prior signal abort
    {
      const oac1 = new AbortController()
      const oac2 = new AbortController()
      const oac3 = new AbortController()
      const o1 = { purpose: 'reviewer', logicalStep: 5, sequence: 1, requestHash: 'r6_18_opts', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(o1, transportErr(), { signal: oac1.signal, route: routeTwo }), true)
      const oId = o1.retryEvents[0].data.retryId
      oac1.abort(new Error('OPT_1_ABORT'))

      const o2 = { purpose: 'reviewer', logicalStep: 5, sequence: 2, retryOf: 1, requestHash: 'r6_18_opts', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(o2, transportErr(), { signal: oac2.signal, retryId: oId, route: routeTwo }), true)
      assert.equal(o2.retryEvents[0].data.retry, 2)
      assert.equal(o2.retryEvents[0].data.retryId, oId)
      oac2.abort(new Error('OPT_2_ABORT'))

      const o3 = { purpose: 'reviewer', logicalStep: 5, sequence: 3, retryOf: 2, retryEvents: structuredClone(o2.retryEvents), requestHash: 'r6_18_opts', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(o3, transportErr(), { signal: oac3.signal, route: routeTwo }), false)
    }

    // (e) Sibling isolation: Chain A aborts on ac1 and rebinds onto ac2 sharing persist with live Chain B
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const sharedPersist = () => {}
      const sA1 = { purpose: 'reviewer', logicalStep: 6, sequence: 1, requestHash: 'r6_18_sib', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const sB1 = { purpose: 'reviewer', logicalStep: 6, sequence: 1, requestHash: 'r6_18_sib', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(sA1, transportErr(), { signal: ac1.signal, persist: sharedPersist, route: routeTwo }), true)
      assert.equal(await llm.shouldRetryTransport(sB1, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }), true)
      const idA = sA1.retryEvents[0].data.retryId
      const idB = sB1.retryEvents[0].data.retryId

      ac1.abort(new Error('SIB_A_ABORT'))

      const sA2 = { purpose: 'reviewer', logicalStep: 6, sequence: 2, retryOf: 1, retryId: idA, requestHash: 'r6_18_sib', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(sA2, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }), true)
      assert.equal(sA2.retryEvents[0].data.retry, 2)
      assert.equal(sA2.retryEvents[0].data.retryId, idA)

      const sB2 = { purpose: 'reviewer', logicalStep: 6, sequence: 2, retryOf: 1, retryId: idB, requestHash: 'r6_18_sib', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(sB2, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }), true)
      assert.equal(sB2.retryEvents[0].data.retry, 2)
      assert.equal(sB2.retryEvents[0].data.retryId, idB)

      const sA3 = { purpose: 'reviewer', logicalStep: 6, sequence: 3, retryOf: 2, retryId: idA, requestHash: 'r6_18_sib', endpoint: sseServer.endpoint, transportFailure: baseFail }
      const sB3 = { purpose: 'reviewer', logicalStep: 6, sequence: 3, retryOf: 2, retryId: idB, requestHash: 'r6_18_sib', endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(sA3, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }), false)
      assert.equal(await llm.shouldRetryTransport(sB3, transportErr(), { signal: ac2.signal, persist: sharedPersist, route: routeTwo }), false)
    }

    // (f) Successful llm.complete() clears a retired budget (when old signal had aborted before completion)
    {
      const ac1 = new AbortController()
      const ac2 = new AbortController()
      const c1 = { purpose: 'task', requestId: 'req-r6-18-complete', logicalStep: 7, sequence: 1, endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(c1, transportErr(), { signal: ac1.signal, route: routeTwo }), true)
      const cId = c1.retryEvents[0].data.retryId
      ac1.abort(new Error('BEFORE_COMPLETE'))

      const c2Ok = { purpose: 'task', requestId: 'req-r6-18-complete', logicalStep: 7, sequence: 2, retryOf: 1, retryId: cId, endpoint: sseServer.endpoint }
      const done = await llm.complete(
        { model: 'mock-model', messages: [{ role: 'user', content: 'ok' }], stream: true },
        { signal: ac2.signal, request: c2Ok, purpose: 'task', route: routeTwo },
      )
      assert.equal(done.text, 'r6-18-recovered')

      // After successful completion, reusing requestId on a new call starts fresh at retry #1
      const cNext = { purpose: 'task', requestId: 'req-r6-18-complete', logicalStep: 7, sequence: 3, endpoint: sseServer.endpoint, transportFailure: baseFail }
      assert.equal(await llm.shouldRetryTransport(cNext, transportErr(), { signal: ac2.signal, route: routeTwo }), true)
      assert.equal(cNext.retryEvents[0].data.retry, 1)
      assert.notEqual(cNext.retryEvents[0].data.retryId, cId)
    }
  } finally {
    await sseServer.close()
    await ctx.dispose?.()
    ws.cleanup()
  }
})

// ============================================================================
// 5. [R6 P2 #19] Custom direct endpoint without registered DSH provider adapter
//    MUST preserve original TRANSPORT error instead of throwing NO_ADAPTER
// ============================================================================

test('R6 P2 #19: custom direct endpoint without registered DSH provider adapter declines retry cleanly and preserves original TRANSPORT error instead of throwing NO_ADAPTER', async () => {
  // Real Cordis + DSH Llm registry with ONLY 'registered-prov' registered;
  // custom direct endpoint uses unregistered provider 'custom-direct-vllm'.
  const ctx = await createRetryCordisContext({
    'registered-prov': fastPolicy(2),
  })
  const ws = createTempWorkspace('astra-r6-no-adapter-19-')
  const deadEndpoint = await getUnusedLocalEndpoint()

  try {
    // Confirm the real DSH Llm registry WOULD throw NO_ADAPTER if queried directly
    assert.throws(
      () => ctx.llm.providerRetryPolicy('custom-direct-vllm'),
      err => err?.code === 'NO_ADAPTER',
      'Installed DSH Llm registry must throw NO_ADAPTER for unregistered provider',
    )

    // Helper lookupProviderRetryPolicy returns null cleanly for unregistered provider
    assert.equal(lookupProviderRetryPolicy(ctx.llm, 'custom-direct-vllm'), null)
    assert.ok(lookupProviderRetryPolicy(ctx.llm, 'registered-prov'))

    const llm = createDshLlmAdapter({
      ctx,
      config: {
        projectRoot: ws.projectRoot,
        directory: ws.directory,
        provider: 'custom-direct-vllm',
        model: 'custom-model',
        direct: {
          endpoint: deadEndpoint,
          api: 'openai-compatible',
          protocol: 'chat-completions',
          responseModelAliases: [],
        },
      },
    })

    // (a) Direct shouldRetryTransport on unregistered custom direct provider returns false cleanly
    const ac = new AbortController()
    const directReq = {
      purpose: 'task',
      logicalStep: 1,
      sequence: 1,
      endpoint: deadEndpoint,
      transportFailure: { phase: 'NO_HTTP_RESPONSE', code: 'ECONNREFUSED' },
    }
    const synthTransportErr = new LlmError('fetch failed (ECONNREFUSED)', 'TRANSPORT')
    const decision = await llm.shouldRetryTransport(directReq, synthTransportErr, {
      signal: ac.signal,
      route: { provider: 'custom-direct-vllm', endpoint: deadEndpoint },
    })
    assert.equal(decision, false, 'shouldRetryTransport must return false (never throw NO_ADAPTER) for unregistered direct provider')

    // (b) End-to-end llm.complete() -> real TRANSPORT failure -> shouldRetryTransport() -> rethrow preserves TRANSPORT!
    const liveReq = { purpose: 'task', logicalStep: 2, sequence: 1, endpoint: deadEndpoint }
    let observedError = null
    try {
      try {
        await llm.complete(
          { model: 'custom-model', messages: [{ role: 'user', content: 'hello' }], stream: true },
          { signal: ac.signal, request: liveReq, route: { provider: 'custom-direct-vllm', endpoint: deadEndpoint } },
        )
        assert.fail('Expected dead endpoint request to fail with TRANSPORT')
      } catch (error) {
        const retry = await llm.shouldRetryTransport(liveReq, error, {
          signal: ac.signal,
          route: { provider: 'custom-direct-vllm', endpoint: deadEndpoint },
        })
        assert.equal(retry, false)
        throw error
      }
    } catch (error) {
      observedError = error
    }

    assert.ok(observedError, 'Expected original TRANSPORT error to propagate')
    assert.equal(observedError.code, 'TRANSPORT', `Expected original TRANSPORT error, got ${observedError.code}: ${observedError.message}`)
    assert.equal(liveReq.transportFailure?.phase, 'NO_HTTP_RESPONSE')

    // (c) Race/stub case: provider listed in listProviders() but providerRetryPolicy() throws NO_ADAPTER
    //     (e.g., adapter unregistered concurrently) -> both direct-http modelTransportRetry AND
    //     llm-adapter shouldRetryTransport must still return false without masking TRANSPORT!
    const racingLlmService = {
      listProviders: () => [{ id: 'vanishing-prov', name: 'vanishing-prov' }],
      providerRetryPolicy: () => {
        throw new LlmError('no adapter registered for provider "vanishing-prov"', 'NO_ADAPTER')
      },
    }
    const racingCtx = {
      get(service) {
        if (service === 'llm') return racingLlmService
        if (service === 'sessionProjections') return ctx.get('sessionProjections')
        return undefined
      },
    }
    assert.equal(lookupProviderRetryPolicy(racingLlmService, 'vanishing-prov'), null)
    const retryFn = modelTransportRetry(racingCtx, 'vanishing-prov')
    assert.equal(
      await retryFn(
        { transportFailure: { phase: 'NO_HTTP_RESPONSE', code: 'ECONNRESET' } },
        new LlmError('fetch failed (ECONNRESET)', 'TRANSPORT'),
        { signal: ac.signal },
      ),
      false,
    )
    const racingAdapter = createDshLlmAdapter({
      ctx: racingCtx,
      config: {
        projectRoot: ws.projectRoot,
        directory: ws.directory,
        provider: 'vanishing-prov',
        model: 'custom-model',
        direct: {
          endpoint: deadEndpoint,
          api: 'openai-compatible',
          protocol: 'chat-completions',
          responseModelAliases: [],
        },
      },
    })
    assert.equal(
      await racingAdapter.shouldRetryTransport(
        { purpose: 'task', logicalStep: 3, sequence: 1, transportFailure: { phase: 'NO_HTTP_RESPONSE', code: 'ECONNRESET' } },
        new LlmError('fetch failed (ECONNRESET)', 'TRANSPORT'),
        { signal: ac.signal, route: { provider: 'vanishing-prov', endpoint: deadEndpoint } },
      ),
      false,
    )

    // Non-NO_ADAPTER unexpected errors from providerRetryPolicy are still surfaced
    const brokenLlmService = {
      listProviders: () => [{ id: 'broken-prov', name: 'broken-prov' }],
      providerRetryPolicy: () => {
        throw Object.assign(new Error('INTERNAL_POLICY_BUG'), { code: 'INTERNAL_POLICY_BUG' })
      },
    }
    assert.throws(
      () => lookupProviderRetryPolicy(brokenLlmService, 'broken-prov'),
      err => err?.code === 'INTERNAL_POLICY_BUG',
    )
  } finally {
    await ctx.dispose?.()
    ws.cleanup()
  }
})
