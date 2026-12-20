// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { digest, DirectJournal } from 'unitflow-core'
import { createDirectHost } from '../host.mjs'
import { createTempWorkspace, startMockSseServer } from './helpers/mock-sse-server.mjs'

const sha256 = value => createHash('sha256').update(value).digest('hex')

function makeSimpleProposal() {
  return {
    taskGraph: {
      title: 'Crash Recovery Workflow',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'work', kind: 'leaf', label: 'Durable Work Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [
        { key: 'spec', content: 'Write step1.txt and finish reliably across crashes.', parents: [] },
      ],
      bindings: [
        {
          task: 'work',
          instruction: 'Write step1.txt, inspect state, and finish with a clear final report.',
          contexts: ['spec'],
          inheritReports: [],
          tools: ['write', 'read'],
        },
      ],
    },
  }
}

function makeHostConfig(ws, endpoint, storageFormat) {
  return {
    storageFormat,
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    provider: 'mock-openai',
    model: 'mock-recovery-model',
    transport: 'direct',
    systemPrompt: 'Deterministic crash recovery worker.',
    allowedTools: ['write', 'read'],
    supervision: false,
    direct: {
      endpoint,
      api: 'openai-compatible',
      protocol: 'chat-completions',
      durable: true,
      runtime: {
        modules: ['filesystem', 'state'],
        sandboxMode: 'workspace-write',
        approvalPolicy: 'never',
        instructions: false,
      },
    },
    maxOutputTokens: 1024,
    maxRequestsPerTask: 8,
    timeoutMs: 30000,
  }
}

for (const storageFormat of ['files', 'sqlite']) {
  test(`Crash recovery (${storageFormat} mode): MODEL_PENDING crash recovers cleanly without replaying completed effects`, async () => {
    const ws = createTempWorkspace(`dsh-crash-model-${storageFormat}-`)
    let modelCalls = 0
    const server = await startMockSseServer(body => {
      modelCalls++
      const messages = body.messages ?? []
      if (modelCalls === 1) {
        return {
          id: 'resp_m_turn1',
          toolCalls: [
            {
              id: 'call_write_step1',
              name: 'write',
              arguments: { file_path: 'step1.txt', content: 'STEP1_COMMITTED\n' },
            },
          ],
        }
      }
      // After MODEL_PENDING crash recovery, step 1's tool receipt must still be intact
      // and step 2 is retried cleanly (no duplicated step 1 write).
      assert.ok(messages.some(m => m.role === 'tool' && m.tool_call_id === 'call_write_step1'))
      return {
        id: 'resp_m_turn2_recovered',
        text: 'Completed cleanly after MODEL_PENDING crash recovery.',
      }
    })

    let host = null
    let reopened = null
    try {
      const config = makeHostConfig(ws, server.endpoint, storageFormat)
      host = await createDirectHost(config)
      const runner = host.runner
      runner.submit(makeSimpleProposal())

      // Step 1: execute turn 1 (native write of step1.txt) and pause cleanly -> establishes PAUSED checkpoint
      const paused = await runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
      assert.equal(paused.paused, true)
      assert.equal(modelCalls, 1)

      const step1Path = path.join(ws.projectRoot, 'step1.txt')
      assert.equal(fs.readFileSync(step1Path, 'utf8'), 'STEP1_COMMITTED\n')
      const statBeforeCrash = fs.statSync(step1Path)

      // Simulate SIGKILL right after request #2 was written as SENT and MODEL_PENDING was appended to DirectJournal!
      const stateDoc = runner.graph.read()
      const active = stateDoc.graph.state.active
      const journal = DirectJournal.open(runner.host.storage.blobs, paused.runPrefix, {
        attemptId: active.attemptId,
        taskId: active.nodeId,
      })
      const pausedHead = journal.latest()
      const checkpointState = await journal.loadResumeCheckpoint(pausedHead, { hydratePayloads: true })
      const trace = journal.readTrace()

      const pendingPayload = {
        model: config.model,
        messages: checkpointState.history,
        tools: trace.requests[0].payload.tools,
        max_tokens: config.maxOutputTokens,
        stream: true,
        stream_options: { include_usage: true },
      }
      const pendingBody = JSON.stringify(pendingPayload)
      const pendingSha = sha256(pendingBody)
      trace.requests.push({
        ordinal: trace.requests.length + 1,
        taskOrdinal: checkpointState.nextStep + 1,
        purpose: 'task',
        payload: pendingPayload,
        bodySha256: pendingSha,
        endpoint: server.endpoint,
        inputCharacters: pendingBody.length,
        inputBytes: Buffer.byteLength(pendingBody),
        contractHash: checkpointState.contractHash,
        validation: 'PASS',
        status: 'SENT',
        finish: null,
        usage: null,
      })
      journal.writeTrace(trace)
      const crashHead = journal.append('MODEL_PENDING', {
        ordinal: trace.requests.length,
        taskOrdinal: checkpointState.nextStep + 1,
        bodySha256: pendingSha,
      })

      await host.close()
      host = null

      // Reopen fresh createDirectHost and recover via resumeActive({ recover: true })
      reopened = await createDirectHost(config)
      const st = reopened.runner.status()
      assert.equal(st.continuation.phase, 'MODEL_PENDING')
      assert.equal(st.continuation.checksum, crashHead.checksum)
      assert.equal(st.continuation.resumablePhase, false)
      assert.equal(st.continuation.recoverable, true)

      const finished = await reopened.runner.resumeActive({
        expectedRevision: paused.revision,
        checkpointChecksum: crashHead.checksum,
        recover: true,
      })

      assert.equal(finished.report.text, 'Completed cleanly after MODEL_PENDING crash recovery.')
      assert.equal(modelCalls, 2, 'only the lost step 2 model request should be retried')
      assert.ok(finished.trace.events.some(e => e.type === 'task/interruption-recovered' && e.data.kind === 'model' && e.data.repeatedTools === false))

      // Prior step 1 file effect was NEVER replayed
      const statAfterRecovery = fs.statSync(step1Path)
      assert.equal(statAfterRecovery.ino, statBeforeCrash.ino)
      assert.equal(statAfterRecovery.mtimeMs, statBeforeCrash.mtimeMs)
      const finalStatus = reopened.runner.status()
      assert.equal(finalStatus.taskGraph.active, null)
      assert.deepEqual(finalStatus.taskGraph.legalNext, [])
      assert.equal(finalStatus.taskGraph.nodes.find(n => n.key === 'work')?.status, 'COMPLETE')
      assert.equal(finalStatus.reportStates.length, 1)
    } finally {
      if (reopened) await reopened.close()
      if (host) await host.close()
      await server.close()
      ws.cleanup()
    }
  })

  test(`Crash recovery (${storageFormat} mode): TOOL_PENDING crash marks interrupted call UNKNOWN and unstarted batch calls NOT_EXECUTED without replaying effects`, async () => {
    const ws = createTempWorkspace(`dsh-crash-tool-${storageFormat}-`)
    let modelCalls = 0
    let resumedToolMessages = null

    const server = await startMockSseServer(body => {
      modelCalls++
      const messages = body.messages ?? []
      if (modelCalls === 1) {
        return {
          id: 'resp_t_turn1',
          toolCalls: [
            {
              id: 'call_init_write',
              name: 'write',
              arguments: { file_path: 'base.txt', content: 'BASE_OK\n' },
            },
          ],
        }
      }
      // On recovered turn 3, capture the reconstructed tool messages from the crashed batch!
      resumedToolMessages = messages.filter(m => m.role === 'tool')
      return {
        id: 'resp_t_turn3_final',
        text: 'Completed cleanly after TOOL_PENDING crash recovery.',
      }
    })

    let host = null
    let reopened = null
    try {
      const config = makeHostConfig(ws, server.endpoint, storageFormat)
      host = await createDirectHost(config)
      const runner = host.runner
      runner.submit(makeSimpleProposal())

      const paused = await runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
      assert.equal(paused.paused, true)

      const baseFile = path.join(ws.projectRoot, 'base.txt')
      const baseStatBefore = fs.statSync(baseFile)

      // Simulate SIGKILL mid-batch during turn 2:
      // - c_done (read base.txt): completed (tool/call + tool/result)
      // - c_mid (write mid.txt): started (tool/call + TOOL_PENDING), NO tool/result (SIGKILL!)
      // - c_unstarted (read mid.txt): never started (no tool/call, no tool/result)
      const stateDoc = runner.graph.read()
      const active = stateDoc.graph.state.active
      const journal = DirectJournal.open(runner.host.storage.blobs, paused.runPrefix, {
        attemptId: active.attemptId,
        taskId: active.nodeId,
      })
      const pausedHead = journal.latest()
      const checkpointState = await journal.loadResumeCheckpoint(pausedHead, { hydratePayloads: true })
      const trace = journal.readTrace()

      const batchAssistantMsg = {
        role: 'assistant',
        content: null,
        tool_calls: [
          { id: 'c_done', type: 'function', function: { name: 'read', arguments: JSON.stringify({ file_path: 'base.txt' }) } },
          { id: 'c_mid', type: 'function', function: { name: 'write', arguments: JSON.stringify({ file_path: 'mid.txt', content: 'PARTIAL' }) } },
          { id: 'c_unstarted', type: 'function', function: { name: 'read', arguments: JSON.stringify({ file_path: 'mid.txt' }) } },
        ],
      }
      const reqPayload = {
        model: config.model,
        messages: checkpointState.history,
        tools: trace.requests[0].payload.tools,
        max_tokens: config.maxOutputTokens,
        stream: true,
        stream_options: { include_usage: true },
      }
      const reqBody = JSON.stringify(reqPayload)
      const reqSha = sha256(reqBody)
      const reqOrdinal = trace.requests.length + 1
      trace.requests.push({
        ordinal: reqOrdinal,
        taskOrdinal: checkpointState.nextStep + 1,
        purpose: 'task',
        payload: reqPayload,
        bodySha256: reqSha,
        endpoint: server.endpoint,
        responseId: 'resp_crashed_batch',
        responseMessageSha256: digest(batchAssistantMsg),
        contractHash: checkpointState.contractHash,
        validation: 'PASS',
        status: 'COMPLETE',
        finish: 'tool_calls',
        usage: { prompt_tokens: 100, completion_tokens: 30, total_tokens: 130 },
      })
      const pushEvent = (type, data) => trace.events.push({ seq: trace.events.length, time: Date.now(), type, data })
      pushEvent('assistant/response', {
        message: batchAssistantMsg,
        text: '',
        reasoning: '',
        finish: 'tool_calls',
        responseId: 'resp_crashed_batch',
      })
      pushEvent('tool/call', { callId: 'c_done', name: 'read', arguments: { file_path: 'base.txt' } })
      pushEvent('tool/result', { callId: 'c_done', name: 'read', isError: false, content: [{ type: 'text', text: 'BASE_OK\n' }] })
      pushEvent('tool/call', { callId: 'c_mid', name: 'write', arguments: { file_path: 'mid.txt', content: 'PARTIAL' } })
      // Crash happens right here: c_mid never finished, c_unstarted never started!

      journal.writeTrace(trace)
      journal.append('MODEL_PENDING', { ordinal: reqOrdinal, taskOrdinal: checkpointState.nextStep + 1, bodySha256: reqSha })
      journal.append('TOOL_PENDING', { callId: 'c_done', tool: 'read', deferred: false })
      const crashHead = journal.append('TOOL_PENDING', { callId: 'c_mid', tool: 'write', deferred: false })

      await host.close()
      host = null

      // Reopen fresh createDirectHost and recover!
      reopened = await createDirectHost(config)
      const st = reopened.runner.status()
      assert.equal(st.continuation.phase, 'TOOL_PENDING')
      assert.equal(st.continuation.checksum, crashHead.checksum)
      assert.equal(st.continuation.recoverable, true)

      const finished = await reopened.runner.resumeActive({
        expectedRevision: paused.revision,
        checkpointChecksum: crashHead.checksum,
        recover: true,
      })

      assert.equal(finished.report.text, 'Completed cleanly after TOOL_PENDING crash recovery.')
      assert.equal(modelCalls, 2, 'only one post-recovery model request should be issued')
      assert.ok(resumedToolMessages, 'resumed model request must carry recovered tool messages')

      const doneMsg = resumedToolMessages.find(m => m.tool_call_id === 'c_done')
      const midMsg = resumedToolMessages.find(m => m.tool_call_id === 'c_mid')
      const unstartedMsg = resumedToolMessages.find(m => m.tool_call_id === 'c_unstarted')
      assert.ok(doneMsg && doneMsg.content.includes('"outcome":"RETURNED"') && doneMsg.content.includes('BASE_OK'))
      assert.ok(midMsg && midMsg.content.includes('"outcome":"UNKNOWN"'), 'interrupted tool call must be marked UNKNOWN')
      assert.ok(unstartedMsg && unstartedMsg.content.includes('"outcome":"NOT_EXECUTED"'), 'unstarted batch call must be marked NOT_EXECUTED')

      // Check trace recovery event metadata
      const recEvent = finished.trace.events.find(e => e.type === 'task/interruption-recovered')
      assert.ok(recEvent, 'task/interruption-recovered must be recorded in trace')
      assert.equal(recEvent.data.kind, 'tools')
      assert.equal(recEvent.data.repeatedTools, false)
      assert.deepEqual(recEvent.data.calls, [
        { callId: 'c_done', outcome: 'RETURNED' },
        { callId: 'c_mid', outcome: 'UNKNOWN' },
        { callId: 'c_unstarted', outcome: 'NOT_EXECUTED' },
      ])

      // Neither c_mid nor initial base.txt write was replayed!
      assert.equal(fs.existsSync(path.join(ws.projectRoot, 'mid.txt')), false, 'interrupted write must NOT be replayed on recovery')
      const baseStatAfter = fs.statSync(baseFile)
      assert.equal(baseStatAfter.ino, baseStatBefore.ino)
      assert.equal(baseStatAfter.mtimeMs, baseStatBefore.mtimeMs)
      const finalStatus = reopened.runner.status()
      assert.equal(finalStatus.taskGraph.active, null)
      assert.deepEqual(finalStatus.taskGraph.legalNext, [])
      assert.equal(finalStatus.taskGraph.nodes.find(n => n.key === 'work')?.status, 'COMPLETE')
      assert.equal(finalStatus.reportStates.length, 1)
    } finally {
      if (reopened) await reopened.close()
      if (host) await host.close()
      await server.close()
      ws.cleanup()
    }
  })
}

test('TrackedGraphStore witness recovery (files mode): BOTH_GRAPHS_LOST and corrupted graph restore exact revision without auto-resuming execution', async () => {
  const ws = createTempWorkspace('dsh-witness-recovery-')
  let modelCalls = 0
  const server = await startMockSseServer(() => {
    modelCalls++
    return {
      id: `resp_w_${modelCalls}`,
      toolCalls: [
        {
          id: `call_w_${modelCalls}`,
          name: 'write',
          arguments: { file_path: 'witness.txt', content: 'WITNESS_DATA\n' },
        },
      ],
    }
  })

  let host = null
  let reopened1 = null
  let reopened2 = null
  try {
    const config = makeHostConfig(ws, server.endpoint, 'files')
    host = await createDirectHost(config)
    host.runner.submit(makeSimpleProposal())
    const paused = await host.runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
    assert.equal(paused.paused, true)
    assert.equal(modelCalls, 1)
    const committedRevision = paused.revision
    await host.close()
    host = null

    const graphFile = path.join(ws.directory, 'dynamic-context.json')
    assert.equal(fs.existsSync(graphFile), true)

    // Case 1: Delete dynamic-context.json -> BOTH_GRAPHS_LOST
    fs.unlinkSync(graphFile)

    reopened1 = await createDirectHost(config)
    const presenceLost = reopened1.runner.graphPresence()
    assert.equal(presenceLost.state, 'BOTH_GRAPHS_LOST')
    assert.equal(presenceLost.recoveryRequired, true)
    assert.equal(presenceLost.canRestore, true)
    assert.equal(presenceLost.restoreRevision, committedRevision)
    assert.equal(presenceLost.activeAttemptPreserved, true)
    assert.match(presenceLost.expectedWitnessChecksum, /^[a-f0-9]{64}$/)

    const statusLost = reopened1.runner.status()
    assert.equal(statusLost.recoveryRequired, true)
    assert.equal(statusLost.code, 'GRAPH_RECOVERY_REQUIRED')

    const restored1 = await reopened1.runner.restoreGraphs({
      expectedWitnessChecksum: presenceLost.expectedWitnessChecksum,
    })
    assert.equal(restored1.restored, true)
    assert.equal(restored1.revision, committedRevision)
    assert.equal(restored1.activeAttemptPreserved, true)
    assert.equal(restored1.executionResumed, false)
    assert.equal(modelCalls, 1, 'restoreGraphs must NOT auto-resume execution')
    assert.equal(reopened1.runner.graphPresence().state, 'READY')
    assert.equal(reopened1.runner.status().revision, committedRevision)
    await reopened1.close()
    reopened1 = null

    // Case 2: Corrupt dynamic-context.json -> INVALID_AFTER_COMMIT -> restoreGraphs preserves damaged file and restores exact revision
    fs.writeFileSync(graphFile, '{corrupted json!!!', 'utf8')
    reopened2 = await createDirectHost(config)
    const presenceCorrupt = reopened2.runner.graphPresence()
    assert.equal(presenceCorrupt.state, 'INVALID_AFTER_COMMIT')
    assert.equal(presenceCorrupt.recoveryRequired, true)
    assert.equal(presenceCorrupt.canRestore, true)

    const restored2 = await reopened2.runner.restoreGraphs({
      expectedWitnessChecksum: presenceCorrupt.expectedWitnessChecksum,
    })
    assert.equal(restored2.restored, true)
    assert.equal(restored2.revision, committedRevision)
    assert.equal(restored2.executionResumed, false)
    assert.ok(restored2.preservedDamagedFile && fs.existsSync(restored2.preservedDamagedFile), 'damaged file must be preserved aside')
    assert.equal(modelCalls, 1, 'restoreGraphs after corruption must NOT auto-resume execution')
    assert.equal(reopened2.runner.graphPresence().state, 'READY')
  } finally {
    if (reopened2) await reopened2.close()
    if (reopened1) await reopened1.close()
    if (host) await host.close()
    await server.close()
    ws.cleanup()
  }
})

for (const storageFormat of ['files', 'sqlite']) {
  test(`Release compatibility admission (${storageFormat} mode): WORKFLOW_PLUGIN_DOWNGRADE and WORKFLOW_COMPATIBILITY_EPOCH_MISMATCH block cleanly via workflowReleaseBlock while keeping status() inspectable`, async () => {
    const ws = createTempWorkspace(`dsh-release-block-${storageFormat}-`)
    const server = await startMockSseServer(() => ({ text: 'ok' }))
    let host = null
    let downgradeHost = null
    let epochHost = null

    const rewriteFrozenRelease = nextRelease => {
      if (storageFormat === 'files') {
        const markerPath = path.join(ws.directory, '.workflow-storage-v1')
        const raw = fs.readFileSync(markerPath, 'utf8')
        const tag = 'files-compatibility-v1\n'
        assert.ok(raw.startsWith(tag))
        const parsed = JSON.parse(raw.slice(tag.length))
        parsed.release = nextRelease
        fs.writeFileSync(markerPath, tag + JSON.stringify(parsed) + '\n', { mode: 0o600 })
      } else {
        const db = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
        try {
          db.prepare('UPDATE instance SET workflow_release = ? WHERE id = 1').run(JSON.stringify(nextRelease))
        } finally {
          db.close()
        }
      }
    }

    try {
      const config = makeHostConfig(ws, server.endpoint, storageFormat)
      host = await createDirectHost(config)
      host.runner.submit(makeSimpleProposal())
      await host.close()
      host = null

      const installedDshVer = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version
      const installedCoreVer = JSON.parse(fs.readFileSync(new URL('../node_modules/unitflow-core/package.json', import.meta.url), 'utf8')).version

      // Scenario 1: WORKFLOW_PLUGIN_DOWNGRADE (frozen release newer than installed dsh-unitflow)
      rewriteFrozenRelease({
        workflowCompatibilityEpoch: 1,
        pluginVersions: {
          'unitflow-core': installedCoreVer,
          'dsh-unitflow': '99.0.0',
        },
      })

      downgradeHost = await createDirectHost(config)
      assert.ok(downgradeHost.runner.workflowReleaseBlock, 'workflowReleaseBlock must be populated on downgrade')
      assert.equal(downgradeHost.runner.workflowReleaseBlock.code, 'WORKFLOW_PLUGIN_DOWNGRADE')

      const downgradeStatus = downgradeHost.runner.status()
      assert.equal(downgradeStatus.code, 'WORKFLOW_PLUGIN_DOWNGRADE')
      assert.equal(downgradeStatus.workflowReleaseBlock.code, 'WORKFLOW_PLUGIN_DOWNGRADE')
      assert.equal(downgradeStatus.revision, 1)
      assert.deepEqual(downgradeStatus.legalNext, [])

      await assert.rejects(
        () => downgradeHost.runner.runNext({ expectedRevision: 1, choice: 0 }),
        err => err.code === 'WORKFLOW_PLUGIN_DOWNGRADE',
      )
      await downgradeHost.close()
      downgradeHost = null

      // Scenario 2: WORKFLOW_COMPATIBILITY_EPOCH_MISMATCH
      rewriteFrozenRelease({
        workflowCompatibilityEpoch: 99,
        pluginVersions: {
          'unitflow-core': installedCoreVer,
          'dsh-unitflow': installedDshVer,
        },
      })

      epochHost = await createDirectHost(config)
      assert.ok(epochHost.runner.workflowReleaseBlock, 'workflowReleaseBlock must be populated on epoch mismatch')
      assert.equal(epochHost.runner.workflowReleaseBlock.code, 'WORKFLOW_COMPATIBILITY_EPOCH_MISMATCH')

      const epochStatus = epochHost.runner.status()
      assert.equal(epochStatus.code, 'WORKFLOW_COMPATIBILITY_EPOCH_MISMATCH')
      assert.equal(epochStatus.workflowReleaseBlock.code, 'WORKFLOW_COMPATIBILITY_EPOCH_MISMATCH')
      assert.equal(epochStatus.revision, 1)
      assert.deepEqual(epochStatus.legalNext, [])

      await assert.rejects(
        () => epochHost.runner.runNext({ expectedRevision: 1, choice: 0 }),
        err => err.code === 'WORKFLOW_COMPATIBILITY_EPOCH_MISMATCH',
      )
    } finally {
      if (epochHost) await epochHost.close()
      if (downgradeHost) await downgradeHost.close()
      if (host) await host.close()
      await server.close()
      ws.cleanup()
    }
  })
}
