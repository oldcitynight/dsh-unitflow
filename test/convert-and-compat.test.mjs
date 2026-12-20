// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { parse as parseYaml } from 'yaml'
import { createSessionCompat } from '../compat/dsh-shims.mjs'
import { digest, DirectJournal } from 'unitflow-core'
import { createDirectHost } from '../host.mjs'
import { validateConfig } from '../index.mjs'
import { storageBinding } from '../workflow-io.mjs'
import { WorkflowDatabase } from '../workflow-database.mjs'
import {
  convertAll,
  convertProfile,
  convertCordisPatch,
  convertWorkflowInstance,
  computeDurableConfigHash,
  authenticateTaggedCheckpoint,
  authenticateUntaggedCheckpoint,
  resolveTargetRelease,
} from '../scripts/convert.mjs'
import {
  TOOL_REGISTRY_ERAS,
  detectToolRegistryEra,
  createAgentCompat,
  installNativeExecutor,
  listToolsInScope,
  resolveExecutableTools,
  executeNativeToolCalls,
  TOOL_RENAMES,
  TOOL_ALIASES,
  canonicalToolName,
  normalizeToolAliases,
  importAccountPlugin,
  enumerateControllerAgents,
  currentAgentModel,
  prepareLlmRequest,
  agentSupportsSend,
  isNoopEditError,
  createRetryPluginEffect,
  installFileObservationsCompat,
  resolvePersistencePlugin,
  createAuditImageView,
  typertRpcMode,
  sessionWorkingDirectory,
  resolveAgentsHomeCompat,
  appendPluginRecordCompat,
} from '../compat/dsh-shims.mjs'
import { loadLines, packLines, stampPackageManifest, readUnitFlowCoreNodeRange } from '../scripts/pack-line.mjs'
import { buildClientBundle } from '../scripts/build-client.mjs'
import {
  PATCH_REGISTRY,
  SUPPORTED_HOST_VERSIONS,
  inspectHostPatches,
  applyHostPatches,
  revertHostPatches,
} from '../scripts/patch-native-host.mjs'
import { checkRoleTools } from '../scripts/check-role-tools.mjs'
import { createTempWorkspace, startMockSseServer } from './helpers/mock-sse-server.mjs'

const PACKAGE_ROOT = path.resolve(fileURLToPath(new URL('../', import.meta.url)))
const sha256 = value => createHash('sha256').update(value).digest('hex')
const seal = value => {
  const body = JSON.parse(JSON.stringify(value))
  return { ...body, checksum: digest(body) }
}

function makeSimpleProposal() {
  return {
    taskGraph: {
      title: 'Legacy Conversion Fixture Workflow',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Migrate Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [{ key: 'note', content: 'Legacy task spec.', parents: [] }],
      bindings: [
        {
          task: 'leaf',
          instruction: 'Write legacy.txt and finish after migration.',
          contexts: ['note'],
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
    model: 'mock-convert-model',
    transport: 'direct',
    systemPrompt: 'Legacy conversion test worker.',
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

/**
 * Rewrite an existing workflow instance's frozen release and active checkpoint
 * snapshot into a legacy two-plugin release (`dsh-better-task-grapth` +
 * `dsh-dynamic-context`), preserving valid journal hash chains and exact trace prefix.
 */
function downgradeFixtureToLegacy({ mode, directory, runPrefix, validatedConfig, legacyRelease }) {
  const legacyHash = computeDurableConfigHash(validatedConfig, null, legacyRelease.pluginVersions)

  if (mode === 'files') {
    const markerPath = path.join(directory, '.workflow-storage-v1')
    const rawMarker = fs.readFileSync(markerPath, 'utf8')
    const tag = 'files-compatibility-v1\n'
    const parsed = JSON.parse(rawMarker.slice(tag.length))
    parsed.release = legacyRelease
    fs.writeFileSync(markerPath, tag + JSON.stringify(parsed) + '\n', { mode: 0o600 })

    const contDir = path.join(directory, runPrefix, 'continuation')
    const head = JSON.parse(fs.readFileSync(path.join(contDir, 'head.json'), 'utf8'))
    const records = []
    let checkpointSeq = -1
    for (let seq = 1; seq <= head.sequence; seq++) {
      const rec = JSON.parse(fs.readFileSync(path.join(contDir, `record-${seq}.json`), 'utf8'))
      records.push(rec)
      if (['READY', 'PAUSED', 'REPORT_READY'].includes(rec.phase)) checkpointSeq = seq
    }
    const snapBase = path.basename(records[checkpointSeq - 1].data.snapshot.ref)
    const snapPath = path.join(contDir, snapBase)
    const snap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
    const { checksum: _s, ...snapBody } = snap
    snapBody.state.workflowCompatibilityEpoch = legacyRelease.workflowCompatibilityEpoch
    snapBody.state.pluginVersions = { ...legacyRelease.pluginVersions }
    snapBody.state.configHash = legacyHash
    const newSnapBytes = Buffer.from(JSON.stringify(seal(snapBody)) + '\n', 'utf8')
    fs.writeFileSync(snapPath, newSnapBytes, { mode: 0o600 })

    let prev = checkpointSeq === 1 ? null : records[checkpointSeq - 2].checksum
    for (let seq = checkpointSeq; seq <= head.sequence; seq++) {
      const { checksum: _r, ...recBody } = records[seq - 1]
      recBody.previous = prev
      if (seq === checkpointSeq) {
        recBody.data = {
          ...recBody.data,
          snapshot: {
            ...recBody.data.snapshot,
            sha256: sha256(newSnapBytes),
            ...(Object.hasOwn(recBody.data.snapshot, 'bytes') ? { bytes: newSnapBytes.length } : {}),
          },
        }
      }
      const sealed = seal(recBody)
      prev = sealed.checksum
      fs.writeFileSync(path.join(contDir, `record-${seq}.json`), JSON.stringify(sealed) + '\n', { mode: 0o600 })
    }
    const newHead = seal({ schema: 1, sequence: head.sequence, record: prev })
    fs.writeFileSync(path.join(contDir, 'head.json'), JSON.stringify(newHead) + '\n', { mode: 0o600 })
    return { snapRelKey: `${runPrefix}/continuation/${snapBase}`, legacyHash }
  }

  // SQLite mode via WorkflowDatabase
  const binding = storageBinding(fs.realpathSync(validatedConfig.storageRoot), fs.realpathSync(directory))
  const wdb = new WorkflowDatabase(directory, binding)
  try {
    return wdb.transaction(() => {
      wdb.q('UPDATE instance SET workflow_release = ? WHERE id = 1').run(JSON.stringify(legacyRelease))

      const contPrefix = `${runPrefix}/continuation`
      const head = JSON.parse(wdb.read(`${contPrefix}/head.json`).toString('utf8'))
      const records = []
      let checkpointSeq = -1
      for (let seq = 1; seq <= head.sequence; seq++) {
        const rec = JSON.parse(wdb.read(`${contPrefix}/record-${seq}.json`).toString('utf8'))
        records.push(rec)
        if (['READY', 'PAUSED', 'REPORT_READY'].includes(rec.phase)) checkpointSeq = seq
      }
      const snapBase = path.basename(records[checkpointSeq - 1].data.snapshot.ref)
      const snapKey = `${contPrefix}/${snapBase}`
      const snap = JSON.parse(wdb.read(snapKey).toString('utf8'))
      const { checksum: _s, ...snapBody } = snap
      snapBody.state.workflowCompatibilityEpoch = legacyRelease.workflowCompatibilityEpoch
      snapBody.state.pluginVersions = { ...legacyRelease.pluginVersions }
      snapBody.state.configHash = legacyHash
      const newSnapBytes = Buffer.from(JSON.stringify(seal(snapBody)) + '\n', 'utf8')
      wdb.put(snapKey, newSnapBytes)

      let prev = checkpointSeq === 1 ? null : records[checkpointSeq - 2].checksum
      for (let seq = checkpointSeq; seq <= head.sequence; seq++) {
        const { checksum: _r, ...recBody } = records[seq - 1]
        recBody.previous = prev
        if (seq === checkpointSeq) {
          recBody.data = {
            ...recBody.data,
            snapshot: {
              ...recBody.data.snapshot,
              sha256: sha256(newSnapBytes),
              ...(Object.hasOwn(recBody.data.snapshot, 'bytes') ? { bytes: newSnapBytes.length } : {}),
            },
          }
        }
        const sealed = seal(recBody)
        prev = sealed.checksum
        wdb.put(`${contPrefix}/record-${seq}.json`, Buffer.from(JSON.stringify(sealed) + '\n', 'utf8'))
      }
      const newHead = seal({ schema: 1, sequence: head.sequence, record: prev })
      wdb.put(`${contPrefix}/head.json`, Buffer.from(JSON.stringify(newHead) + '\n', 'utf8'))
      return { snapRelKey: snapKey, legacyHash }
    })
  } finally {
    wdb.close()
  }
}

// ============================================================================
// 1. dsh-unitflow-convert (Phase 1: profile & cordis.patch.yml)
// ============================================================================

test('dsh-unitflow-convert Phase 1: migrates legacy dual-plugin YAML profile & cordis.patch.yml, preserves storageRoot/directory, removes retired keys/tools, creates atomic backup, and is idempotent', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-convert-phase1-'))
  try {
    const backupDir = path.join(tmp, 'backups')
    const profilePath = path.join(tmp, 'profile.yml')
    const patchPath = path.join(tmp, 'cordis.patch.yml')

    const legacyProfileYaml = [
      'dsh:',
      '  profile:',
      '    bundles:',
      '      - core-tools',
      '      - dsh-better-task-grapth',
      '      - dsh-dynamic-context',
      'plugins:',
      '  dsh-better-task-grapth:',
      '    enableSwitch: true',
      '    storageRelative: .task-graph',
      '    workflowLimits:',
      '      maxUnits: 48',
      '  dsh-dynamic-context:',
      '    projectRoot: /srv/project',
      '    storageRoot: /srv/private-storage',
      '    directory: /srv/private-storage/workflows/main',
      '    allowedTools:',
      '      - read',
      '      - transaction_graph_read',
      '      - transaction_graph_begin',
      '      - write',
      '    workflowLimits:',
      '      maxDepth: 4',
      '',
    ].join('\n')
    fs.writeFileSync(profilePath, legacyProfileYaml, 'utf8')

    const legacyPatchYaml = [
      'patches:',
      '  - id: dsh-better-task-grapth',
      '    name: dsh-better-task-grapth',
      '    config:',
      '      enableSwitch: false',
      '      storageRelative: .legacy-graphs',
      '  - id: dsh-dynamic-context',
      '    name: dsh-dynamic-context',
      '    config:',
      '      storageRoot: /srv/patch-storage',
      '      directory: /srv/patch-storage/wf',
      '      allowedTools:',
      '        - transaction_graph_finish',
      '        - read',
      '',
    ].join('\n')
    fs.writeFileSync(patchPath, legacyPatchYaml, 'utf8')

    // First run on profile.yml
    const p1 = convertProfile(profilePath, { backupDir })
    assert.equal(p1.ok, true)
    assert.equal(p1.changed, true)
    assert.equal(p1.alreadyMigrated, false)
    assert.deepEqual(p1.removedKeys.sort(), ['enableSwitch', 'storageRelative'])
    assert.deepEqual(p1.removedAllowedTools.sort(), ['transaction_graph_begin', 'transaction_graph_read'])
    assert.equal(p1.preservedPaths.storageRoot, '/srv/private-storage')
    assert.equal(p1.preservedPaths.directory, '/srv/private-storage/workflows/main')
    assert.ok(p1.backup && fs.existsSync(path.join(p1.backup.backupPath, 'backup-manifest.json')))

    const migratedProfile = parseYaml(fs.readFileSync(profilePath, 'utf8'))
    assert.deepEqual(migratedProfile.dsh.profile.bundles, ['core-tools', 'dsh-unitflow'])
    assert.equal(Object.hasOwn(migratedProfile.plugins, 'dsh-better-task-grapth'), false)
    assert.equal(Object.hasOwn(migratedProfile.plugins, 'dsh-dynamic-context'), false)
    assert.ok(migratedProfile.plugins['dsh-unitflow'])
    assert.equal(migratedProfile.plugins['dsh-unitflow'].storageRoot, '/srv/private-storage')
    assert.equal(migratedProfile.plugins['dsh-unitflow'].directory, '/srv/private-storage/workflows/main')
    assert.deepEqual(migratedProfile.plugins['dsh-unitflow'].allowedTools, ['read', 'write'])
    assert.equal(migratedProfile.plugins['dsh-unitflow'].enableSwitch, undefined)
    assert.equal(migratedProfile.plugins['dsh-unitflow'].storageRelative, undefined)
    assert.deepEqual(migratedProfile.plugins['dsh-unitflow'].workflowLimits, { maxUnits: 48, maxDepth: 4 })

    // Second run on profile.yml must be idempotent!
    const p2 = convertProfile(profilePath, { backupDir })
    assert.equal(p2.changed, false)
    assert.equal(p2.alreadyMigrated, true)
    assert.equal(p2.backup, null)

    // First run on cordis.patch.yml
    const c1 = convertCordisPatch(patchPath, { backupDir })
    assert.equal(c1.ok, true)
    assert.equal(c1.changed, true)
    assert.equal(c1.preservedPaths.storageRoot, '/srv/patch-storage')
    assert.equal(c1.preservedPaths.directory, '/srv/patch-storage/wf')
    assert.deepEqual(c1.removedAllowedTools, ['transaction_graph_finish'])
    assert.ok(c1.backup && fs.existsSync(path.join(c1.backup.backupPath, 'backup-manifest.json')))

    const migratedPatch = parseYaml(fs.readFileSync(patchPath, 'utf8'))
    assert.equal(migratedPatch.patches.length, 1)
    assert.equal(migratedPatch.patches[0].id, 'dsh-unitflow')
    assert.deepEqual(migratedPatch.patches[0].config.allowedTools, ['read'])

    // Second run on cordis.patch.yml must be idempotent!
    const c2 = convertCordisPatch(patchPath, { backupDir })
    assert.equal(c2.changed, false)
    assert.equal(c2.alreadyMigrated, true)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

// ============================================================================
// 2. dsh-unitflow-convert (Phase 2-4 in files & sqlite on interrupted MODEL_PENDING / TOOL_PENDING)
// ============================================================================

for (const scenario of [
  { mode: 'files', crashPhase: 'MODEL_PENDING' },
  { mode: 'sqlite', crashPhase: 'TOOL_PENDING' },
]) {
  test(`dsh-unitflow-convert Phase 2-4 (${scenario.mode} mode, interrupted ${scenario.crashPhase}): re-seals without mutating state.trace.events, and real createDirectHost + recoverDirectCheckpoint recovers cleanly`, async () => {
    const ws = createTempWorkspace(`dsh-convert-${scenario.mode}-`)
    let modelCalls = 0
    const server = await startMockSseServer(body => {
      modelCalls++
      if (modelCalls === 1) {
        return {
          id: 'resp_conv_1',
          toolCalls: [
            {
              id: 'call_conv_write',
              name: 'write',
              arguments: { file_path: 'legacy.txt', content: 'LEGACY_BEFORE_CONVERT\n' },
            },
          ],
        }
      }
      return {
        id: 'resp_conv_2',
        text: `Recovered cleanly after offline convert (${scenario.mode}/${scenario.crashPhase}).`,
      }
    })

    let host = null
    let reopened = null
    try {
      const config = makeHostConfig(ws, server.endpoint, scenario.mode)
      const validated = validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...config })

      // 1. Produce a real active attempt paused after turn 1, then inject an interrupted MODEL_PENDING / TOOL_PENDING tail
      host = await createDirectHost(config)
      host.runner.submit(makeSimpleProposal())
      const paused = await host.runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
      assert.equal(paused.paused, true)

      const stateDoc = host.runner.graph.read()
      const active = stateDoc.graph.state.active
      const journal = DirectJournal.open(host.runner.host.storage.blobs, paused.runPrefix, {
        attemptId: active.attemptId,
        taskId: active.nodeId,
      })
      const pausedHead = journal.latest()
      const checkpointState = await journal.loadResumeCheckpoint(pausedHead, { hydratePayloads: true })
      const trace = journal.readTrace()

      const reqPayload = {
        model: config.model,
        messages: checkpointState.history,
        tools: trace.requests[0].payload.tools,
        max_tokens: config.maxOutputTokens,
        stream: true,
        stream_options: { include_usage: true },
      }
      const reqSha = sha256(JSON.stringify(reqPayload))
      const nextOrd = trace.requests.length + 1

      if (scenario.crashPhase === 'MODEL_PENDING') {
        trace.requests.push({
          ordinal: nextOrd,
          taskOrdinal: checkpointState.nextStep + 1,
          purpose: 'task',
          payload: reqPayload,
          bodySha256: reqSha,
          endpoint: server.endpoint,
          contractHash: checkpointState.contractHash,
          validation: 'PASS',
          status: 'SENT',
          finish: null,
          usage: null,
        })
        journal.writeTrace(trace)
        journal.append('MODEL_PENDING', { ordinal: nextOrd, taskOrdinal: checkpointState.nextStep + 1, bodySha256: reqSha })
      } else {
        const assistMsg = {
          role: 'assistant',
          content: null,
          tool_calls: [
            { id: 'c_interrupted_read', type: 'function', function: { name: 'read', arguments: JSON.stringify({ file_path: 'legacy.txt' }) } },
          ],
        }
        trace.requests.push({
          ordinal: nextOrd,
          taskOrdinal: checkpointState.nextStep + 1,
          purpose: 'task',
          payload: reqPayload,
          bodySha256: reqSha,
          endpoint: server.endpoint,
          responseId: 'resp_conv_crash',
          responseMessageSha256: digest(assistMsg),
          contractHash: checkpointState.contractHash,
          validation: 'PASS',
          status: 'COMPLETE',
          finish: 'tool_calls',
          usage: { prompt_tokens: 90, completion_tokens: 20, total_tokens: 110 },
        })
        trace.events.push(
          { seq: trace.events.length, time: Date.now(), type: 'assistant/response', data: { message: assistMsg, text: '', reasoning: '', finish: 'tool_calls', responseId: 'resp_conv_crash' } },
          { seq: trace.events.length + 1, time: Date.now(), type: 'tool/call', data: { callId: 'c_interrupted_read', name: 'read', arguments: { file_path: 'legacy.txt' } } },
        )
        journal.writeTrace(trace)
        journal.append('MODEL_PENDING', { ordinal: nextOrd, taskOrdinal: checkpointState.nextStep + 1, bodySha256: reqSha })
        journal.append('TOOL_PENDING', { callId: 'c_interrupted_read', tool: 'read', deferred: false })
      }

      await host.close()
      host = null

      // 2. Downgrade persisted store to legacy dual-plugin release!
      const legacyRelease = {
        workflowCompatibilityEpoch: 1,
        pluginVersions: {
          'dsh-better-task-grapth': '0.3.1-rc.62',
          'dsh-dynamic-context': '0.1.1-rc.62',
        },
      }
      const { snapRelKey } = downgradeFixtureToLegacy({
        mode: scenario.mode,
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        legacyRelease,
      })

      // 3. Run dsh-unitflow-convert Phases 2-4!
      const backupDir = path.join(ws.base, 'convert-backups')
      const converted = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir,
        executionConfig: validated,
      })
      assert.equal(converted.ok, true)
      assert.equal(converted.mode, scenario.mode)
      assert.equal(converted.changed, true)
      assert.equal(converted.release.changed, true)
      assert.equal(converted.checkpoints.length, 1)
      assert.equal(converted.checkpoints[0].changed, true)
      assert.equal(converted.checkpoints[0].headPhase, scenario.crashPhase)
      assert.equal(converted.checkpoints[0].traceEventsMutated, false)
      assert.equal(converted.verification.ok, true)
      assert.equal(converted.verification.verifiedJournals[0].traceAligned, true)

      // 4. Directly inspect snapshot-*.json to prove state.trace.events does NOT contain task/code-migration!
      let snapshotDoc
      if (scenario.mode === 'files') {
        snapshotDoc = JSON.parse(fs.readFileSync(path.join(ws.directory, snapRelKey), 'utf8'))
      } else {
        const binding = storageBinding(fs.realpathSync(ws.storageRoot), fs.realpathSync(ws.directory))
        const wdb = new WorkflowDatabase(ws.directory, binding)
        try {
          snapshotDoc = JSON.parse(wdb.read(snapRelKey).toString('utf8'))
        } finally {
          wdb.close()
        }
      }
      assert.equal(
        snapshotDoc.state.trace.events.some(ev => ev.type === 'task/code-migration'),
        false,
        'snapshot state.trace.events MUST NOT have task/code-migration appended',
      )
      assert.deepEqual(snapshotDoc.state.pluginVersions, resolveTargetRelease().pluginVersions)

      // 5. Second convert run must be idempotent!
      const converted2 = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir,
        executionConfig: validated,
      })
      assert.equal(converted2.changed, false)
      assert.equal(converted2.alreadyMigrated, true)

      // 6. Real createDirectHost() + UnitFlowCore's recoverDirectCheckpoint() opens and recovers with ZERO DIRECT_RECOVERY_TRACE_DIVERGED & ZERO DIRECT_RESUME_CONFIGURATION_CHANGED!
      reopened = await createDirectHost(config)
      const st = reopened.runner.status()
      assert.equal(reopened.runner.workflowReleaseBlock, null)
      assert.equal(st.continuation.phase, scenario.crashPhase)
      assert.equal(st.continuation.checksum, converted.checkpoints[0].headChecksumAfter)
      assert.equal(st.continuation.recoverable, true)

      const finished = await reopened.runner.resumeActive({
        expectedRevision: paused.revision,
        checkpointChecksum: converted.checkpoints[0].headChecksumAfter,
        recover: true,
      })
      assert.equal(finished.report.text, `Recovered cleanly after offline convert (${scenario.mode}/${scenario.crashPhase}).`)
      assert.equal(modelCalls, 2)
      assert.ok(finished.trace.events.some(ev => ev.type === 'task/interruption-recovered'))
    } finally {
      if (reopened) await reopened.close()
      if (host) await host.close()
      await server.close()
      ws.cleanup()
    }
  })
}

test('dsh-unitflow-convert untagged pre-epoch checkpoint authentication via recovery-compatibility.json', () => {
  const ws = createTempWorkspace('dsh-convert-untagged-')
  try {
    const recoveryBuilds = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'recovery-compatibility.json'), 'utf8'))
    const config = validateConfig({
      interaction: { mode: 'host' },
      exposeControlTools: false,
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      provider: 'mock-openai',
      model: 'mock-legacy-model',
      transport: 'direct',
      systemPrompt: 'Untagged legacy checkpoint test.',
      allowedTools: ['read'],
      direct: {
        endpoint: 'http://127.0.0.1:18080/v1/chat/completions',
        api: 'openai-compatible',
        protocol: 'chat-completions',
        durable: true,
        runtime: {
          modules: ['filesystem', 'state'],
          sandboxMode: 'auto',
          approvalPolicy: 'auto',
          instructions: false,
        },
      },
    })

    // 1. Authenticate against versionTransition.previousCode
    const transitionHash = computeDurableConfigHash(config, null, recoveryBuilds.versionTransition.previousCode, true)
    const authTransition = authenticateUntaggedCheckpoint(transitionHash, config, null)
    assert.equal(authTransition.authenticated, true)
    assert.equal(authTransition.matchKind, 'versionTransition')
    assert.equal(authTransition.inputsAndPolicyUnchanged, true)

    // 2. Authenticate against permissionInheritanceCode (workspace-write/ask -> auto/auto)
    const permIndexHash = recoveryBuilds.permissionInheritanceCode[0]
    const permCode = recoveryBuilds.previousCode.find(entries => new Map(entries).get('index.mjs') === permIndexHash)
    assert.ok(permCode, 'permissionInheritanceCode entry must exist in previousCode')
    const priorPermConfig = structuredClone(config)
    priorPermConfig.direct.runtime.sandboxMode = 'workspace-write'
    priorPermConfig.direct.runtime.approvalPolicy = 'ask'
    const permHash = computeDurableConfigHash(priorPermConfig, null, permCode, true)
    const authPerm = authenticateUntaggedCheckpoint(permHash, config, null)
    assert.equal(authPerm.authenticated, true)
    assert.match(authPerm.matchKind, /^permissionInheritance\[/)
    assert.equal(authPerm.permissionMigration.from.sandboxMode, 'workspace-write')
    assert.equal(authPerm.permissionMigration.to.sandboxMode, 'auto')

    // 3. Unknown bogus hash must fail authentication
    const authUnknown = authenticateUntaggedCheckpoint('0'.repeat(64), config, null)
    assert.equal(authUnknown.authenticated, false)
    assert.equal(authUnknown.matchKind, null)

    // 4. End-to-end convertWorkflowInstance on an untagged pre-epoch files checkpoint:
    //    - bogus hash rejects with DIRECT_LEGACY_PROVENANCE_MISMATCH before writing anything
    //    - authenticated versionTransition hash upgrades cleanly to current release & configHash
    const contDir = path.join(ws.directory, 'attempt_legacy_untagged', 'continuation')
    fs.mkdirSync(contDir, { recursive: true, mode: 0o700 })
    const identity = {
      taskId: 'node_legacy',
      attemptId: 'attempt_legacy_untagged',
      contextVersion: sha256('ctx'),
      owner: 'owner_legacy',
      graphRevision: 1,
      sessionId: 'sess_legacy',
    }
    const writeUntaggedJournal = savedHash => {
      const snapFile = path.join(contDir, 'snapshot-1.json')
      const snapBytes = Buffer.from(JSON.stringify(seal({
        schema: 1,
        identity,
        state: {
          configHash: savedHash,
          trace: { events: [], requests: [] },
          history: [],
          nextStep: 0,
        },
      })) + '\n', 'utf8')
      fs.writeFileSync(snapFile, snapBytes, { mode: 0o600 })
      const rec1 = seal({
        schema: 1,
        sequence: 1,
        previous: null,
        identity,
        phase: 'PAUSED',
        data: { snapshot: { kind: 'artifact', ref: snapFile, sha256: sha256(snapBytes), bytes: snapBytes.length } },
      })
      fs.writeFileSync(path.join(contDir, 'record-1.json'), JSON.stringify(rec1) + '\n', { mode: 0o600 })
      const head = seal({ schema: 1, sequence: 1, record: rec1.checksum })
      fs.writeFileSync(path.join(contDir, 'head.json'), JSON.stringify(head) + '\n', { mode: 0o600 })
    }

    writeUntaggedJournal('0'.repeat(64))
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        executionConfig: config,
      }),
      err => err.code === 'DIRECT_LEGACY_PROVENANCE_MISMATCH',
    )

    writeUntaggedJournal(transitionHash)
    const convUntagged = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir: path.join(ws.base, 'untagged-backups'),
      executionConfig: config,
    })
    assert.equal(convUntagged.ok, true)
    assert.equal(convUntagged.checkpoints[0].sourceProvenance.kind, 'untagged-pre-epoch')
    assert.equal(convUntagged.checkpoints[0].sourceProvenance.authenticated, true)
    assert.equal(convUntagged.checkpoints[0].sourceProvenance.matchKind, 'versionTransition')
    assert.equal(convUntagged.checkpoints[0].changed, true)
    assert.equal(convUntagged.verification.ok, true)
  } finally {
    ws.cleanup()
  }
})

// ============================================================================
// 3. compat/dsh-shims.mjs (all 13 shims)
// ============================================================================

test('compat/dsh-shims.mjs: all 13 runtime compatibility shims across Era 1/2/3 and Cordis 4.0/4.1', async () => {
  // Shim 1: Tool registry Era 1 / Era 2 / Era 3 detection, listing, resolution, execution, createAgentCompat
  {
    const executed = []
    const toolA = { name: 'alpha', description: 'Alpha', parameters: { type: 'object', properties: {} } }

    // Era 1 mock
    const era1Ctx = {
      get: k => (k === 'tools' ? {
        getAll: () => [toolA],
        get: name => (name === 'alpha' ? toolA : undefined),
        toolStep: async () => ({
          tools: [toolA],
          executable: name => (name === 'alpha' ? toolA : undefined),
          async execute({ calls }) {
            executed.push({ era: 1, calls })
            return { results: calls.map(c => ({ callId: c.id, result: { isError: false, content: [{ type: 'text', text: 'era1-ok' }] } })) }
          },
          dispose() {},
        }),
      } : undefined),
    }
    assert.equal(detectToolRegistryEra(era1Ctx), TOOL_REGISTRY_ERAS.ERA1)
    assert.equal(listToolsInScope(era1Ctx, null).length, 1)
    const res1 = await resolveExecutableTools(era1Ctx, null)
    assert.equal(res1.era, TOOL_REGISTRY_ERAS.ERA1)
    assert.equal(res1.executable('alpha'), toolA)
    const out1 = await executeNativeToolCalls(era1Ctx, { calls: [{ id: 'c1', name: 'alpha', args: {} }], toolSet: res1.toolSet })
    assert.equal(out1.results[0].result.content[0].text, 'era1-ok')

    // Era 2 mock
    const era2Ctx = {
      get: k => (k === 'tools' ? {
        definitions: () => [toolA],
        get: name => (name === 'alpha' ? toolA : undefined),
        resolve: async ({ agent }) => ({ tools: [toolA], agent, dispose() {} }),
        executable: name => (name === 'alpha' ? toolA : undefined),
        async execute({ calls }) {
          executed.push({ era: 2, calls })
          return { results: calls.map(c => ({ callId: c.id, result: { isError: false, content: [{ type: 'text', text: 'era2-ok' }] } })) }
        },
      } : undefined),
    }
    assert.equal(detectToolRegistryEra(era2Ctx), TOOL_REGISTRY_ERAS.ERA2)
    assert.equal(listToolsInScope(era2Ctx, null).length, 1)
    const res2 = await resolveExecutableTools(era2Ctx, { id: 'a2' })
    assert.equal(res2.era, TOOL_REGISTRY_ERAS.ERA2)
    const out2 = await executeNativeToolCalls(era2Ctx, { calls: [{ id: 'c2', name: 'alpha', args: {} }], toolSet: res2.toolSet })
    assert.equal(out2.results[0].result.content[0].text, 'era2-ok')

    // Era 3 mock
    let presentedMode = null
    const era3Ctx = {
      get: k => (k === 'tools' ? {
        list: () => [toolA],
        get: name => (name === 'alpha' ? toolA : undefined),
        presentAs: mode => { presentedMode = mode; return [toolA] },
        async execute({ callId, name, arguments: args }) {
          executed.push({ era: 3, callId, name, args })
          return { isError: false, content: [{ type: 'text', text: 'era3-ok' }] }
        },
      } : undefined),
    }
    assert.equal(detectToolRegistryEra(era3Ctx), TOOL_REGISTRY_ERAS.ERA3)
    const inst3 = await installNativeExecutor(era3Ctx, { era: TOOL_REGISTRY_ERAS.ERA3 })
    assert.equal(inst3.installed, true)
    assert.equal(presentedMode, 'native')
    const res3 = await resolveExecutableTools(era3Ctx, null)
    assert.equal(res3.era, TOOL_REGISTRY_ERAS.ERA3)
    const out3 = await executeNativeToolCalls(era3Ctx, { calls: [{ id: 'c3', name: 'alpha', args: { x: 1 } }] })
    assert.equal(out3.results[0].result.content[0].text, 'era3-ok')

    // createAgentCompat handles both sync and async agents.create
    assert.deepEqual(await createAgentCompat({ create: o => ({ sync: true, o }) }, { id: 's' }), { sync: true, o: { id: 's' } })
    assert.deepEqual(await createAgentCompat({ create: async o => ({ async: true, o }) }, { id: 'a' }), { async: true, o: { id: 'a' } })
  }

  // Shim 2: office_* <-> document_* aliases
  assert.equal(TOOL_RENAMES.office_render, 'document_render')
  assert.deepEqual(TOOL_ALIASES.document_convert, ['office_convert'])
  assert.equal(canonicalToolName('office_recalculate'), 'document_recalculate')
  assert.equal(canonicalToolName('read'), 'read')
  assert.deepEqual(normalizeToolAliases(['office_render', 'read', 'document_render']), ['office_render', 'document_render', 'read'])

  // Shim 3: Account package fallback
  const accountMod = await importAccountPlugin()
  assert.ok(accountMod && (accountMod.default || accountMod.apply))

  // Shim 4: Controller agent enumeration (list() with parent filtering + roots() fallback)
  {
    const rootAgent = { id: 'root_1', session: { header: {} } }
    const childAgent = { id: 'child_1', session: { header: { parentSession: 'root_1' } } }
    const ctxList = { get: k => (k === 'agents' ? { list: () => [rootAgent, childAgent] } : undefined) }
    assert.deepEqual(enumerateControllerAgents(ctxList), [rootAgent])
    const ctxRoots = { get: k => (k === 'agents' ? { roots: () => new Set([rootAgent]) } : undefined) }
    assert.deepEqual(enumerateControllerAgents(ctxRoots), [rootAgent])
  }

  // Shim 5: Model selection, prepareLlmRequest (4-arg, 3-arg, waterfall/serial fallback), agentSupportsSend
  {
    assert.deepEqual(currentAgentModel({ model: { current: () => ({ provider: 'p1', model: 'm1' }) } }), { provider: 'p1', model: 'm1' })
    assert.deepEqual(currentAgentModel({ model: { provider: 'p2', model: 'm2' } }), { provider: 'p2', model: 'm2' })
    assert.deepEqual(currentAgentModel({ session: { requestHeader: () => ({ config: { provider: 'p3', model: 'm3' } }) } }), { provider: 'p3', model: 'm3' })
    assert.deepEqual(currentAgentModel({ options: { provider: 'p4', model: 'm4' } }), { provider: 'p4', model: 'm4' })

    const prep4 = await prepareLlmRequest(null, {
      model: { current: () => ({ provider: 'ds', model: 'r1' }) },
      prepareRequest(t, s, m, sig) { return { arity: 4, t, s, m, hasSig: Boolean(sig) } },
    }, 1, 2, new AbortController().signal)
    assert.equal(prep4.arity, 4)
    assert.deepEqual(prep4.m, { provider: 'ds', model: 'r1' })

    const prep3 = await prepareLlmRequest(null, {
      prepareRequest(t, s, sig) { return { arity: 3, t, s, hasSig: Boolean(sig) } },
    }, 1, 2, new AbortController().signal)
    assert.equal(prep3.arity, 3)

    const prepWf = await prepareLlmRequest({ waterfall: async (_e, p) => ({ ...p, via: 'waterfall' }) }, { options: { model: 'wf' } }, 0, 0)
    assert.equal(prepWf.via, 'waterfall')

    assert.equal(agentSupportsSend({ send() {} }), true)
    assert.equal(agentSupportsSend({ followup() {} }), false)
  }

  // Shim 6: Dual noopEdit error shapes (Era 1/2 vs Era 3)
  assert.equal(isNoopEditError({
    message: 'invalid arguments: old_string and new_string must differ',
    info: { code: 'INVALID_ARGS', name: 'ToolArgsError' },
  }), true)
  assert.equal(isNoopEditError({ message: 'old_string and new_string must differ' }), true)
  assert.equal(isNoopEditError({ message: 'different error', info: { code: 'OTHER' } }), false)

  // Shim 7: Cordis 4.0 vs 4.1 dsh-llm-retry effect shim
  {
    let cleaned41 = false
    const eff41 = createRetryPluginEffect({ fiber: { uid: 1 } }, { projections: { stateOf: () => ({ count: 1 }) } })
    assert.equal(eff41.isCordis41, true)
    eff41.pluginCtx.effect(() => () => { cleaned41 = true })
    await eff41.dispose()
    assert.equal(cleaned41, true)

    let cleaned40 = false
    const eff40 = createRetryPluginEffect({}, { projections: { stateOf: () => ({ count: 2 }) } })
    assert.equal(eff40.isCordis41, false)
    eff40.pluginCtx.effect(() => { cleaned40 = true })
    await eff40.dispose()
    assert.equal(cleaned40, true)
  }

  // Shim 8: File observations (per-agent Era 2 vs root-once Era 3)
  {
    const calls = []
    const fakePlugin = { apply() {} }
    const era2Root = { get: k => (k === 'tools' ? { resolve() {} } : undefined), plugin: p => calls.push(['root', p]) }
    const era2Agent = { plugin: p => calls.push(['agent', p]) }
    const r2 = await installFileObservationsCompat(era2Agent, era2Root, fakePlugin)
    assert.equal(r2.scope, 'agent')
    assert.equal(calls.length, 1)
    assert.equal(calls[0][0], 'agent')

    const era3Root = { get: k => (k === 'tools' ? { presentAs() {} } : undefined), plugin: p => calls.push(['root3', p]) }
    const r3a = await installFileObservationsCompat({ plugin() {} }, era3Root, fakePlugin)
    const r3b = await installFileObservationsCompat({ plugin() {} }, era3Root, fakePlugin)
    assert.equal(r3a.scope, 'root')
    assert.equal(r3b.scope, 'root')
    assert.equal(calls.filter(c => c[0] === 'root3').length, 1, 'Era 3 root installation must deduplicate per rootCtx')
  }

  // Shim 9: Persistence default/named export resolution
  {
    const fn = () => {}
    assert.equal(resolvePersistencePlugin({ default: fn }), fn)
    assert.equal(resolvePersistencePlugin(fn), fn)
  }

  // Shim 10: Synthetic audit-image view
  {
    const audit = createAuditImageView(null, '/tmp/proj')
    const fakeTool = { name: 'read_image', execute: () => 'ok' }
    audit.view.inject(['tools'], v => v.tools.register(fakeTool))
    assert.equal(audit.getDefinition(), fakeTool)
    const ag = audit.createAgent({ provider: 'deepseek', model: 'deepseek-chat' })
    assert.equal(ag.session.header.cwd, '/tmp/proj')
    assert.equal(ag.session.requestHeader().config.model, 'deepseek-chat')
  }

  // Shim 11: typertRpcMode
  assert.equal(typertRpcMode({ get: k => (k === 'typert' ? { resources: new Map() } : undefined) }), 'resource')
  assert.equal(typertRpcMode({ get: k => (k === 'typert' ? { lookups: new Map() } : undefined) }), 'lookup')

  // Shim 12: sessionWorkingDirectory & resolveAgentsHomeCompat
  assert.equal(sessionWorkingDirectory({ get: k => (k === 'workingDirectory' ? { get: () => '/wd/override' } : undefined) }, { header: { cwd: '/hdr' } }), '/wd/override')
  assert.equal(sessionWorkingDirectory(null, { header: { cwd: '/hdr' } }), '/hdr')
  assert.equal(resolveAgentsHomeCompat({ resolveAgentsHome: () => '/custom/agents' }), '/custom/agents')
  assert.equal(resolveAgentsHomeCompat(null), process.env.DSH_AGENTS_HOME ?? path.join(os.homedir(), '.agents'))

  // Shim 13: appendPluginRecordCompat (real Session + fallback shapes)
  {
    const realSession = createSessionCompat('sess_shim_13')
    appendPluginRecordCompat(realSession, 'plugin:dsh-dynamic-context/shim-test-v1', { ok: true })
    assert.ok(realSession.snapshotEvents().some(e => e.type === 'plugin:dsh-dynamic-context/shim-test-v1' && e.data?.ok === true))

    const logged = []
    appendPluginRecordCompat({ append: (t, d) => logged.push([t, d]) }, 'plugin:test/a', { v: 1 })
    assert.deepEqual(logged, [['plugin:test/a', { v: 1 }]])

    const loggedObj = []
    appendPluginRecordCompat({ append: arg => { if (typeof arg === 'string') throw new Error('obj'); loggedObj.push(arg) } }, 'plugin:test/b', { v: 2 })
    assert.deepEqual(loggedObj, [{ type: 'plugin:test/b', data: { v: 2 } }])

    const loggedEv = []
    appendPluginRecordCompat({ appendEvent: (t, d) => loggedEv.push([t, d]) }, 'plugin:test/c', { v: 3 })
    assert.deepEqual(loggedEv, [['plugin:test/c', { v: 3 }]])
  }
})

// ============================================================================
// 4. scripts/pack-line.mjs (10 slots / 22 versions, --all --check, live pack slots 0 & 9)
// ============================================================================

test('scripts/pack-line.mjs: loadLines covers 10 slots / 24 DSH versions, --all --check passes, and live pack of slots 0 and 9 emits verified tarballs + DSH-COMPATIBILITY.json + SHA256SUMS.json', () => {
  const lines = loadLines()
  assert.equal(lines.length, 10, 'must define exactly 10 compatibility lines (slots 0..9)')
  assert.deepEqual(lines.map(l => l.slot), [0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
  const allHosts = lines.flatMap(l => l.hosts)
  assert.equal(allHosts.length, 24, 'must cover exactly 24 DSH host versions')
  assert.equal(new Set(allHosts).size, 24, 'all 24 DSH host versions must be unique')

  // --all --check validation
  const checkReport = packLines({ all: true, check: true })
  assert.equal(checkReport.ok, true)
  assert.equal(checkReport.count, 10)
  assert.equal(checkReport.clientBuildStatus, 'verified')

  // Live pack smoke test on slots 0 and 9 into a temp --out dir
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-pack-smoke-'))
  try {
    const packReport = packLines({
      slots: [0, 9],
      outDir: tmpOut,
    })
    assert.equal(packReport.ok, true)
    assert.equal(packReport.count, 2)
    assert.ok(packReport.manifestPath && fs.existsSync(packReport.manifestPath))

    const sums = JSON.parse(fs.readFileSync(packReport.manifestPath, 'utf8'))
    assert.equal(sums.schema, 1)
    assert.equal(sums.packages.length, 2)

    for (const entry of sums.packages) {
      const tgzPath = path.join(tmpOut, entry.tarball)
      assert.equal(fs.existsSync(tgzPath), true)
      const actualSha256 = createHash('sha256').update(fs.readFileSync(tgzPath)).digest('hex')
      const actualSha512 = createHash('sha512').update(fs.readFileSync(tgzPath)).digest('hex')
      assert.equal(entry.sha256, actualSha256)
      assert.equal(entry.sha512, actualSha512)

      // Inspect stamped package.json and DSH-COMPATIBILITY.json directly inside the .tgz!
      const pkgJson = JSON.parse(execFileSync('tar', ['-xzOf', tgzPath, 'package/package.json'], { encoding: 'utf8' }))
      const compatJson = JSON.parse(execFileSync('tar', ['-xzOf', tgzPath, 'package/DSH-COMPATIBILITY.json'], { encoding: 'utf8' }))
      const lineSpec = lines.find(l => l.slot === entry.slot)

      assert.equal(pkgJson.name, 'dsh-unitflow')
      assert.equal(pkgJson.engines.dsh, lineSpec.dshRange)
      assert.equal(pkgJson.peerDependencies['@deepseek-ai/cordis'], lineSpec.cordisVersion)
      assert.equal(Object.hasOwn(pkgJson.peerDependencies, 'dsh-better-task-grapth'), false)
      assert.equal(compatJson.slot, entry.slot)
      assert.equal(compatJson.dshRange, lineSpec.dshRange)
      assert.deepEqual(compatJson.hosts, lineSpec.hosts)
    }
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true })
  }
})

// ============================================================================
// 5. scripts/patch-native-host.mjs (22 DSH versions + check/apply/revert/tamper-reject)
// ============================================================================

test('scripts/patch-native-host.mjs: covers all 24 DSH versions and completes check/apply/revert/tamper-reject round-trip on temp copy', () => {
  const lineHosts = loadLines().flatMap(l => l.hosts).sort()
  assert.equal(SUPPORTED_HOST_VERSIONS.length, 24)
  assert.deepEqual([...SUPPORTED_HOST_VERSIONS].sort(), lineHosts, 'PATCH_REGISTRY must cover exact same 24 DSH versions as compat/lines.json')
  for (const ver of SUPPORTED_HOST_VERSIONS) {
    assert.ok(PATCH_REGISTRY[ver] && PATCH_REGISTRY[ver].patches.length >= 1)
  }

  // Copy the real installed @deepseek-ai/dsh-client-ui-renderer into a temp DSH root
  const installedPkgPath = fileURLToPath(import.meta.resolve('@deepseek-ai/dsh-client-ui-renderer/package.json'))
  const installedDir = path.dirname(installedPkgPath)
  const installedVersion = JSON.parse(fs.readFileSync(installedPkgPath, 'utf8')).version
  const tmpDsh = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-patch-test-'))
  try {
    const targetPkgDir = path.join(tmpDsh, 'node_modules', '@deepseek-ai', 'dsh-client-ui-renderer')
    fs.mkdirSync(path.join(targetPkgDir, 'lib'), { recursive: true })
    fs.copyFileSync(path.join(installedDir, 'package.json'), path.join(targetPkgDir, 'package.json'))
    fs.copyFileSync(path.join(installedDir, 'lib', 'client.js'), path.join(targetPkgDir, 'lib', 'client.js'))

    // Inspect initial state and normalize to unpatched via revertHostPatches
    const initCheck = inspectHostPatches(tmpDsh)
    assert.equal(initCheck.ok, true)
    assert.equal(initCheck.version, installedVersion)

    const rev1 = revertHostPatches(tmpDsh)
    assert.equal(rev1.ok, true)
    const afterRevert = inspectHostPatches(tmpDsh)
    assert.equal(afterRevert.ok, true)
    assert.equal(afterRevert.allUnpatched, true)
    assert.equal(afterRevert.needsApply, true)

    // Apply patch atomically
    const applied1 = applyHostPatches(tmpDsh)
    assert.equal(applied1.ok, true)
    assert.equal(applied1.changed, true)
    assert.equal(applied1.patches[0].status, 'patched')

    const afterApply = inspectHostPatches(tmpDsh)
    assert.equal(afterApply.ok, true)
    assert.equal(afterApply.allPatched, true)
    assert.equal(afterApply.needsApply, false)

    // Idempotent second apply
    const applied2 = applyHostPatches(tmpDsh)
    assert.equal(applied2.ok, true)
    assert.equal(applied2.changed, false)

    // Revert back to exact upstream bytes
    const rev2 = revertHostPatches(tmpDsh)
    assert.equal(rev2.ok, true)
    assert.equal(rev2.changed, true)
    assert.equal(rev2.patches[0].currentSHA256, PATCH_REGISTRY[installedVersion].patches[0].upstreamSHA256)

    // Tamper-reject: modify 1 byte and verify inspect/apply/revert all reject!
    const clientFile = path.join(targetPkgDir, 'lib', 'client.js')
    fs.appendFileSync(clientFile, '\n/* tampered */\n', 'utf8')
    const afterTamper = inspectHostPatches(tmpDsh)
    assert.equal(afterTamper.ok, false)
    assert.equal(afterTamper.patches[0].status, 'modified')
    assert.throws(() => applyHostPatches(tmpDsh), err => err.code === 'NATIVE_PRESENTATION_ADAPTER_SOURCE_CHANGED')
    assert.throws(() => revertHostPatches(tmpDsh), err => err.code === 'NATIVE_PRESENTATION_ADAPTER_SOURCE_CHANGED')
  } finally {
    fs.rmSync(tmpDsh, { recursive: true, force: true })
  }
})

// ============================================================================
// 6. scripts/check-role-tools.mjs
// ============================================================================

test('scripts/check-role-tools.mjs: checkRoleTools passes with zero errors, zero warnings, and zero transaction_graph_* references', () => {
  const report = checkRoleTools({ includeInventory: true })
  assert.equal(report.ok, true)
  assert.deepEqual(report.errors, [])
  assert.deepEqual(report.warnings, [])
  assert.deepEqual(report.checks.workflowToolDefaults.retiredReferences, [])
  assert.deepEqual(report.checks.coreRoles.retiredReferences, [])
  assert.deepEqual(report.checks.dshNativeToolDefaults.retiredReferences, [])
  assert.equal(report.checks.workflowToolDefaults.nativeOriginCount, 0)
  assert.equal(report.checks.coreRoles.nativeToolHits, 0)
})

// ============================================================================
// 7. [P1 #2] Legacy-tagged checkpoint source authentication before resealing
// ============================================================================

for (const mode of ['files', 'sqlite']) {
  test(`P1 #2 (${mode} mode): legacy-tagged checkpoint requires & authenticates original config (with rolePolicyFile), fails closed on omitted config or changed model, and passes target createDirectHost resume`, async () => {
    const ws = createTempWorkspace(`dsh-convert-p1-2-${mode}-`)
    let modelCalls = 0
    const server = await startMockSseServer(() => {
      modelCalls++
      if (modelCalls === 1) {
        return {
          id: 'resp_p12_1',
          toolCalls: [
            {
              id: 'call_p12_write',
              name: 'write',
              arguments: { file_path: 'auth-check.txt', content: 'BEFORE_CONVERT\n' },
            },
          ],
        }
      }
      return { id: 'resp_p12_2', text: `Authenticated convert complete (${mode}).` }
    })

    let host = null
    let reopened = null
    try {
      const policyRel = 'role-policy.json'
      fs.writeFileSync(
        path.join(ws.projectRoot, policyRel),
        JSON.stringify({ version: 1, roleStrategies: { executor: 'blacklist' } }, null, 2),
        'utf8',
      )
      const config = {
        ...makeHostConfig(ws, server.endpoint, mode),
        rolePolicyFile: policyRel,
      }
      const validated = validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...config })

      host = await createDirectHost(config)
      host.runner.submit(makeSimpleProposal())
      const paused = await host.runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
      assert.equal(paused.paused, true)
      await host.close()
      host = null

      const legacyRelease = {
        workflowCompatibilityEpoch: 1,
        pluginVersions: {
          'dsh-better-task-grapth': '0.3.1-rc.62',
          'dsh-dynamic-context': '0.1.1-rc.62',
        },
      }
      const { snapRelKey, legacyHash } = downgradeFixtureToLegacy({
        mode,
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        legacyRelease,
      })

      const readSnapshotState = () => {
        if (mode === 'files') {
          return JSON.parse(fs.readFileSync(path.join(ws.directory, snapRelKey), 'utf8')).state
        }
        const binding = storageBinding(fs.realpathSync(ws.storageRoot), fs.realpathSync(ws.directory))
        const wdb = new WorkflowDatabase(ws.directory, binding, { readOnly: true })
        try {
          return JSON.parse(wdb.read(snapRelKey).toString('utf8')).state
        } finally {
          wdb.close()
        }
      }

      // Case 1: Config omitted on active legacy-tagged checkpoint -> MUST fail closed and leave workflow untouched!
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-omitted'),
        }),
        err => err.code === 'CONVERT_CONFIG_REQUIRED_FOR_ACTIVE_CHECKPOINT',
      )
      const afterOmitted = readSnapshotState()
      assert.equal(afterOmitted.configHash, legacyHash, 'omitted config must leave checkpoint configHash untouched')
      assert.deepEqual(afterOmitted.pluginVersions, legacyRelease.pluginVersions, 'omitted config must leave pluginVersions untouched')

      // Case 2: Model changed in profile before convert -> MUST fail closed (CONVERT_CHECKPOINT_CONFIG_MISMATCH) and NOT re-sign!
      const changedModelConfig = {
        ...validated,
        model: 'tampered-other-model',
      }
      const tamperedProfilePath = path.join(ws.base, 'tampered-profile.yml')
      const tamperedProfileYaml = [
        'plugins:',
        '  dsh-dynamic-context:',
        `    storageFormat: ${mode}`,
        `    projectRoot: ${ws.projectRoot}`,
        `    storageRoot: ${ws.storageRoot}`,
        `    directory: ${ws.directory}`,
        `    rolePolicyFile: ${policyRel}`,
        '    provider: mock-openai',
        '    model: tampered-other-model',
        '    transport: direct',
        '    systemPrompt: Legacy conversion test worker.',
        '    exposeControlTools: false',
        '    interaction:',
        '      mode: host',
        '    allowedTools:',
        '      - write',
        '      - read',
        '    supervision: false',
        '    direct:',
        `      endpoint: ${server.endpoint}`,
        '      api: openai-compatible',
        '      protocol: chat-completions',
        '      durable: true',
        '      runtime:',
        '        modules:',
        '          - filesystem',
        '          - state',
        '        sandboxMode: workspace-write',
        '        approvalPolicy: never',
        '        instructions: false',
        '    maxOutputTokens: 1024',
        '    maxRequestsPerTask: 8',
        '    timeoutMs: 30000',
        '',
      ].join('\n')
      fs.writeFileSync(tamperedProfilePath, tamperedProfileYaml, 'utf8')

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          executionConfig: changedModelConfig,
          backupDir: path.join(ws.base, 'backups-changed'),
        }),
        err => err.code === 'CONVERT_CHECKPOINT_CONFIG_MISMATCH',
      )
      assert.throws(
        () => convertAll({
          profile: tamperedProfilePath,
          workflowDir: ws.directory,
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-changed-all'),
        }),
        err => err.code === 'CONVERT_CHECKPOINT_CONFIG_MISMATCH',
      )
      assert.equal(fs.readFileSync(tamperedProfilePath, 'utf8'), tamperedProfileYaml, 'profile.yml must stay untouched on config mismatch')
      const afterTampered = readSnapshotState()
      assert.equal(afterTampered.configHash, legacyHash, 'changed model must NOT re-sign checkpoint')
      assert.deepEqual(afterTampered.pluginVersions, legacyRelease.pluginVersions)

      // Direct helper check for authenticateTaggedCheckpoint with rolePolicyFile
      assert.equal(authenticateTaggedCheckpoint(legacyHash, validated, null, legacyRelease.pluginVersions).authenticated, true)
      assert.equal(authenticateTaggedCheckpoint(legacyHash, changedModelConfig, null, legacyRelease.pluginVersions).authenticated, false)

      // Case 3: Original config supplied -> authenticates legacy hash, computes target hash, and passes real createDirectHost resume!
      const converted = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-ok'),
        config: validated,
      })
      assert.equal(converted.ok, true)
      assert.equal(converted.changed, true)
      assert.equal(converted.checkpoints[0].sourceProvenance.authenticated, true)
      assert.equal(converted.checkpoints[0].sourceProvenance.matchKind, 'exact-versioned')
      assert.equal(converted.checkpoints[0].previousConfigHash, legacyHash)
      assert.equal(converted.checkpoints[0].nextConfigHash, computeDurableConfigHash(validated, null, resolveTargetRelease().pluginVersions))
      assert.equal(converted.verification.ok, true)

      // Re-running without config on an ALREADY-migrated checkpoint succeeds as no-op idempotently!
      const noop = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
      })
      assert.equal(noop.ok, true)
      assert.equal(noop.changed, false)
      assert.equal(noop.alreadyMigrated, true)

      // Real createDirectHost opens and resumes cleanly!
      reopened = await createDirectHost(config)
      const finished = await reopened.runner.resumeActive({
        expectedRevision: paused.revision,
        checkpointChecksum: converted.checkpoints[0].headChecksumAfter,
        recover: true,
      })
      assert.equal(finished.report.text, `Authenticated convert complete (${mode}).`)
      assert.equal(modelCalls, 2)
    } finally {
      if (reopened) await reopened.close()
      if (host) await host.close()
      await server.close()
      ws.cleanup()
    }
  })
}

// ============================================================================
// 8. [P1 #3] Crash-safe atomic file-mode migration across ALL write boundaries
// ============================================================================

for (const crashStage of ['staged', 'intent', 'moved-live', 'swapped']) {
  test(`P1 #3 (files mode crash at "${crashStage}"): live journal stays safe/recoverable and direct retry produces a 100% valid migrated journal`, async () => {
    const ws = createTempWorkspace(`dsh-convert-crash-${crashStage}-`)
    let modelCalls = 0
    const server = await startMockSseServer(() => {
      modelCalls++
      if (modelCalls === 1) {
        return {
          id: `resp_crash_${crashStage}_1`,
          toolCalls: [
            {
              id: `call_crash_${crashStage}_write`,
              name: 'write',
              arguments: { file_path: 'crash-safe.txt', content: `BEFORE_${crashStage}\n` },
            },
          ],
        }
      }
      return { id: `resp_crash_${crashStage}_2`, text: `Recovered after crash at ${crashStage}.` }
    })

    let host = null
    let reopened = null
    try {
      const config = makeHostConfig(ws, server.endpoint, 'files')
      const validated = validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...config })

      host = await createDirectHost(config)
      host.runner.submit(makeSimpleProposal())
      const paused = await host.runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
      assert.equal(paused.paused, true)
      await host.close()
      host = null

      const legacyRelease = {
        workflowCompatibilityEpoch: 1,
        pluginVersions: {
          'dsh-better-task-grapth': '0.3.1-rc.62',
          'dsh-dynamic-context': '0.1.1-rc.62',
        },
      }
      const { snapRelKey, legacyHash } = downgradeFixtureToLegacy({
        mode: 'files',
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        legacyRelease,
      })

      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const liveContDir = path.join(attemptDir, 'continuation')

      // Inject crash at exact write boundary!
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'crash-backups'),
          executionConfig: validated,
          _onFilesWriteStep(stage) {
            if (stage === crashStage) {
              throw Object.assign(new Error(`INJECTED_CRASH_${stage}`), { code: `INJECTED_CRASH_${stage}` })
            }
          },
        }),
        err => err.code === `INJECTED_CRASH_${crashStage}`,
      )

      // Inspect exact on-disk crash invariants at each boundary!
      const entriesAfterCrash = fs.readdirSync(attemptDir)
      if (crashStage === 'staged') {
        assert.equal(fs.existsSync(liveContDir), true)
        assert.ok(entriesAfterCrash.some(e => e.startsWith('continuation.migrating-')))
        assert.equal(entriesAfterCrash.includes('.pending-convert-swap-intent.json'), false)
        assert.equal(entriesAfterCrash.includes('continuation.swap-intent.json'), false)
        const liveSnap = JSON.parse(fs.readFileSync(path.join(ws.directory, snapRelKey), 'utf8'))
        assert.equal(liveSnap.state.configHash, legacyHash, 'staged crash must leave live journal 100% untouched')
      } else if (crashStage === 'intent') {
        assert.equal(fs.existsSync(liveContDir), true)
        assert.ok(entriesAfterCrash.some(e => e.startsWith('continuation.migrating-')))
        assert.equal(entriesAfterCrash.includes('.pending-convert-swap-intent.json'), true)
        assert.equal(entriesAfterCrash.includes('continuation.swap-intent.json'), false)
        const liveSnap = JSON.parse(fs.readFileSync(path.join(ws.directory, snapRelKey), 'utf8'))
        assert.equal(liveSnap.state.configHash, legacyHash, 'intent crash must leave live journal 100% untouched')
      } else if (crashStage === 'moved-live') {
        assert.equal(fs.existsSync(liveContDir), false, 'moved-live crash simulates gap between moving live and placing staging')
        assert.ok(entriesAfterCrash.some(e => e.startsWith('continuation.pre-convert-')))
        assert.ok(entriesAfterCrash.some(e => e.startsWith('continuation.migrating-')))
        assert.equal(entriesAfterCrash.includes('.pending-convert-swap-intent.json'), true)
        assert.equal(entriesAfterCrash.includes('continuation.swap-intent.json'), false)
      } else if (crashStage === 'swapped') {
        assert.equal(fs.existsSync(liveContDir), true)
        assert.ok(entriesAfterCrash.some(e => e.startsWith('continuation.pre-convert-')))
        assert.equal(entriesAfterCrash.includes('.pending-convert-swap-intent.json'), true)
        assert.equal(entriesAfterCrash.includes('continuation.swap-intent.json'), false)
        const liveSnap = JSON.parse(fs.readFileSync(path.join(ws.directory, snapRelKey), 'utf8'))
        assert.equal(liveSnap.state.configHash, computeDurableConfigHash(validated, null, resolveTargetRelease().pluginVersions))
      }

      // Direct retry MUST recover cleanly with ZERO leftover recovery artifacts!
      const retried = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'retry-backups'),
        executionConfig: validated,
      })
      assert.equal(retried.ok, true)
      assert.equal(retried.verification.ok, true)
      assert.ok(Array.isArray(retried.interruptedRecovery) && retried.interruptedRecovery.length === 1)

      const entriesAfterRetry = fs.readdirSync(attemptDir)
      assert.equal(entriesAfterRetry.includes('continuation'), true)
      assert.equal(entriesAfterRetry.some(e => e.startsWith('continuation.migrating-')), false)
      assert.equal(entriesAfterRetry.some(e => e.startsWith('continuation.pre-convert-')), false)
      assert.equal(entriesAfterRetry.includes('.pending-convert-swap-intent.json'), false)
      assert.equal(entriesAfterRetry.includes('continuation.swap-intent.json'), false)

      // Real createDirectHost opens and finishes the resumed attempt cleanly!
      reopened = await createDirectHost(config)
      const st = reopened.runner.status()
      assert.equal(reopened.runner.workflowReleaseBlock, null)
      const finished = await reopened.runner.resumeActive({
        expectedRevision: paused.revision,
        checkpointChecksum: st.continuation.checksum,
        recover: true,
      })
      assert.equal(finished.report.text, `Recovered after crash at ${crashStage}.`)
      assert.equal(modelCalls, 2)
    } finally {
      if (reopened) await reopened.close()
      if (host) await host.close()
      await server.close()
      ws.cleanup()
    }
  })
}

// ============================================================================
// 9. [P2 #2 & #3] build-client comment immunity & pack-line core engines.node validation
// ============================================================================

test('P2 #2 & #3: modifying comments in view-model-browser.mjs never breaks build-client, and pack-line validates unitflow-core engines.node across all 10 slots', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-p2-build-pack-'))
  try {
    // 1. Copy unitflow-core/view-model-browser, rewrite/strip ALL comments (including the old anchor comment),
    //    and verify buildClientBundle + CLI --view-model build cleanly!
    const realBrowserVmPath = fileURLToPath(import.meta.resolve('unitflow-core/view-model-browser'))
    const originalSrc = fs.readFileSync(realBrowserVmPath, 'utf8')
    const rewrittenSrc = originalSrc
      .replaceAll('// Only reduce a prerequisite', '// Completely rewritten comment header!')
      .replace(/^\/\/.*$/gm, '// arbitrary comment mutation')
    const tempVmPath = path.join(tmpDir, 'view-model-browser-edited.mjs')
    fs.writeFileSync(tempVmPath, rewrittenSrc, 'utf8')

    const built = buildClientBundle({ rpcMode: 'resource', viewModelPath: tempVmPath })
    assert.ok(built.includes('window.__ModuleLoader__.load({id:"dsh-unitflow"'))
    assert.ok(built.includes('function graphPresentation('))
    assert.ok(built.includes('function branchLayout('))

    const outBundle = path.join(tmpDir, 'client-comment-edited.js')
    execFileSync(process.execPath, [
      path.join(PACKAGE_ROOT, 'scripts', 'build-client.mjs'),
      '--view-model', tempVmPath,
      '--out', outBundle,
    ], { cwd: PACKAGE_ROOT, encoding: 'utf8' })
    assert.equal(fs.readFileSync(outBundle, 'utf8'), built)

    // Verify web/view-model.mjs is a thin re-export of unitflow-core/view-model-browser
    const webVmSrc = fs.readFileSync(path.join(PACKAGE_ROOT, 'web', 'view-model.mjs'), 'utf8')
    assert.match(webVmSrc, /export \* from ['"]unitflow-core\/view-model-browser['"]/)

    // 2. Verify pack-line validates unitflow-core engines.node across all 10 slots
    const coreNodeRange = readUnitFlowCoreNodeRange(PACKAGE_ROOT)
    assert.equal(coreNodeRange, '^22.19.0 || >=24.0.0')
    const checkAll = packLines({ all: true, check: true })
    assert.equal(checkAll.ok, true)
    assert.equal(checkAll.count, 10)

    // 3. Verify pack-line & stampPackageManifest FAIL CLOSED if unitflow-core engines.node rejects a slot's nodeRange!
    const basePkg = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'package.json'), 'utf8'))
    const slot3 = loadLines().find(l => l.slot === 3) // nodeRange: "^22.19.0 || >=24.0.0"
    assert.throws(
      () => stampPackageManifest(basePkg, slot3, { coreNodeRange: '>=24.9.0' }),
      err => err.code === 'CORE_NODE_ENGINE_INCOMPATIBLE',
    )
    assert.throws(
      () => packLines({ all: true, check: true, coreNodeRange: '>=24.9.0' }),
      err => err.code === 'CORE_NODE_ENGINE_INCOMPATIBLE',
    )
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
})

// ============================================================================
// 10. [P1 #2 & #3 Recheck] Four exact Codex 6.2 counterexamples for scripts/convert.mjs
// ============================================================================

test('P1 #2 & #3 Codex counterexample #1: legacy profile with allowedTools:[read, transaction_graph_read] converts cleanly via public convertAll({ profile, workflowDir }) and resumes with migrated profile', async () => {
  const ws = createTempWorkspace('dsh-convert-codex-1-')
  let modelCalls = 0
  const server = await startMockSseServer(() => {
    modelCalls++
    if (modelCalls === 1) {
      return {
        id: 'resp_cx1_1',
        toolCalls: [
          { id: 'call_cx1_write', name: 'write', arguments: { file_path: 'cx1.txt', content: 'CX1_DATA\n' } },
        ],
      }
    }
    return { id: 'resp_cx1_2', text: 'CX1 resumed cleanly after convertAll.' }
  })

  let host = null
  let reopened = null
  try {
    // Original legacy config contains retired `transaction_graph_read` in allowedTools!
    const legacyConfig = {
      ...makeHostConfig(ws, server.endpoint, 'files'),
      allowedTools: ['write', 'read', 'transaction_graph_read'],
    }
    const legacyValidated = validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...legacyConfig })
    const migratedExpectedConfig = validateConfig({
      interaction: { mode: 'host' },
      exposeControlTools: false,
      ...legacyConfig,
      allowedTools: ['write', 'read'],
    })

    host = await createDirectHost(legacyConfig)
    host.runner.submit(makeSimpleProposal())
    const paused = await host.runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
    assert.equal(paused.paused, true)
    await host.close()
    host = null

    const legacyRelease = {
      workflowCompatibilityEpoch: 1,
      pluginVersions: {
        'dsh-better-task-grapth': '0.3.1-rc.62',
        'dsh-dynamic-context': '0.1.1-rc.62',
      },
    }
    const { legacyHash } = downgradeFixtureToLegacy({
      mode: 'files',
      directory: ws.directory,
      runPrefix: paused.runPrefix,
      validatedConfig: legacyValidated,
      legacyRelease,
    })

    const profilePath = path.join(ws.base, 'legacy-profile.yml')
    const legacyProfileYaml = [
      'plugins:',
      '  dsh-better-task-grapth:',
      '    enableSwitch: true',
      '    storageRelative: .legacy-graphs',
      '  dsh-dynamic-context:',
      '    storageFormat: files',
      `    projectRoot: ${ws.projectRoot}`,
      `    storageRoot: ${ws.storageRoot}`,
      `    directory: ${ws.directory}`,
      '    provider: mock-openai',
      '    model: mock-convert-model',
      '    transport: direct',
      '    systemPrompt: Legacy conversion test worker.',
      '    exposeControlTools: false',
      '    interaction:',
      '      mode: host',
      '    allowedTools:',
      '      - write',
      '      - read',
      '      - transaction_graph_read',
      '    supervision: false',
      '    direct:',
      `      endpoint: ${server.endpoint}`,
      '      api: openai-compatible',
      '      protocol: chat-completions',
      '      durable: true',
      '      runtime:',
      '        modules:',
      '          - filesystem',
      '          - state',
      '        sandboxMode: workspace-write',
      '        approvalPolicy: never',
      '        instructions: false',
      '    maxOutputTokens: 1024',
      '    maxRequestsPerTask: 8',
      '    timeoutMs: 30000',
      '',
    ].join('\n')
    fs.writeFileSync(profilePath, legacyProfileYaml, 'utf8')

    // Public convertAll({ profile, workflowDir }) authenticates against pre-mutation profile
    // (including transaction_graph_read) and re-seals with post-Phase-1 target config!
    const backupDir = path.join(ws.base, 'cx1-backups')
    const res = convertAll({
      profile: profilePath,
      workflowDir: ws.directory,
      backupDir,
    })
    assert.equal(res.ok, true)
    assert.equal(res.changed, true)
    assert.equal(res.phases.profile.changed, true)
    assert.deepEqual(res.phases.profile.removedAllowedTools, ['transaction_graph_read'])
    assert.equal(res.phases.workflow.changed, true)
    assert.equal(res.phases.workflow.checkpoints.length, 1)
    assert.equal(res.phases.workflow.checkpoints[0].previousConfigHash, legacyHash)
    assert.equal(
      res.phases.workflow.checkpoints[0].nextConfigHash,
      computeDurableConfigHash(migratedExpectedConfig, null, resolveTargetRelease().pluginVersions),
    )

    // Second convertAll on migrated profile + workflow is idempotent!
    const res2 = convertAll({
      profile: profilePath,
      workflowDir: ws.directory,
      backupDir,
    })
    assert.equal(res2.ok, true)
    assert.equal(res2.changed, false)
    assert.equal(res2.alreadyMigrated, true)

    // Real createDirectHost with the migrated profile config resumes cleanly!
    const migratedProfileDoc = parseYaml(fs.readFileSync(profilePath, 'utf8'))
    assert.deepEqual(migratedProfileDoc.plugins['dsh-unitflow'].allowedTools, ['write', 'read'])
    reopened = await createDirectHost(migratedProfileDoc.plugins['dsh-unitflow'])
    const finished = await reopened.runner.resumeActive({
      expectedRevision: paused.revision,
      checkpointChecksum: res.phases.workflow.checkpoints[0].headChecksumAfter,
      recover: true,
    })
    assert.equal(finished.report.text, 'CX1 resumed cleanly after convertAll.')
    assert.equal(modelCalls, 2)
  } finally {
    if (reopened) await reopened.close()
    if (host) await host.close()
    await server.close()
    ws.cleanup()
  }
})

test('P1 #2 Codex counterexample #2: bare migrationReceipt and allowUnverifiedLegacy:true MUST NOT bypass authentication (fail closed)', () => {
  const ws = createTempWorkspace('dsh-convert-codex-2-')
  try {
    const validCfg = validateConfig({
      interaction: { mode: 'host' },
      exposeControlTools: false,
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      provider: 'mock-openai',
      model: 'mock-bypass-model',
      transport: 'direct',
      systemPrompt: 'Bypass regression test.',
      allowedTools: ['read'],
      direct: {
        endpoint: 'http://127.0.0.1:18080/v1/chat/completions',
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
    })

    // 1. Legacy-tagged checkpoint with bare migrationReceipt and NO executionConfig -> MUST fail closed!
    const contDir = path.join(ws.directory, 'attempt_receipt_bypass', 'continuation')
    fs.mkdirSync(contDir, { recursive: true, mode: 0o700 })
    const identity = {
      taskId: 'node_bypass',
      attemptId: 'attempt_receipt_bypass',
      contextVersion: sha256('ctx'),
      owner: 'owner_bypass',
      graphRevision: 1,
      sessionId: 'sess_bypass',
    }
    const legacyVersions = { 'dsh-better-task-grapth': '0.3.1-rc.62', 'dsh-dynamic-context': '0.1.1-rc.62' }
    const savedHash = computeDurableConfigHash(validCfg, null, legacyVersions)
    const writeJournal = stateObj => {
      const snapFile = path.join(contDir, 'snapshot-1.json')
      const snapBytes = Buffer.from(JSON.stringify(seal({
        schema: 1,
        identity,
        state: stateObj,
      })) + '\n', 'utf8')
      fs.writeFileSync(snapFile, snapBytes, { mode: 0o600 })
      const rec1 = seal({
        schema: 1,
        sequence: 1,
        previous: null,
        identity,
        phase: 'PAUSED',
        data: { snapshot: { kind: 'artifact', ref: snapFile, sha256: sha256(snapBytes), bytes: snapBytes.length } },
      })
      fs.writeFileSync(path.join(contDir, 'record-1.json'), JSON.stringify(rec1) + '\n', { mode: 0o600 })
      fs.writeFileSync(path.join(contDir, 'head.json'), JSON.stringify(seal({ schema: 1, sequence: 1, record: rec1.checksum })) + '\n', { mode: 0o600 })
    }

    writeJournal({
      workflowCompatibilityEpoch: 1,
      pluginVersions: legacyVersions,
      configHash: savedHash,
      trace: { events: [], requests: [] },
      history: [],
      nextStep: 0,
    })

    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'bkp-receipt'),
        migrationReceipt: {
          sourceConfigHash: savedHash,
          targetConfigHash: 'a'.repeat(64),
        },
      }),
      err => err.code === 'CONVERT_CONFIG_REQUIRED_FOR_ACTIVE_CHECKPOINT',
      'bare migrationReceipt MUST NOT bypass config authentication',
    )

    // 2. Untagged pre-epoch checkpoint with bogus configHash + allowUnverifiedLegacy:true -> MUST ALWAYS fail closed!
    writeJournal({
      configHash: 'f'.repeat(64),
      trace: { events: [], requests: [] },
      history: [],
      nextStep: 0,
    })
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'bkp-unverified'),
        executionConfig: validCfg,
        allowUnverifiedLegacy: true,
      }),
      err => err.code === 'DIRECT_LEGACY_PROVENANCE_MISMATCH',
      'allowUnverifiedLegacy:true MUST NOT bypass recovery-compatibility.json authentication',
    )
  } finally {
    ws.cleanup()
  }
})

test('P1 #3 Codex counterexample #3: interrupted mid-swap state (between the two renames, no continuation/) reports changed:true, alreadyMigrated:false, interruptedSwapPending:true, checkpoints.length===1 in --dry-run without mutating disk', async () => {
  const ws = createTempWorkspace('dsh-convert-codex-3-')
  const server = await startMockSseServer(() => ({
    id: 'resp_cx3_1',
    toolCalls: [{ id: 'call_cx3_w', name: 'write', arguments: { file_path: 'cx3.txt', content: 'CX3\n' } }],
  }))
  let host = null
  try {
    const config = makeHostConfig(ws, server.endpoint, 'files')
    const validated = validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...config })

    host = await createDirectHost(config)
    host.runner.submit(makeSimpleProposal())
    const paused = await host.runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
    assert.equal(paused.paused, true)
    await host.close()
    host = null

    const legacyRelease = {
      workflowCompatibilityEpoch: 1,
      pluginVersions: {
        'dsh-better-task-grapth': '0.3.1-rc.62',
        'dsh-dynamic-context': '0.1.1-rc.62',
      },
    }
    downgradeFixtureToLegacy({
      mode: 'files',
      directory: ws.directory,
      runPrefix: paused.runPrefix,
      validatedConfig: validated,
      legacyRelease,
    })

    // Crash right at 'moved-live' (between rename(live -> pre-convert) and rename(migrating -> live))
    assert.throws(
      () => convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'cx3-backups-crash'),
        executionConfig: validated,
        _onFilesWriteStep(stage) {
          if (stage === 'moved-live') throw Object.assign(new Error('CRASH_MOVED_LIVE'), { code: 'CRASH_MOVED_LIVE' })
        },
      }),
      err => err.code === 'CRASH_MOVED_LIVE',
    )

    const attemptDir = path.join(ws.directory, paused.runPrefix)
    const entriesBeforeDryRun = fs.readdirSync(attemptDir).sort()
    assert.equal(entriesBeforeDryRun.includes('continuation'), false, 'continuation/ must be absent between the two renames')
    assert.ok(entriesBeforeDryRun.some(e => e.startsWith('continuation.pre-convert-')))
    assert.ok(entriesBeforeDryRun.some(e => e.startsWith('continuation.migrating-')))
    assert.equal(entriesBeforeDryRun.includes('.pending-convert-swap-intent.json'), true)
    assert.equal(entriesBeforeDryRun.includes('continuation.swap-intent.json'), false)

    // --dry-run MUST detect the interrupted mid-swap checkpoint read-only!
    const dryRes = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      executionConfig: validated,
      dryRun: true,
    })
    assert.equal(dryRes.ok, true)
    assert.equal(dryRes.dryRun, true)
    assert.equal(dryRes.changed, true, '--dry-run MUST report changed:true on interrupted mid-swap')
    assert.equal(dryRes.alreadyMigrated, false, '--dry-run MUST NOT report alreadyMigrated:true on interrupted mid-swap')
    assert.equal(dryRes.interruptedSwapPending, true, '--dry-run MUST report interruptedSwapPending:true')
    assert.equal(dryRes.checkpoints.length, 1, '--dry-run MUST report checkpointCount === 1 (NOT 0!)')
    assert.equal(dryRes.checkpoints[0].interruptedSwapPending, true)

    // Also via convertAll(..., { dryRun: true })
    const dryAll = convertAll({
      workflowDir: ws.directory,
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      executionConfig: validated,
      dryRun: true,
    })
    assert.equal(dryAll.changed, true)
    assert.equal(dryAll.alreadyMigrated, false)
    assert.equal(dryAll.interruptedSwapPending, true)
    assert.equal(dryAll.phases.workflow.checkpoints.length, 1)

    // Disk MUST remain 100% untouched by --dry-run!
    assert.deepEqual(fs.readdirSync(attemptDir).sort(), entriesBeforeDryRun)
  } finally {
    if (host) await host.close()
    await server.close()
    ws.cleanup()
  }
})

test('P1 #3 Codex counterexample #4: explicit targetConfigHash succeeds on first run and returns changed:false, alreadyMigrated:true idempotently on second retry with SAME original config + SAME targetConfigHash', async () => {
  const ws = createTempWorkspace('dsh-convert-codex-4-')
  const server = await startMockSseServer(() => ({
    id: 'resp_cx4_1',
    toolCalls: [{ id: 'call_cx4_w', name: 'write', arguments: { file_path: 'cx4.txt', content: 'CX4\n' } }],
  }))
  let host = null
  try {
    const config = makeHostConfig(ws, server.endpoint, 'files')
    const validated = validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...config })

    host = await createDirectHost(config)
    host.runner.submit(makeSimpleProposal())
    const paused = await host.runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
    assert.equal(paused.paused, true)
    await host.close()
    host = null

    const legacyRelease = {
      workflowCompatibilityEpoch: 1,
      pluginVersions: {
        'dsh-better-task-grapth': '0.3.1-rc.62',
        'dsh-dynamic-context': '0.1.1-rc.62',
      },
    }
    downgradeFixtureToLegacy({
      mode: 'files',
      directory: ws.directory,
      runPrefix: paused.runPrefix,
      validatedConfig: validated,
      legacyRelease,
    })

    const explicitTargetHash = sha256('explicit-target-config-hash-with-custom-meter-v1')
    const backupDir = path.join(ws.base, 'cx4-backups')

    // First run with explicit targetConfigHash succeeds!
    const run1 = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir,
      executionConfig: validated,
      targetConfigHash: explicitTargetHash,
    })
    assert.equal(run1.ok, true)
    assert.equal(run1.changed, true)
    assert.equal(run1.alreadyMigrated, false)
    assert.equal(run1.checkpoints[0].nextConfigHash, explicitTargetHash)
    assert.equal(run1.checkpoints[0].configHashSource, 'explicit')

    // Second retry with the SAME original config + SAME explicit targetConfigHash MUST succeed idempotently!
    const run2 = convertWorkflowInstance(ws.directory, {
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      backupDir,
      executionConfig: validated,
      targetConfigHash: explicitTargetHash,
    })
    assert.equal(run2.ok, true)
    assert.equal(run2.changed, false)
    assert.equal(run2.alreadyMigrated, true)
    assert.equal(run2.checkpoints[0].changed, false)
    assert.equal(run2.checkpoints[0].alreadyMigrated, true)
    assert.equal(run2.checkpoints[0].nextConfigHash, explicitTargetHash)
  } finally {
    if (host) await host.close()
    await server.close()
    ws.cleanup()
  }
})

// ============================================================================
// 11. [P1 #2 & #3 Sign-off Surgical Fixes]
// ============================================================================

test('P1 #2 sign-off regression: convertAll with BOTH legacy profile AND explicit sourceExecutionConfig preserves migrated profile targetExecutionConfig for target configHash', async () => {
  const ws = createTempWorkspace('dsh-convert-p12-both-')
  let modelCalls = 0
  const server = await startMockSseServer(() => {
    modelCalls++
    if (modelCalls === 1) {
      return {
        id: 'resp_p12b_1',
        toolCalls: [{ id: 'call_p12b_w', name: 'write', arguments: { file_path: 'both.txt', content: 'BOTH_OK\n' } }],
      }
    }
    return { id: 'resp_p12b_2', text: 'Resumed with migrated profile target hash.' }
  })

  let host = null
  let reopened = null
  try {
    const legacyConfig = {
      ...makeHostConfig(ws, server.endpoint, 'files'),
      allowedTools: ['write', 'read', 'transaction_graph_read'],
    }
    const legacyValidated = validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...legacyConfig })
    const migratedProfileConfig = validateConfig({
      interaction: { mode: 'host' },
      exposeControlTools: false,
      ...legacyConfig,
      allowedTools: ['write', 'read'],
    })
    const targetRelease = resolveTargetRelease()
    const expectedMigratedHash = computeDurableConfigHash(migratedProfileConfig, null, targetRelease.pluginVersions)
    const wrongSourceHash = computeDurableConfigHash(legacyValidated, null, targetRelease.pluginVersions)
    assert.notEqual(expectedMigratedHash, wrongSourceHash, 'source and migrated target hashes must differ')

    host = await createDirectHost(legacyConfig)
    host.runner.submit(makeSimpleProposal())
    const paused = await host.runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
    assert.equal(paused.paused, true)
    await host.close()
    host = null

    const legacyRelease = {
      workflowCompatibilityEpoch: 1,
      pluginVersions: {
        'dsh-better-task-grapth': '0.3.1-rc.62',
        'dsh-dynamic-context': '0.1.1-rc.62',
      },
    }
    const { snapRelKey } = downgradeFixtureToLegacy({
      mode: 'files',
      directory: ws.directory,
      runPrefix: paused.runPrefix,
      validatedConfig: legacyValidated,
      legacyRelease,
    })

    const profilePath = path.join(ws.base, 'legacy-both-profile.yml')
    const legacyProfileYaml = [
      'plugins:',
      '  dsh-better-task-grapth:',
      '    enableSwitch: true',
      '  dsh-dynamic-context:',
      '    storageFormat: files',
      `    projectRoot: ${ws.projectRoot}`,
      `    storageRoot: ${ws.storageRoot}`,
      `    directory: ${ws.directory}`,
      '    provider: mock-openai',
      '    model: mock-convert-model',
      '    transport: direct',
      '    systemPrompt: Legacy conversion test worker.',
      '    exposeControlTools: false',
      '    interaction:',
      '      mode: host',
      '    allowedTools:',
      '      - write',
      '      - read',
      '      - transaction_graph_read',
      '    supervision: false',
      '    direct:',
      `      endpoint: ${server.endpoint}`,
      '      api: openai-compatible',
      '      protocol: chat-completions',
      '      durable: true',
      '      runtime:',
      '        modules:',
      '          - filesystem',
      '          - state',
      '        sandboxMode: workspace-write',
      '        approvalPolicy: never',
      '        instructions: false',
      '    maxOutputTokens: 1024',
      '    maxRequestsPerTask: 8',
      '    timeoutMs: 30000',
      '',
    ].join('\n')
    fs.writeFileSync(profilePath, legacyProfileYaml, 'utf8')

    // Supply BOTH `profile` AND explicit `sourceExecutionConfig` (without explicit `targetExecutionConfig`)!
    const res = convertAll({
      profile: profilePath,
      workflowDir: ws.directory,
      backupDir: path.join(ws.base, 'p12-both-backups'),
      sourceExecutionConfig: legacyValidated,
    })
    assert.equal(res.ok, true)
    assert.equal(res.changed, true)
    assert.equal(res.phases.workflow.checkpoints.length, 1)
    assert.equal(
      res.phases.workflow.checkpoints[0].nextConfigHash,
      expectedMigratedHash,
      'target checkpoint configHash MUST equal computeDurableConfigHash(migratedProfileConfig, null, targetRelease.pluginVersions)',
    )
    assert.notEqual(res.phases.workflow.checkpoints[0].nextConfigHash, wrongSourceHash)

    const persistedSnap = JSON.parse(fs.readFileSync(path.join(ws.directory, snapRelKey), 'utf8'))
    assert.equal(persistedSnap.state.configHash, expectedMigratedHash)

    // Real createDirectHost with the migrated profile resumes cleanly!
    const migratedProfileDoc = parseYaml(fs.readFileSync(profilePath, 'utf8'))
    reopened = await createDirectHost(migratedProfileDoc.plugins['dsh-unitflow'])
    const finished = await reopened.runner.resumeActive({
      expectedRevision: paused.revision,
      checkpointChecksum: res.phases.workflow.checkpoints[0].headChecksumAfter,
      recover: true,
    })
    assert.equal(finished.report.text, 'Resumed with migrated profile target hash.')
  } finally {
    if (reopened) await reopened.close()
    if (host) await host.close()
    await server.close()
    ws.cleanup()
  }
})

for (const profileAlreadyMutated of [false, true]) {
  test(`P1 #3 sign-off regression (profileAlreadyMutated=${profileAlreadyMutated}): convertAll writes Phase 2-3 BEFORE Phase 1, records verified target metadata in swap-intent.json, and recovers mid-swap cleanly in both --dry-run and non-dry-run`, async () => {
    const ws = createTempWorkspace(`dsh-convert-p13-order-${profileAlreadyMutated ? 'mut' : 'orig'}-`)
    let modelCalls = 0
    const server = await startMockSseServer(() => {
      modelCalls++
      if (modelCalls === 1) {
        return {
          id: 'resp_p13_1',
          toolCalls: [{ id: 'call_p13_w', name: 'write', arguments: { file_path: 'p13.txt', content: 'P13_DATA\n' } }],
        }
      }
      return { id: 'resp_p13_2', text: `Mid-swap recovered cleanly (mutated=${profileAlreadyMutated}).` }
    })

    let host = null
    let reopened = null
    try {
      const legacyConfig = {
        ...makeHostConfig(ws, server.endpoint, 'files'),
        allowedTools: ['write', 'read', 'transaction_graph_read'],
      }
      const legacyValidated = validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...legacyConfig })
      const migratedExpectedConfig = validateConfig({
        interaction: { mode: 'host' },
        exposeControlTools: false,
        ...legacyConfig,
        allowedTools: ['write', 'read'],
      })
      const targetRelease = resolveTargetRelease()
      const expectedTargetHash = computeDurableConfigHash(migratedExpectedConfig, null, targetRelease.pluginVersions)

      host = await createDirectHost(legacyConfig)
      host.runner.submit(makeSimpleProposal())
      const paused = await host.runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
      assert.equal(paused.paused, true)
      await host.close()
      host = null

      const legacyRelease = {
        workflowCompatibilityEpoch: 1,
        pluginVersions: {
          'dsh-better-task-grapth': '0.3.1-rc.62',
          'dsh-dynamic-context': '0.1.1-rc.62',
        },
      }
      downgradeFixtureToLegacy({
        mode: 'files',
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: legacyValidated,
        legacyRelease,
      })

      const profilePath = path.join(ws.base, 'p13-profile.yml')
      const legacyProfileYaml = [
        'plugins:',
        '  dsh-better-task-grapth:',
        '    enableSwitch: true',
        '  dsh-dynamic-context:',
        '    storageFormat: files',
        `    projectRoot: ${ws.projectRoot}`,
        `    storageRoot: ${ws.storageRoot}`,
        `    directory: ${ws.directory}`,
        '    provider: mock-openai',
        '    model: mock-convert-model',
        '    transport: direct',
        '    systemPrompt: Legacy conversion test worker.',
        '    exposeControlTools: false',
        '    interaction:',
        '      mode: host',
        '    allowedTools:',
        '      - write',
        '      - read',
        '      - transaction_graph_read',
        '    supervision: false',
        '    direct:',
        `      endpoint: ${server.endpoint}`,
        '      api: openai-compatible',
        '      protocol: chat-completions',
        '      durable: true',
        '      runtime:',
        '        modules:',
        '          - filesystem',
        '          - state',
        '        sandboxMode: workspace-write',
        '        approvalPolicy: never',
        '        instructions: false',
        '    maxOutputTokens: 1024',
        '    maxRequestsPerTask: 8',
        '    timeoutMs: 30000',
        '',
      ].join('\n')
      fs.writeFileSync(profilePath, legacyProfileYaml, 'utf8')

      // Simulate crash between the two renames (stage === 'moved-live') inside convertAll!
      assert.throws(
        () => convertAll({
          profile: profilePath,
          workflowDir: ws.directory,
          backupDir: path.join(ws.base, 'p13-crash-backups'),
          _onFilesWriteStep(stage) {
            if (stage === 'moved-live') throw Object.assign(new Error('CRASH_BETWEEN_RENAMES'), { code: 'CRASH_BETWEEN_RENAMES' })
          },
        }),
        err => err.code === 'CRASH_BETWEEN_RENAMES',
      )

      // 1. CRITICAL WRITE-ORDERING INVARIANT: Phase 1 profile MUST STILL BE 100% UNMUTATED after Phase 3 crash!
      assert.equal(
        fs.readFileSync(profilePath, 'utf8'),
        legacyProfileYaml,
        'Phase 1 profile MUST NOT be written before Phase 2-3 workflow swap completes',
      )

      // 2. Verify reserved .pending-convert-swap-intent.json contains verified target metadata!
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const intentDoc = JSON.parse(fs.readFileSync(path.join(attemptDir, '.pending-convert-swap-intent.json'), 'utf8'))
      assert.ok(intentDoc.staging && intentDoc.staging.startsWith('continuation.migrating-'))
      assert.ok(intentDoc.backup && intentDoc.backup.startsWith('continuation.pre-convert-'))
      assert.equal(intentDoc.targetConfigHash, expectedTargetHash)
      assert.equal(intentDoc.targetEpoch, targetRelease.workflowCompatibilityEpoch)
      assert.deepEqual(intentDoc.targetPluginVersions, targetRelease.pluginVersions)

      // Optionally simulate an already-mutated profile on disk (e.g. external/manual Phase 1 mutation)!
      if (profileAlreadyMutated) {
        const preMutated = convertProfile(profilePath, { dryRun: false, backupDir: path.join(ws.base, 'p13-premut-bkp') })
        assert.equal(preMutated.changed, true)
        assert.deepEqual(preMutated.removedAllowedTools, ['transaction_graph_read'])
      }

      const entriesBeforeDryRun = fs.readdirSync(attemptDir).sort()
      assert.equal(entriesBeforeDryRun.includes('continuation'), false)

      // 3. Tampered profile (changed model) MUST STILL FAIL CLOSED with CONVERT_CHECKPOINT_CONFIG_MISMATCH!
      const tamperedProfilePath = path.join(ws.base, 'p13-tampered.yml')
      fs.writeFileSync(
        tamperedProfilePath,
        legacyProfileYaml.replace('model: mock-convert-model', 'model: tampered-model').replace('      - transaction_graph_read\n', ''),
        'utf8',
      )
      assert.throws(
        () => convertAll({ profile: tamperedProfilePath, workflowDir: ws.directory, dryRun: true }),
        err => err.code === 'CONVERT_CHECKPOINT_CONFIG_MISMATCH',
        'tampered profile must still fail closed during interrupted mid-swap',
      )

      // 3b. Codex counterexample: invalid transport ('invalid-transport') MUST fail closed in BOTH --dry-run and non-dry-run
      //     during pending interrupted swap WITHOUT installing staging!
      const invalidTransportProfilePath = path.join(ws.base, 'p13-invalid-transport.yml')
      fs.writeFileSync(
        invalidTransportProfilePath,
        legacyProfileYaml.replace('transport: direct', 'transport: invalid-transport'),
        'utf8',
      )
      assert.throws(
        () => convertAll({ profile: invalidTransportProfilePath, workflowDir: ws.directory, dryRun: true }),
        'invalid transport profile MUST fail closed in --dry-run during pending swap',
      )
      assert.throws(
        () => convertAll({ profile: invalidTransportProfilePath, workflowDir: ws.directory, backupDir: path.join(ws.base, 'p13-invalid-bkp') }),
        'invalid transport profile MUST fail closed in non-dry-run during pending swap without installing staging',
      )
      assert.deepEqual(
        fs.readdirSync(attemptDir).sort(),
        entriesBeforeDryRun,
        'failed invalid-transport pending-swap attempt MUST NOT install staging or mutate disk',
      )

      // 4. --dry-run with the SAME --profile MUST succeed and report pending interrupted swap WITHOUT mutating disk!
      const dryRes = convertAll({
        profile: profilePath,
        workflowDir: ws.directory,
        dryRun: true,
      })
      assert.equal(dryRes.ok, true)
      assert.equal(dryRes.dryRun, true)
      assert.equal(dryRes.changed, true)
      assert.equal(dryRes.alreadyMigrated, false)
      assert.equal(dryRes.interruptedSwapPending, true)
      assert.equal(dryRes.phases.workflow.changed, true)
      assert.equal(dryRes.phases.workflow.alreadyMigrated, false)
      assert.equal(dryRes.phases.workflow.interruptedSwapPending, true)
      assert.equal(dryRes.phases.workflow.checkpoints.length, 1)
      assert.deepEqual(fs.readdirSync(attemptDir).sort(), entriesBeforeDryRun, '--dry-run must NOT mutate disk')

      // 5. Non-dry-run retry MUST complete the swap cleanly and finish Phase 1 (if not already migrated)!
      const recovered = convertAll({
        profile: profilePath,
        workflowDir: ws.directory,
        backupDir: path.join(ws.base, 'p13-recover-backups'),
      })
      assert.equal(recovered.ok, true)
      assert.equal(recovered.changed, true)
      assert.equal(recovered.alreadyMigrated, false)
      assert.equal(recovered.phases.workflow.verification.ok, true)
      assert.equal(recovered.phases.workflow.interruptedRecovery.length, 1)
      assert.equal(recovered.phases.workflow.interruptedRecovery[0].action, 'completed-from-staging')

      const entriesAfter = fs.readdirSync(attemptDir).sort()
      assert.equal(entriesAfter.includes('continuation'), true)
      assert.equal(entriesAfter.some(e => e.startsWith('continuation.migrating-')), false)
      assert.equal(entriesAfter.some(e => e.startsWith('continuation.pre-convert-')), false)
      assert.equal(entriesAfter.includes('.pending-convert-swap-intent.json'), false)
      assert.equal(entriesAfter.includes('continuation.swap-intent.json'), false)

      // 6. Subsequent convertAll is 100% idempotent!
      const idempotent = convertAll({
        profile: profilePath,
        workflowDir: ws.directory,
        backupDir: path.join(ws.base, 'p13-idem-backups'),
      })
      assert.equal(idempotent.ok, true)
      assert.equal(idempotent.changed, false)
      assert.equal(idempotent.alreadyMigrated, true)

      // 7. Real createDirectHost with the migrated profile opens and completes cleanly!
      const finalProfileDoc = parseYaml(fs.readFileSync(profilePath, 'utf8'))
      assert.deepEqual(finalProfileDoc.plugins['dsh-unitflow'].allowedTools, ['write', 'read'])
      reopened = await createDirectHost(finalProfileDoc.plugins['dsh-unitflow'])
      const st = reopened.runner.status()
      const finished = await reopened.runner.resumeActive({
        expectedRevision: paused.revision,
        checkpointChecksum: st.continuation.checksum,
        recover: true,
      })
      assert.equal(finished.report.text, `Mid-swap recovered cleanly (mutated=${profileAlreadyMutated}).`)
      assert.equal(modelCalls, 2)
    } finally {
      if (reopened) await reopened.close()
      if (host) await host.close()
      await server.close()
      ws.cleanup()
    }
  })
}
