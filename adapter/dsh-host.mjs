// SPDX-License-Identifier: GPL-3.0-only
import { supportsDurableLease } from '../platform/lease.mjs'
/**
 * DSH Host Protocol v1 adapter assembler.
 *
 * Constructs and validates (`bindHost`) the complete UnitFlowCore host adapter
 * from the 5 irreducible ports (storage, llm, tools, workspace, session) plus
 * optional ui and env ports.
 *
 * Invariants:
 * - ZERO host.controls (all workflow/supervision/revision logic lives in UnitFlowCore)
 * - ZERO host.roles (roles are configured through UnitFlowCore RoleDirectory + catalog defaults)
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { bindHost } from 'unitflow-core/protocol'
import { createDshStorageAdapter } from './storage-adapter.mjs'
import { createDshLlmAdapter } from './llm-adapter.mjs'
import { createDshToolsAdapter, createDshWorkspaceAdapter } from './tools-adapter.mjs'
import { attachSweWorkspaceAuditSnapshot } from './swe-unitflow.mjs'
import {
  createDshEnvAdapter,
  createDshSessionAdapter,
  createDshUiAdapter,
} from './session-adapter.mjs'

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const dshPackage = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'package.json'), 'utf8'))
const DSH_HOST_PROTOCOL = Object.freeze({ major: 1, minor: 0 })

export function createDshHost({
  ctx,
  config,
  workflowId,
  storage: existingStorage,
  output = null,
  performance = null,
  getRoleModels,
  getInputMeter,
  getRevisionAccounting,
  getReconciliationVerifier,
  resolveAgent,
  resolveSession,
  isController,
  scheduleMaintenance,
  onNotify,
  onActivity,
  readConfiguredUnitLimit,
  unitLimitId,
  readPolicyFile,
  clock,
  logger,
} = {}) {
  let workspace
  const storage = createDshStorageAdapter(config, {
    get workspace() { return workspace },
    ...(existingStorage !== undefined ? { storage: existingStorage } : {}),
    ...(workflowId !== undefined ? { workflowId } : {}),
  })

  try {
    const llm = createDshLlmAdapter({
      ctx,
      config,
      getRoleModels,
      getInputMeter,
      getRevisionAccounting,
      getReconciliationVerifier,
      resolveAgent,
    })

    const tools = createDshToolsAdapter({
      ctx,
      config,
      resolveAgent,
      workflowId,
      blobs: storage.blobs,
      output,
      getRoleModels,
    })

    workspace = createDshWorkspaceAdapter({
      ctx,
      config,
      blobs: storage.blobs,
    })
    if (config?.sweUnitFlow === true || config?.codeAudit === true) {
      attachSweWorkspaceAuditSnapshot(workspace, config)
    }

    const session = createDshSessionAdapter({
      ctx,
      resolveAgent,
      resolveSession,
      isController,
      scheduleMaintenance,
    })

    const ui = createDshUiAdapter({
      ctx,
      output,
      performance,
      onNotify,
      onActivity,
      resolveAgent,
    })

    const env = createDshEnvAdapter({
      ctx,
      config,
      readConfiguredUnitLimit,
      unitLimitId,
      readPolicyFile,
      clock,
      logger,
    })

    const hasAttachments = Boolean(ctx?.get?.('attachments'))
    const sandbox = ctx?.get?.('sandbox')
    const hasUserQuestions = Boolean(ctx?.get?.('userQuestions'))

    const rawHost = {
      id: 'dsh',
      version: dshPackage.version,
      platform: process.platform,
      protocol: DSH_HOST_PROTOCOL,
      capabilities: {
        durableLease: supportsDurableLease(),
        backupAtBoundary: Boolean(storage._storage),
        processIsolation: sandbox?.capabilities?.enforcement === 'full' && sandbox.capabilities.privatePaths === true ? 'full' : 'partial',
        nativeCompaction: true,
        visualEvidence: hasAttachments,
        nativePreplanner: true,
        childSessionRecovery: true,
        userQuestions: hasUserQuestions,
        liveUnitLimit: typeof env.readLiveUnitLimit === 'function',
        streamingOutput: Boolean(output),
      },
      storage,
      llm,
      tools,
      workspace,
      session,
      ui,
      env,
    }

    return bindHost(rawHost)
  } catch (error) {
    if (existingStorage === undefined) {
      try {
        if (storage._storage && typeof storage._storage.close === 'function') storage._storage.close()
        else void Promise.resolve(storage.close?.()).catch(() => {})
      } catch {}
    }
    throw error
  }
}
