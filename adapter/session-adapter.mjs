// SPDX-License-Identifier: GPL-3.0-only
/**
 * DSH Host Protocol v1 SessionPort, UiPort, and EnvPort implementations.
 */
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { canonical, digest } from 'unitflow-core/graph'
import { workflowScript } from 'unitflow-core/node-script-loader'
import { fail } from 'unitflow-core/engine/core.mjs'
import { durableConfigHash } from 'unitflow-core/engine/runtime/engine.mjs'
import { hostExecutionConfig } from 'unitflow-core/engine/policies/role-configuration.mjs'
import { priorScriptVariants } from 'unitflow-core/engine/workflow/script-recovery.mjs'
import { installedGraphRelease } from 'unitflow-core/compatibility'
import { revisionAuthority } from '../revision-host.mjs'
import { matchesHistoricalAuthority } from '../authority.mjs'
import {
  normalizeLegacyStepOrder,
  repairPrematureNativeClose,
} from '../native-recovery.mjs'
import { profileUnitLimitReader } from '../unit-limits.mjs'
import {
  appendPluginRecordCompat,
  enumerateControllerAgents,
} from '../compat/dsh-shims.mjs'

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const dshPackage = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'package.json'), 'utf8'))

let cachedRecoveryBuilds = null
function knownRecoveryBuilds() {
  if (!cachedRecoveryBuilds) {
    const file = path.join(PACKAGE_ROOT, 'recovery-compatibility.json')
    cachedRecoveryBuilds = JSON.parse(fs.readFileSync(file, 'utf8'))
  }
  return cachedRecoveryBuilds
}

const sha256Text = text => createHash('sha256').update(text).digest('hex')

function meterIdentity(meter) {
  if (!meter) return null
  if (typeof meter.measure === 'function') {
    return {
      version: meter.version,
      implementation: sha256Text(Function.prototype.toString.call(meter.measure)),
      observer: meter.observe ? sha256Text(Function.prototype.toString.call(meter.observe)) : null,
      ...(meter.configurationFingerprint === undefined ? {} : { configurationFingerprint: meter.configurationFingerprint }),
    }
  }
  if (typeof meter.measureInput === 'function' || typeof meter.fingerprint === 'function') {
    const fp = meter.fingerprint?.() ?? null
    return fp ? { fingerprint: fp } : null
  }
  return null
}

function hashExecutionConfig(config, meter, implementation) {
  const { workflowLimits: { maxUnits, maxDepth, ...materialLimits } = {}, ...rest } = config
  const executionConfig = { ...rest, workflowLimits: materialLimits }
  return digest({
    config: JSON.parse(JSON.stringify(executionConfig)),
    meter: meterIdentity(meter),
    code: implementation ?? installedGraphRelease().pluginVersions,
  })
}

function withPolicyFileReader(config) {
  if (!config?.rolePolicyFile) return config
  return {
    ...config,
    readFile: file => fs.readFileSync(file, 'utf8'),
    readPolicyFile: file => fs.readFileSync(file, 'utf8'),
  }
}

function matchesLegacyConfig(saved, config, meter, implementation) {
  const prepared = withPolicyFileReader(config)
  return (
    (!Array.isArray(implementation) && hashExecutionConfig(hostExecutionConfig(prepared, true), meter, implementation) === saved)
    || priorScriptVariants(config).some(prior => durableConfigHash(withPolicyFileReader(prior), meter, implementation, true) === saved)
  )
}

function defaultSleep(ms, signal) {
  signal?.throwIfAborted()
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer)
      reject(signal.reason)
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

export function createDshSessionAdapter({
  ctx,
  resolveAgent,
  resolveSession,
  isController: isControllerOverride,
  scheduleMaintenance: scheduleMaintenanceOverride,
} = {}) {
  function getAgent(sessionId) {
    if (!sessionId) return null
    if (typeof sessionId === 'object') return sessionId
    if (typeof resolveAgent === 'function') {
      const found = resolveAgent(sessionId)
      if (found) return found
    }
    const agents = ctx?.get?.('agents') ?? ctx?.agents
    if (!agents) return null
    const direct = agents.get?.(sessionId)
    if (direct) return direct
    if (typeof agents.list === 'function') {
      return agents.list().find(a => a?.session?.id === sessionId || a?.id === sessionId) ?? null
    }
    return null
  }

  function getSession(sessionId) {
    if (!sessionId) return null
    if (typeof sessionId === 'object' && typeof sessionId.snapshotEvents === 'function') return sessionId
    if (typeof resolveSession === 'function') {
      const found = resolveSession(sessionId)
      if (found) return found
    }
    const agent = getAgent(sessionId)
    if (agent?.session) return agent.session
    const sessions = ctx?.get?.('sessions') ?? ctx?.sessions
    return sessions?.get?.(sessionId) ?? null
  }

  return {
    history(sessionId, commandId) {
      const session = getSession(sessionId)
      if (!session) return []
      const events = session.snapshotEvents?.() ?? []
      if (!commandId) return events
      const idx = events.findIndex(ev => ev.type === 'command/run' && ev.data?.commandId === commandId)
      return idx >= 0 ? events.slice(0, idx + 1) : events
    },

    userMessages(sessionId) {
      const session = getSession(sessionId)
      if (!session) return []
      const derived = session.deriveMessages?.() ?? []
      const out = []
      for (const msg of derived) {
        if (msg?.role !== 'user' || msg?.source?.kind !== 'user') continue
        const text = typeof msg.content === 'string'
          ? msg.content
          : Array.isArray(msg.content)
            ? msg.content.filter(b => b?.type === 'text').map(b => b.text).join('\n')
            : ''
        out.push({ id: msg.id ?? digest(msg), text, raw: msg })
      }
      return out
    },

    commandArgs(sessionId, commandId) {
      const session = getSession(sessionId)
      if (!session || !commandId) return null
      const events = session.snapshotEvents?.() ?? []
      const match = events.findLast(ev => ev.type === 'command/run' && ev.data?.commandId === commandId)
      if (!match) return null
      return typeof match.data?.args === 'string' ? match.data.args : null
    },

    appendRecord(sessionId, recordType, data) {
      const session = getSession(sessionId)
      if (!session) fail('SESSION_NOT_FOUND', { sessionId })
      appendPluginRecordCompat(session, recordType, data)
    },

    listRecords(sessionId, recordType) {
      const session = getSession(sessionId)
      if (!session) return []
      const events = session.snapshotEvents?.() ?? []
      return events
        .filter(ev => ev.type === recordType && ev.ignorable !== false)
        .map(ev => ({ seq: ev.seq, data: ev.data }))
    },

    async flush(sessionId) {
      const session = getSession(sessionId)
      if (!session) return false
      const sessions = ctx?.get?.('sessions') ?? ctx?.sessions
      if (typeof sessions?.flush === 'function') {
        const result = await sessions.flush(session)
        return result !== false
      }
      const persistence = ctx?.get?.('sessionPersistence')
      if (persistence && typeof persistence.flush === 'function') {
        const result = await persistence.flush(session.id ?? sessionId)
        return result !== false
      }
      if (typeof session.flush === 'function') {
        const result = await session.flush()
        return result !== false
      }
      return true
    },

    authority(sessionId) {
      const agent = getAgent(sessionId)
      return revisionAuthority(ctx, agent)
    },

    authorityHash(sessionId) {
      const agent = getAgent(sessionId)
      return digest(revisionAuthority(ctx, agent))
    },

    matchesHistoricalAuthority(sessionId, expected, current, hashFn = digest) {
      const session = getSession(sessionId)
      if (!session) return false
      return matchesHistoricalAuthority(session, expected, current, hashFn)
    },

    isController(sessionId) {
      const agent = getAgent(sessionId)
      if (!agent) return false
      if (typeof isControllerOverride === 'function') {
        return Boolean(isControllerOverride(agent))
      }
      return enumerateControllerAgents(ctx).some(c => c === agent || c.id === agent.id || c.session?.id === agent.session?.id)
    },

    isPlanOnly(sessionId) {
      const agent = getAgent(sessionId)
      if (!agent) return false
      const native = ctx?.get?.('planMode')?.get?.(agent)
      if (native) return Boolean(native.pending ?? native.active)
      const projected = ctx?.get?.('sessionProjections')?.stateOf?.(agent.session, 'plan')
      if (projected) return projected.active === true
      return Boolean(
        ctx?.get?.('runtimeQuality')?.planActive?.(agent)
        ?? ctx?.get?.('agentPresets')?.serviceFor?.(agent, 'planMode')?.loggedActive?.(agent.session)
        ?? agent.ctx?.get?.('planMode')?.loggedActive?.(agent.session),
      )
    },

    async scheduleMaintenance(sessionId, fn) {
      const agent = getAgent(sessionId)
      if (typeof scheduleMaintenanceOverride === 'function') {
        return scheduleMaintenanceOverride(agent ?? sessionId, fn)
      }
      if (typeof agent?.runMaintenance === 'function') {
        return agent.runMaintenance(fn)
      }
      if (typeof agent?.scheduleMaintenance === 'function') {
        return agent.scheduleMaintenance(fn)
      }
      const controller = new AbortController()
      return fn(controller.signal)
    },

    cancelActive(sessionId, reason = 'cancelled') {
      const agent = getAgent(sessionId)
      agent?.cancel?.({ kind: 'user', reason }, { keepInbox: true })
    },

    async recoverChildSession(childSessionId, savedRuntime = {}, signal) {
      signal?.throwIfAborted()
      if (savedRuntime?.kind === 'preplanning') {
        const agents = ctx?.get?.('agents') ?? ctx?.agents
        if (agents?.get?.(childSessionId)) {
          return { live: true, header: null, events: [] }
        }
        const persistence = ctx?.get?.('sessionPersistence')
        const sessions = ctx?.get?.('sessions') ?? ctx?.sessions
        const liveSession = sessions?.get?.(childSessionId)
        if (liveSession) {
          return {
            live: false,
            header: liveSession.header ?? null,
            events: liveSession.snapshotEvents?.() ?? [],
          }
        }
        if (persistence && typeof persistence.open === 'function') {
          const stored = await persistence.open(childSessionId, 'read', { signal })
          try {
            const { events } = await stored.read(0, undefined, { signal })
            return {
              live: false,
              header: stored.header ?? null,
              events: events ?? [],
            }
          } finally {
            await stored.close?.()
          }
        }
        if (persistence && typeof persistence.load === 'function') {
          const loaded = await persistence.load(childSessionId, { signal })
          if (!loaded) return null
          return {
            live: false,
            header: loaded.header ?? null,
            events: typeof loaded.snapshotEvents === 'function' ? loaded.snapshotEvents() : (loaded.events ?? []),
          }
        }
        return null
      }

      // Direct child runtime recovery: inspect persisted native session and repair
      // only the proven legacy step-order or premature-close defects.
      const agents = ctx?.get?.('agents') ?? ctx?.agents
      if (agents?.get?.(childSessionId)) {
        fail('DIRECT_RECOVERY_WORKER_STILL_LIVE')
      }
      const { executionEvents, ...cleanRuntime } = savedRuntime
      const runtime = structuredClone(cleanRuntime)
      let legacyNativeOrder = null
      let legacyNativeClose = null
      const persistence = ctx?.get?.('sessionPersistence')
      if (runtime.native) {
        if (persistence && typeof persistence.open === 'function') {
          let handle
          try {
            handle = await persistence.open(childSessionId, 'read')
            const result = await handle.read(0)
            runtime.native = {
              header: handle.header,
              events: result.events,
              inheritedEventCount: handle.inheritedEventCount,
            }
          } catch (error) {
            if (error?.name === 'SessionPersistenceCorruptionError') {
              if (error.message.includes('system/message does not match an open turn and step')) {
                runtime.native.events = executionEvents ? structuredClone(executionEvents) : runtime.native.events
                legacyNativeOrder = true
              } else if (error.message.includes('step/end leaves unresolved tool call')) {
                const pinned = runtime.native
                if (!executionEvents || pinned.header?.id !== childSessionId
                    || digest(executionEvents.slice(0, pinned.events.length)) !== digest(pinned.events)) {
                  throw error
                }
                const repaired = repairPrematureNativeClose({ ...pinned, events: executionEvents })
                runtime.native = repaired.native
                legacyNativeClose = { originalChecksum: repaired.originalChecksum, recovered: repaired.recovered }
              } else {
                throw error
              }
            } else if (error?.code === 'ENOENT' || error?.code === 'SESSION_NOT_FOUND' || error?.name === 'SessionNotFoundError') {
              if (Array.isArray(executionEvents)) {
                runtime.native.events = structuredClone(executionEvents)
              }
            } else {
              throw error
            }
          } finally {
            await handle?.close?.()
          }
        } else if (Array.isArray(executionEvents)) {
          runtime.native.events = structuredClone(executionEvents)
        }
        if (Array.isArray(runtime.native.events)) {
          const normalized = normalizeLegacyStepOrder(runtime.native.events)
          if (digest(normalized) !== digest(runtime.native.events)) {
            runtime.native.events = normalized
            legacyNativeOrder ??= true
          }
        }
      }
      return {
        runtime,
        ...(legacyNativeOrder ? { legacyNativeOrder } : {}),
        ...(legacyNativeClose ? { legacyNativeClose } : {}),
      }
    },

    async askUser(sessionId, prompt, signal) {
      const userQuestions = ctx?.get?.('userQuestions')
      if (!userQuestions || typeof userQuestions.ask !== 'function') {
        fail('HOST_USER_QUESTIONS_UNAVAILABLE')
      }
      const agent = getAgent(sessionId)
      if (prompt && typeof prompt === 'object' && Array.isArray(prompt.options) && !Array.isArray(prompt.questions)) {
        const id = prompt.id ?? 'unitflow-question'
        const answer = await userQuestions.ask({
          agent: agent ?? sessionId,
          signal,
          questions: [{
            id,
            header: prompt.header ?? '任务执行方式',
            question: prompt.question,
            options: prompt.options.map(({ label, description }) => ({ label, description })),
            multiSelect: false,
          }],
        })
        signal?.throwIfAborted()
        const row = answer?.answers?.find(item => item.id === id)
        if (!row || row.selected?.length !== 1 || row.custom?.trim()) return null
        return prompt.options.find(option => option.label === row.selected[0])?.mode ?? row.selected[0] ?? null
      }
      return userQuestions.ask(agent ?? sessionId, prompt, { signal })
    },
  }
}

export function createDshUiAdapter({
  ctx,
  output = null,
  performance = null,
  onNotify = null,
  onActivity = null,
  resolveAgent,
} = {}) {
  return {
    notify(event) {
      if (typeof onNotify === 'function') {
        queueMicrotask(() => {
          try { onNotify(event) } catch {}
        })
      }
      if (typeof ctx?.emit === 'function') {
        queueMicrotask(() => {
          try { ctx.emit('unitflow/notify', event) } catch {}
        })
      }
    },

    async publishText(sessionId, text, meta = {}) {
      if (output && typeof output.publishText === 'function') {
        const sid = typeof sessionId === 'string'
          ? sessionId
          : (sessionId?.session?.id ?? sessionId?.id ?? null)
        const displayMeta = {
          stage: meta?.stage ?? 'unitflow',
          step: meta?.step ?? 0,
          ...(meta?.taskId ? { taskId: meta.taskId } : {}),
          ...(sid ? { sessionId: sid } : {}),
        }
        await output.publishText(
          displayMeta,
          meta?.title ?? '完整任务报告',
          String(text ?? ''),
          meta?.key,
        )
        return
      }
      const agent = resolveAgent?.(sessionId) ?? ctx?.get?.('agents')?.get?.(sessionId)
      if (typeof agent?.send === 'function') {
        await agent.send(text)
      }
    },

    recordActivity(activity) {
      onActivity?.(activity)
      output?.activity?.(activity)
    },

    streamOutput: output ?? null,
    performance: performance ?? null,
  }
}

export function createDshEnvAdapter({
  ctx,
  config,
  readConfiguredUnitLimit = null,
  unitLimitId = null,
  readPolicyFile = null,
  clock = null,
  logger = null,
} = {}) {
  const cordisLogger = logger ?? (typeof ctx?.logger === 'function' ? ctx.logger('dsh-unitflow') : ctx?.logger)
  const resolvedLimitReader = typeof readConfiguredUnitLimit === 'function'
    ? readConfiguredUnitLimit
    : (ctx && (unitLimitId ?? config?.workflowId)
      ? profileUnitLimitReader(ctx, unitLimitId ?? config?.workflowId)
      : null)

  return {
    installedRelease() {
      const base = installedGraphRelease()
      return {
        workflowCompatibilityEpoch: base.workflowCompatibilityEpoch ?? 1,
        pluginVersions: {
          ...base.pluginVersions,
          'dsh-unitflow': dshPackage.version,
        },
      }
    },

    legacyFallbackVersions() {
      return knownRecoveryBuilds().versionTransition?.pluginVersions
    },

    matchLegacyCheckpoint(savedHash, checkpointConfig, meter, versions, recover) {
      const { versionTransition, previousCode, permissionInheritanceCode } = knownRecoveryBuilds()
      if (canonical(versionTransition.pluginVersions) !== canonical(versions)) return undefined
      if (matchesLegacyConfig(savedHash, checkpointConfig, meter, versionTransition.previousCode)) {
        return { inputsAndPolicyUnchanged: true }
      }
      if (!recover) return undefined
      for (const code of previousCode) {
        if (matchesLegacyConfig(savedHash, checkpointConfig, meter, code)) {
          return { inputsAndPolicyUnchanged: true }
        }
        if (
          !permissionInheritanceCode?.includes(new Map(code).get('index.mjs'))
          || checkpointConfig.direct?.runtime?.sandboxMode !== 'auto'
          || checkpointConfig.direct.runtime.approvalPolicy !== 'auto'
        ) {
          continue
        }
        const prior = structuredClone(checkpointConfig)
        prior.direct.runtime.sandboxMode = 'workspace-write'
        prior.direct.runtime.approvalPolicy = 'ask'
        if (matchesLegacyConfig(savedHash, prior, meter, code)) {
          return {
            inputsAndPolicyUnchanged: false,
            otherConfigurationUnchanged: true,
            permissionMigration: {
              from: { sandboxMode: 'workspace-write', approvalPolicy: 'ask' },
              to: { sandboxMode: 'auto', approvalPolicy: 'auto' },
            },
          }
        }
      }
      return undefined
    },

    ...(resolvedLimitReader
      ? {
          async readLiveUnitLimit() {
            return resolvedLimitReader()
          },
        }
      : {}),

    async loadScript(specOrFile, expected, recovery, signal) {
      if (typeof specOrFile === 'string') {
        return workflowScript(specOrFile, expected, recovery, signal)
      }
      if (specOrFile && typeof specOrFile === 'object') {
        return workflowScript(
          specOrFile.file,
          specOrFile.expected ?? expected,
          specOrFile.recovery ?? recovery,
          specOrFile.signal ?? signal,
        )
      }
      return workflowScript(specOrFile, expected, recovery, signal)
    },

    async readScriptArchive(archiveRef, signal) {
      signal?.throwIfAborted()
      const buf = await fs.promises.readFile(archiveRef, { signal })
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
    },

    readPolicyFile(filePath) {
      if (typeof readPolicyFile === 'function') return readPolicyFile(filePath)
      return fs.readFileSync(filePath, 'utf8')
    },

    clock: {
      now: typeof clock?.now === 'function' ? () => clock.now() : () => Date.now(),
      sleep: typeof clock?.sleep === 'function' ? (ms, signal) => clock.sleep(ms, signal) : defaultSleep,
    },

    logger: {
      info: msg => cordisLogger?.info?.(msg),
      warn: msg => cordisLogger?.warn?.(msg),
      error: msg => cordisLogger?.error?.(msg),
    },
  }
}
