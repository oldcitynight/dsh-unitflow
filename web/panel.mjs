// SPDX-License-Identifier: GPL-3.0-only
import { z } from 'zod'
import { Remote, RemoteError, TypertRemoteService } from '@deepseek-ai/dsh-typert-protocol'
import { formatGraphView } from 'unitflow-core'
import { enumerateControllerAgents, typertRpcMode } from '../compat/dsh-shims.mjs'
import { createRemoteContribution } from './remote.mjs'

let resourceInitializers = null
let lookupInitializers = null

function getResourceInitializers() {
  if (resourceInitializers) return resourceInitializers
  const list = []
  for (const methodName of ['status', 'control', 'output', 'outputBody']) {
    Remote({
      resources: {
        session: params => {
          if (typeof params?.sessionId !== 'string' || !params.sessionId) {
            throw new RemoteError('session/not-found', 'Session identifier required')
          }
          return params.sessionId
        },
      },
    })(undefined, {
      kind: 'method',
      name: methodName,
      addInitializer: callback => { list.push(callback) },
    })
  }
  resourceInitializers = list
  return list
}

function getLookupInitializers() {
  if (lookupInitializers) return lookupInitializers
  const list = []
  for (const methodName of ['status', 'control', 'output', 'outputBody']) {
    Remote(methodName)(undefined, {
      kind: 'method',
      name: methodName,
      addInitializer: callback => { list.push(callback) },
    })
  }
  lookupInitializers = list
  return list
}

function isLookupSessionArg(value) {
  return Boolean(value && typeof value === 'object' && typeof value.id === 'string' && !('sessionId' in value))
}

class UnitFlowPanelBase extends TypertRemoteService {
  constructor(ctx, mode, initializers) {
    super(ctx, 'unitFlowPanel', { namespace: 'transactionGraphView' })
    this.hostService = ctx.get('unitFlowHost')
    this.workflows = this.hostService.workflows
    this.rpcMode = mode
    for (const bind of initializers) bind.call(this)
    if (mode === 'lookup' && ctx.typert.lookups?.get?.('session')?.wire !== 'sessionId') {
      throw new Error('UnitFlow panel requires the native Session RPC lookup')
    }
    const contribution = createRemoteContribution(z, mode)
    ctx.effect(() => ctx.typert.register({
      package: contribution.package,
      face: 'host',
      schemas: [],
      model: { services: [], events: [], objects: [] },
      invocations: contribution.descriptors,
    }))
  }

  async resolveControllerAgent(sessionOrId) {
    if (isLookupSessionArg(sessionOrId)) {
      const session = sessionOrId
      const sessions = this.ctx.get?.('sessions') ?? this.ctx.sessions
      if (!sessions || sessions.get?.(session.id) !== session || !this.hostService.inProject(session)) {
        throw new RemoteError('session/not-found', 'Session unavailable', { sessionId: session.id })
      }
      const agent = enumerateControllerAgents(this.ctx).find(a => a.session === session || a.id === session.id)
        ?? this.ctx.get('agents')?.get?.(session.id)
      if (!agent || agent.session !== session) {
        throw new RemoteError('session/not-found', 'Live session controller unavailable', { sessionId: session.id })
      }
      return { sessionId: session.id, agent }
    }
    const sessionId = typeof sessionOrId === 'string' ? sessionOrId : sessionOrId?.sessionId
    if (typeof sessionId !== 'string' || !sessionId) {
      throw new RemoteError('session/not-found', 'Session identifier required')
    }
    const controller = this.ctx.get('sessionController')
    if (controller) {
      const result = await controller.resolveAgent(sessionId)
      if (result.error) throw result.error
      return { sessionId, agent: result.agent }
    }
    const agent = enumerateControllerAgents(this.ctx).find(a => a.id === sessionId || a.session?.id === sessionId)
    if (!agent) throw new RemoteError('session/not-found', 'Session controller unavailable', { sessionId })
    return { sessionId, agent }
  }

  async status(first, second) {
    const lookup = this.rpcMode === 'lookup' || isLookupSessionArg(first)
    const signal = second
    signal?.throwIfAborted()
    if (!lookup && (typeof first?.sessionId !== 'string' || !first.sessionId)) {
      throw new RemoteError('session/not-found', 'Session identifier required')
    }
    const { sessionId, agent } = await this.resolveControllerAgent(lookup ? first : first.sessionId)
    signal?.throwIfAborted()
    const readScope = new Map()
    const execution = this.workflows.executionView(agent, readScope)
    const snapshot = { sessionId, status: 'empty', graph: null, ...(execution ? { execution } : {}) }
    try {
      const source = this.workflows.graphView(agent, readScope)
      return source ? { ...snapshot, status: 'ready', graph: formatGraphView(source.display, source.plan) } : snapshot
    } catch {
      return { ...snapshot, status: 'unavailable' }
    }
  }

  async output(first, second, third) {
    const lookup = this.rpcMode === 'lookup' || isLookupSessionArg(first)
    const request = lookup ? second : first
    const signal = lookup ? third : second
    signal?.throwIfAborted()
    if (!lookup && (typeof request?.sessionId !== 'string' || !request.sessionId)) {
      throw new RemoteError('session/not-found', 'Session identifier required')
    }
    const { sessionId, agent } = await this.resolveControllerAgent(lookup ? first : request.sessionId)
    if (lookup && request?.sessionId !== sessionId) {
      throw new RemoteError('session/not-found', 'Session request mismatch', { sessionId })
    }
    return {
      sessionId,
      workflowId: request.workflowId,
      ...await this.workflows.executionOutput(agent, request, signal),
    }
  }

  async outputBody(first, second, third) {
    return this.output(first, second, third)
  }

  async control(first, second, third) {
    const lookup = this.rpcMode === 'lookup' || isLookupSessionArg(first)
    const request = lookup ? second : first
    const signal = lookup ? third : second
    signal?.throwIfAborted()
    if (!lookup && (typeof request?.sessionId !== 'string' || !request.sessionId)) {
      throw new RemoteError('session/not-found', 'Session identifier required')
    }
    const { sessionId, agent } = await this.resolveControllerAgent(lookup ? first : request.sessionId)
    if (lookup && request?.sessionId !== sessionId) {
      throw new RemoteError('session/not-found', 'Session request mismatch', { sessionId })
    }
    await this.workflows.controlExecution(agent, request, signal)
    return this.status(lookup ? first : { sessionId }, signal)
  }
}

class UnitFlowPanelResource extends UnitFlowPanelBase {
  constructor(ctx) {
    super(ctx, 'resource', getResourceInitializers())
  }
}

class UnitFlowPanelLookup extends UnitFlowPanelBase {
  constructor(ctx) {
    super(ctx, 'lookup', getLookupInitializers())
  }
}

export function installPanel(ctx) {
  ctx.inject(['typert', 'unitFlowHost'], scoped => {
    const mode = typertRpcMode(scoped)
    if (mode === 'resource') {
      scoped.inject(['sessionController'], remoteCtx => { remoteCtx.plugin(UnitFlowPanelResource) })
    } else {
      scoped.inject(['sessions'], remoteCtx => { remoteCtx.plugin(UnitFlowPanelLookup) })
    }
  })
}
