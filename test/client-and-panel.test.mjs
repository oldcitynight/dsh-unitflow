// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import vm from 'node:vm'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { z } from 'zod'
import { Context } from '@deepseek-ai/cordis'
import { RemoteError } from '@deepseek-ai/dsh-typert-protocol'
import { PartialArguments } from '../web/partial-arguments.mjs'
import { createRemoteContribution, callStatus, callControl, detectClientRpcMode } from '../web/remote.mjs'
import { graphPresentation, branchLayout } from '../web/view-model.mjs'
import { createClientPlugin } from '../web/graph-client.mjs'
import { installPanel } from '../web/panel.mjs'
import { installHostServices } from '../host/services.mjs'
import { WORKFLOW_CONTRACT } from '../host/registry.mjs'
import { completedIndex, foldPlan, foldStats, structuredLabel, structuredParts } from '../client-enhancements.mjs'
import { createTempWorkspace } from './helpers/mock-sse-server.mjs'

const PACKAGE_ROOT = path.resolve(fileURLToPath(new URL('../', import.meta.url)))

function makeMockReact() {
  const createElement = (type, props, ...children) => ({ type, props: props ?? {}, children })
  return {
    Fragment: Symbol.for('react.fragment'),
    createElement,
    useState: init => [typeof init === 'function' ? init() : init, () => {}],
    useEffect: () => {},
    useMemo: fn => fn(),
    useRef: value => ({ current: value }),
    useId: () => 'uid_1',
  }
}

function makeMockPrimitives() {
  class SettingsFormModel {
    constructor(scope, specs) {
      this.scope = scope
      this.specs = specs
      this.disposed = false
    }
    shell() { return { writable: true, dirty: false } }
    field(key) { return { text: '', invalid: false, overridden: false, key } }
    bind(selector) { return { getSnapshot: () => selector() } }
    actions() { return { edit() {}, save() {}, discard() {}, resetField() {} } }
    dispose() { this.disposed = true }
  }
  return {
    DisclosureRow: props => ({ kind: 'DisclosureRow', props }),
    CodeBlock: props => ({ kind: 'CodeBlock', props }),
    IconSparkleRegular: props => ({ kind: 'IconSparkleRegular', props }),
    SettingsForm: props => ({ kind: 'SettingsForm', props }),
    SettingsFormModel,
    Button: props => ({ kind: 'Button', props }),
    writeClipboard: () => {},
  }
}

function makeMockClientContext({ rpcMode = 'resource', remoteApi = null } = {}) {
  const eventsRegistered = []
  const localesRegistered = []
  const slotsRegistered = []
  const remoteMounts = []
  const provided = new Map()
  const configFormWatches = []

  const runGeneratorOrFn = fn => {
    const out = fn()
    if (out && typeof out[Symbol.iterator] === 'function') {
      return [...out]
    }
    return out
  }

  const ctx = {
    typert: rpcMode === 'resource' ? { resources: new Map([['session', {}]]) } : { lookups: new Map([['session', { wire: 'sessionId' }]]) },
    uiConversation: {
      events: {
        register(def) {
          eventsRegistered.push(def)
          return () => {}
        },
      },
    },
    locale: {
      register(ns, dict) {
        localesRegistered.push({ ns, dict })
        return () => {}
      },
      bind(ns) {
        return key => `${ns}:${key}`
      },
    },
    slots: {
      inject(slotName, fn) {
        return runGeneratorOrFn(fn)
      },
      register(meta, component) {
        slotsRegistered.push({ meta, component })
        return () => {}
      },
    },
    configForms: {
      get(_id) {
        return {
          subscribe: () => () => {},
          getSnapshot: () => ({ value: {}, base: {}, user: {} }),
          mutate: () => Promise.resolve(),
        }
      },
      whileServed(ids, fn) {
        configFormWatches.push(ids)
        return fn()
      },
    },
    remote: {
      async $mount(contribution) {
        remoteMounts.push(contribution)
        return () => {}
      },
      transactionGraphView: remoteApi ?? {
        status: async () => ({ ok: true, value: null }),
        control: async () => ({ ok: true, value: null }),
      },
    },
    provide(key, value) {
      provided.set(key, value)
    },
    get(key) {
      if (key === 'typert') return ctx.typert
      if (key === 'remote.transactionGraphView') return ctx.remote.transactionGraphView
      return provided.get(key)
    },
    effect(fn) {
      const cleanup = fn()
      return typeof cleanup === 'function' ? cleanup : () => {}
    },
    inject(deps, fn) {
      // Simulate Cordis inject when all requested services are available
      return fn(ctx)
    },
  }

  return {
    ctx,
    eventsRegistered,
    localesRegistered,
    slotsRegistered,
    remoteMounts,
    provided,
    configFormWatches,
  }
}

test('Client bundle freshness: scripts/build-client.mjs --check passes byte-for-byte', () => {
  const stdout = execFileSync(process.execPath, [path.join(PACKAGE_ROOT, 'scripts', 'build-client.mjs'), '--check'], {
    cwd: PACKAGE_ROOT,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  assert.equal(typeof stdout, 'string')
  const bundleBytes = fs.readFileSync(path.join(PACKAGE_ROOT, 'client.js'), 'utf8')
  assert.ok(bundleBytes.includes('window.__ModuleLoader__.load({id:"dsh-unitflow"'))
})

test('client.js loads in node:vm browser sandbox with id "dsh-unitflow", standalone PartialArguments, and zero duplicate registrations', async () => {
  const bundleSource = fs.readFileSync(path.join(PACKAGE_ROOT, 'client.js'), 'utf8')
  let loaded = null
  const sandbox = {
    window: {
      __ModuleLoader__: {
        load(entry) {
          loaded = entry
        },
      },
    },
    console,
    AbortController,
    AbortSignal,
    URL,
    Date,
    Math,
    JSON,
    Map,
    Set,
    WeakMap,
    Symbol,
    Promise,
    setTimeout,
    clearTimeout,
  }
  sandbox.globalThis = sandbox

  vm.runInNewContext(bundleSource, sandbox, { filename: 'dsh-unitflow/client.js' })
  assert.ok(loaded, 'window.__ModuleLoader__.load must be invoked')
  assert.equal(loaded.id, 'dsh-unitflow', 'bundle id must be dsh-unitflow, NOT dsh-dynamic-context')
  assert.notEqual(loaded.id, 'dsh-dynamic-context')
  assert.equal(typeof loaded.factory, 'function')

  // Deliberately omit @deepseek-ai/dsh-util-values from require() to prove PartialArguments is standalone!
  const requiredModules = []
  const mockReact = makeMockReact()
  const mockPrimitives = makeMockPrimitives()
  const mockRequire = specifier => {
    requiredModules.push(specifier)
    if (specifier === 'react') return mockReact
    if (specifier === 'zod') return { z }
    if (specifier === '@deepseek-ai/dsh-client-ui-primitives') return mockPrimitives
    throw new Error(`Unexpected external client require: ${specifier}`)
  }

  const plugin = loaded.factory(mockRequire)
  assert.deepEqual([...plugin.inject], ['uiConversation', 'slots'])
  assert.equal(typeof plugin.apply, 'function')
  assert.equal(requiredModules.includes('@deepseek-ai/dsh-util-values'), false, 'must NOT depend on @deepseek-ai/dsh-util-values')

  // Mount plugin onto mock DSH browser context
  const env = makeMockClientContext({ rpcMode: 'resource' })
  await plugin.apply(env.ctx)
  await new Promise(resolve => setImmediate(resolve))

  // 1. Verify chat & trajectory event projections registered once each
  const eventKinds = env.eventsRegistered.map(d => d.kind)
  assert.deepEqual(eventKinds, ['dynamic-context-execution', 'dynamic-context-execution-tool'])
  assert.equal(new Set(eventKinds).size, eventKinds.length, 'zero duplicate event definitions')

  // 2. Verify standalone PartialArguments inside chat.buildViewNode parses partial streaming JSON cleanly!
  const chatDef = env.eventsRegistered[0]
  const partialToolEvent = {
    type: 'plugin:dsh-dynamic-context/execution-display-v1',
    seq: 7,
    data: {
      version: 1,
      workflowId: 'wf_test',
      offset: 0,
      text: '',
      row: {
        id: 'row-uuid-1',
        revision: 1,
        stage: 'EXECUTING',
        taskId: 'node_1',
        taskLabel: 'Build Module',
        sessionId: 'sess_1',
        step: 1,
        kind: 'tool',
        state: 'running',
        title: 'write',
        at: new Date().toISOString(),
        bytes: 0,
      },
      native: {
        callId: 'call_partial_1',
        name: 'write',
        // Deliberately truncated streaming JSON!
        argsRaw: '{"file_path":"src/feature.mjs","content":"line 1\\nline 2',
      },
    },
  }
  const match = chatDef.match(partialToolEvent)
  assert.ok(match)
  const startedState = chatDef.start({}, { event: partialToolEvent })
  const viewNode = chatDef.buildViewNode({
    key: 'k1',
    id: match.id,
    state: startedState,
    start: { location: { kind: 'turn', turn: { turn: 2 } } },
  })
  assert.equal(viewNode.kind, 'tool-call')
  assert.equal(viewNode.data.root.args.text('file_path'), 'src/feature.mjs')
  assert.equal(viewNode.data.root.args.complete('file_path'), true)
  assert.equal(viewNode.data.root.args.text('content'), 'line 1\nline 2')
  assert.equal(viewNode.data.root.args.complete('content'), false)

  // 3. Verify graph panel dock mounted ONCE
  const dockSlots = env.slotsRegistered.filter(s => s.meta.name === 'conversation.input.dock')
  assert.equal(dockSlots.length, 1, 'graph panel dock must register exactly once')
  assert.equal(dockSlots[0].meta.id, 'project-transaction-graph')

  // 4. Verify remote contribution mounted ONCE with unitFlowPanel / transactionGraphView
  assert.equal(env.remoteMounts.length, 1, 'remote.$mount must be called exactly once')
  assert.equal(env.remoteMounts[0].package, 'dsh-unitflow')
  assert.ok(env.remoteMounts[0].descriptors.every(d => d.service === 'unitFlowPanel' && d.namespace === 'transactionGraphView'))

  // 5. Verify execution enhancements (dynamicContextPresentation) provided
  const presentation = env.provided.get('dynamicContextPresentation')
  assert.ok(presentation && typeof presentation.component === 'function')
  const baseComp = () => null
  const wrappedFlow = presentation.component('conversation.chat.flow', { options: {}, component: baseComp })
  assert.notEqual(wrappedFlow, baseComp)

  // 6. Verify settings card registered ONCE for dsh-unitflow
  const settingsSlots = env.slotsRegistered.filter(s => s.meta.name === 'plugins.item')
  assert.equal(settingsSlots.length, 1, 'settings card must register exactly once')
  assert.deepEqual(env.configFormWatches.map(ids => [...ids]), [['dsh-unitflow']])

  // 7. Verify tool display names registered with ZERO duplicate toolview keys or locale namespaces!
  assert.ok(env.provided.get('transactionGraphToolDisplay'))
  const toolViewKeys = env.slotsRegistered
    .filter(s => s.meta.name === 'tool.call.toolview')
    .map(s => s.meta.key)
  assert.ok(toolViewKeys.length > 0)
  assert.equal(new Set(toolViewKeys).size, toolViewKeys.length, 'zero duplicate tool.call.toolview registrations')

  const localeNamespaces = env.localesRegistered.map(l => l.ns)
  assert.equal(new Set(localeNamespaces).size, localeNamespaces.length, 'zero duplicate locale namespace registrations')
  assert.ok(localeNamespaces.includes('projectTransactionGraph'))
  assert.ok(localeNamespaces.includes('transactionGraph.tools'))
  assert.ok(localeNamespaces.includes('dynamicContext.tools'))
})

test('Standalone PartialArguments incremental streaming, escapes, nested objects, and settle()', () => {
  const pa = new PartialArguments()
  pa.append('{"path":"dir\\/file.txt","count":4')
  assert.equal(pa.text('path'), 'dir/file.txt')
  assert.equal(pa.complete('path'), true)
  assert.equal(pa.has('count'), true)
  assert.equal(pa.value('count'), undefined) // scalar still streaming
  pa.append('2,"tags":["a","b"],"note":"hello ')
  assert.equal(pa.refresh(), true)
  assert.equal(pa.value('count'), 42)
  assert.deepEqual(pa.value('tags'), ['a', 'b'])
  assert.equal(pa.text('note'), 'hello ')
  assert.equal(pa.complete('note'), false)
  pa.append('world"}')
  const settled = pa.settle('{"path":"dir\\/file.txt","count":42,"tags":["a","b"],"note":"hello world"}')
  assert.equal(settled.isSealed, true)
  assert.equal(settled.closed(), true)
  assert.equal(settled.text('note'), 'hello world')
  assert.equal(settled.complete('note'), true)
  assert.deepEqual(settled.keys(), ['path', 'count', 'tags', 'note'])
})

for (const rpcMode of ['resource', 'lookup']) {
  test(`web/panel.mjs + web/remote.mjs + web/graph-client.mjs + client-enhancements.mjs end-to-end (${rpcMode} RPC mode)`, async () => {
    const ws = createTempWorkspace(`dsh-panel-${rpcMode}-`)
    const ctx = new Context()
    const typertRegistrations = []
    try {
      const sessionId = `sess_panel_${rpcMode}`
      const workflowId = 'wf_panel_live'
      const session = {
        id: sessionId,
        header: { id: sessionId, cwd: ws.projectRoot },
        snapshotEvents: () => [],
      }
      const agent = { id: sessionId, session }

      ctx.provide('sessions', {
        get: id => (id === sessionId ? session : undefined),
      })
      ctx.provide('agents', {
        get: id => (id === sessionId ? agent : undefined),
        list: () => [agent],
      })
      ctx.provide('workingDirectory', {
        get: () => ws.projectRoot,
      })

      if (rpcMode === 'resource') {
        ctx.provide('typert', {
          resources: new Map([['session', {}]]),
          register(desc) {
            typertRegistrations.push(desc)
            return () => {}
          },
        })
        ctx.provide('sessionController', {
          async resolveAgent(id) {
            if (id === sessionId) return { agent }
            return { error: new RemoteError('session/not-found', 'Unknown session', { sessionId: id }) }
          },
        })
      } else {
        ctx.provide('typert', {
          lookups: new Map([['session', { wire: 'sessionId' }]]),
          register(desc) {
            typertRegistrations.push(desc)
            return () => {}
          },
        })
      }

      const hostService = installHostServices(ctx)
      installPanel(ctx)
      await new Promise(resolve => setImmediate(resolve))

      const panel = ctx.get('unitFlowPanel')
      assert.ok(panel, `unitFlowPanel must be installed in ${rpcMode} mode`)
      assert.equal(panel.rpcMode, rpcMode)
      assert.equal(panel.typertRemote.serviceKey, 'unitFlowPanel')
      assert.equal(panel.typertRemote.namespace, 'transactionGraphView')

      // Verify Typert registration descriptors match the RPC mode
      assert.equal(typertRegistrations.length, 1)
      const reg = typertRegistrations[0]
      assert.equal(reg.package, 'dsh-unitflow')
      assert.equal(reg.invocations.length, 4)
      for (const inv of reg.invocations) {
        assert.equal(inv.service, 'unitFlowPanel')
        assert.equal(inv.namespace, 'transactionGraphView')
        if (rpcMode === 'lookup') {
          assert.equal(inv.parameters[0].source, 'lookup')
          assert.equal(inv.parameters[0].lookup, 'session')
        } else {
          assert.equal(inv.parameters[0].source, 'json')
        }
      }

      // Register a live workflow provider on hostService with pause/resume control state!
      let execState = 'running'
      const controlActions = []
      const plan = {
        id: 'graph_live_1',
        title: 'Live Panel Workflow',
        nodes: [
          { id: 'n_root', key: 'root', kind: 'container', label: 'Root Scope', parent: null },
          { id: 'n_leaf1', key: 'leaf1', kind: 'leaf', label: 'Completed Leaf', parent: 'n_root' },
          { id: 'n_leaf2', key: 'leaf2', kind: 'leaf', label: 'Active Leaf', parent: 'n_root' },
        ],
        edges: [{ from: 'n_leaf1', to: 'n_leaf2', kind: 'prerequisite' }],
      }
      const display = {
        revision: 3,
        graph: { title: plan.title },
        goalReached: false,
        nodes: [
          { id: 'n_root', label: 'Root Scope', kind: 'container', status: 'INCOMPLETE' },
          { id: 'n_leaf1', label: 'Completed Leaf', kind: 'leaf', status: 'COMPLETE' },
          { id: 'n_leaf2', label: 'Active Leaf', kind: 'leaf', status: 'ACTIVE' },
        ],
        active: { nodeId: 'n_leaf2', recoveryRequired: false },
        legalNext: [],
        skipChoices: [],
        pendingButBlocked: [],
      }

      hostService.registerWorkflowProvider({
        contract: WORKFLOW_CONTRACT,
        version: 1,
        kind: 'dynamic-context',
        workflowId,
        projectRoot: ws.projectRoot,
        operations: ['status'],
        authorize: caller => caller === agent,
        read: () => ({ revision: 0, graph: null }),
        execute: async () => ({}),
        readGraphView: () => ({ display, plan }),
        readExecutionView: () => ({
          workflowId,
          state: execState,
          phase: execState === 'paused' ? 'PAUSED' : 'EXECUTING',
          reason: null,
          pauseKind: execState === 'paused' ? 'normal' : null,
          canPause: execState === 'running',
          canResume: execState === 'paused',
          activity: {
            stage: 'EXECUTING',
            kind: 'model',
            sessionId,
            step: 2,
            tool: null,
            taskId: 'n_leaf2',
            taskLabel: 'Active Leaf',
            at: new Date().toISOString(),
          },
        }),
        controlExecution: async action => {
          controlActions.push(action)
          if (action === 'pause') execState = 'paused'
          else if (action === 'resume') execState = 'running'
        },
      })

      // Build Typert-like remote proxy matching DSH wire dispatch for resource vs lookup mode
      const remoteProxy = rpcMode === 'resource'
        ? {
            status: async (req, signal) => ({ ok: true, value: await panel.status(req, signal) }),
            control: async (req, signal) => ({ ok: true, value: await panel.control(req, signal) }),
          }
        : {
            status: async (sid, signal) => ({
              ok: true,
              value: await panel.status(sid === sessionId ? session : { id: sid }, signal),
            }),
            control: async (sid, req, signal) => ({
              ok: true,
              value: await panel.control(sid === sessionId ? session : { id: sid }, req, signal),
            }),
          }

      const contribution = createRemoteContribution(z, rpcMode)
      const statusSchema = contribution.descriptors[0].result.create()
      const controlSchema = contribution.descriptors[1].result.create()

      // 1. Live status fetch through callStatus()
      const signal = new AbortController().signal
      const statusRes = await callStatus(remoteProxy, sessionId, signal, rpcMode)
      assert.equal(statusRes.ok, true)
      const parsedStatus = statusSchema.parse(statusRes.value)
      assert.equal(parsedStatus.status, 'ready')
      assert.equal(parsedStatus.graph.title, 'Live Panel Workflow')
      assert.equal(parsedStatus.execution.state, 'running')
      assert.equal(parsedStatus.execution.canPause, true)
      assert.equal(parsedStatus.execution.canResume, false)

      // 2. Live pause control call through callControl()
      const pauseRes = await callControl(remoteProxy, { sessionId, workflowId, action: 'pause' }, signal, rpcMode)
      assert.equal(pauseRes.ok, true)
      const parsedPaused = controlSchema.parse(pauseRes.value)
      assert.equal(parsedPaused.execution.state, 'paused')
      assert.equal(parsedPaused.execution.pauseKind, 'normal')
      assert.equal(parsedPaused.execution.canPause, false)
      assert.equal(parsedPaused.execution.canResume, true)

      // 3. Live resume control call through callControl()
      const resumeRes = await callControl(remoteProxy, { sessionId, workflowId, action: 'resume' }, signal, rpcMode)
      assert.equal(resumeRes.ok, true)
      const parsedResumed = controlSchema.parse(resumeRes.value)
      assert.equal(parsedResumed.execution.state, 'running')
      assert.deepEqual(controlActions, ['pause', 'resume'])

      // 4. Lookup mode rejects mismatched sessionId cleanly
      if (rpcMode === 'lookup') {
        await assert.rejects(
          () => panel.control(session, { sessionId: 'other_session', workflowId, action: 'pause' }, signal),
          err => err instanceof RemoteError && err.code === 'session/not-found',
        )
      }

      // 5. Verify client-enhancements.mjs completedIndex + foldPlan + structuredLabel/Parts on live status
      const idx = completedIndex(parsedStatus, sessionId, null)
      assert.ok(idx)
      assert.equal(idx.leaves.get('n_leaf1'), 'Completed Leaf')
      assert.equal(idx.leaves.has('n_leaf2'), false, 'active leaf must NOT be folded as completed')
      const foldNodes = new Map([
        ['e1', { data: { dynamicContextFold: { workflowId, taskId: 'n_leaf1', taskLabel: 'Completed Leaf', sessionId, step: 1, stage: 'EXECUTING', kind: 'message', state: 'complete' } } }],
        ['e2', { data: { dynamicContextFold: { workflowId, taskId: 'n_leaf2', taskLabel: 'Active Leaf', sessionId, step: 1, stage: 'EXECUTING', kind: 'message', state: 'running' } } }],
      ])
      const parts = foldPlan([{ kind: 'node', key: 'e1' }, { kind: 'node', key: 'e2' }], foldNodes, idx)
      const stats = foldStats(parts)
      assert.equal(stats.leafSections, 1)
      assert.equal(structuredLabel('{"verdict":"ACCEPT"}'), '验收或复查结果 · JSON')
      assert.equal(structuredParts('note\n```json\n{"outcome":"PASS"}\n```').length, 2)

      // 6. Verify web/graph-client.mjs mounts cleanly with detectClientRpcMode(ctx) === rpcMode
      const clientEnv = makeMockClientContext({ rpcMode, remoteApi: remoteProxy })
      assert.equal(detectClientRpcMode(clientEnv.ctx), rpcMode)
      const graphClient = createClientPlugin(
        makeMockReact(),
        z,
        createRemoteContribution,
        graphPresentation,
        branchLayout,
        makeMockPrimitives(),
      )
      await graphClient.apply(clientEnv.ctx)
      assert.equal(clientEnv.remoteMounts.length, 1)
      if (rpcMode === 'lookup') {
        assert.equal(clientEnv.remoteMounts[0].descriptors[0].parameters[0].source, 'lookup')
      } else {
        assert.equal(clientEnv.remoteMounts[0].descriptors[0].parameters[0].source, 'json')
      }
    } finally {
      await ctx.fiber.dispose()
      ws.cleanup()
    }
  })
}

test('Client module boundary purity: zero node:* built-in imports in any client source module listed by build-client.mjs', () => {
  const buildSrc = fs.readFileSync(path.join(PACKAGE_ROOT, 'scripts', 'build-client.mjs'), 'utf8')
  const match = buildSrc.match(/const moduleFiles = \[([\s\S]*?)\]/)
  assert.ok(match, 'build-client.mjs must declare moduleFiles array')
  const files = [...match[1].matchAll(/['"]([^'"]+)['"]/g)].map(m => m[1])
  assert.ok(files.length >= 10, `expected >= 10 client modules, found ${files.length}`)

  const violations = []
  const nodeImportPattern = /(?:import\s+[\s\S]*?\s+from\s+|import\s*\(\s*|require\s*\(\s*)['"](node:[^'"]+|fs|path|os|crypto|sqlite|http|https|child_process|worker_threads|vm|url|stream|buffer)['"]/g
  for (const rel of files) {
    const abs = path.resolve(PACKAGE_ROOT, rel)
    assert.equal(fs.existsSync(abs), true, `client module must exist: ${rel}`)
    const src = fs.readFileSync(abs, 'utf8')
    for (const hit of src.matchAll(nodeImportPattern)) {
      violations.push({ file: rel, specifier: hit[1] })
    }
  }
  assert.deepEqual(violations, [], `Client modules must never import Node built-ins: ${JSON.stringify(violations)}`)
})
