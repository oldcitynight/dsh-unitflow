// SPDX-License-Identifier: GPL-3.0-only
import os from 'node:os'
import fs from 'node:fs'
import path from 'node:path'
import { randomBytes, randomUUID } from 'node:crypto'
import { AsyncLocalStorage } from 'node:async_hooks'
import { openNoFollow, pathContains as inside, withinWorkspace } from './platform/fs.mjs'
import { credentialFiles as discoverFiles } from './platform/credentials.mjs'
import { terminalEnvironment } from './platform/terminal.mjs'
import { resolveSandbox } from './platform/sandbox.mjs'
import { cleanupStagedPayloadFile, retainPendingStagedPayloadCleanup, stageWindowsCancelSignal } from './platform/native/windows.mjs'
import { symbols } from '@deepseek-ai/cordis'
import { resolveDshHome } from '@deepseek-ai/dsh-home-paths'
import { fail } from 'unitflow-core/engine/core.mjs'

const WINDOWS_GRACEFUL_CANCEL_MS = 10_000

function wrapSubprocessHandle(handle, onTerminate) {
  // Delegate through a fresh extensible shell target so frozen/sealed handles
  // (non-configurable, non-writable own properties such as `terminate` or bound
  // methods) never trip Proxy [[Get]] invariants, while forwarding getters,
  // prototype checks, and `this`-bound methods (including ES private fields)
  // directly to `handle`.
  const boundMethods = new Map()
  return new Proxy(Object.create(null), {
    get(_shell, prop) {
      if (prop === 'terminate') return onTerminate
      const value = Reflect.get(handle, prop, handle)
      if (typeof value !== 'function') return value
      let bound = boundMethods.get(prop)
      if (!bound || bound.raw !== value) {
        bound = { raw: value, fn: value.bind(handle) }
        boundMethods.set(prop, bound)
      }
      return bound.fn
    },
    set(_shell, prop, value) {
      return Reflect.set(handle, prop, value, handle)
    },
    has(_shell, prop) {
      return Reflect.has(handle, prop)
    },
    ownKeys() {
      return Reflect.ownKeys(handle)
    },
    getOwnPropertyDescriptor(_shell, prop) {
      if (prop === 'terminate') {
        return { value: onTerminate, writable: false, enumerable: true, configurable: true }
      }
      const desc = Reflect.getOwnPropertyDescriptor(handle, prop)
      if (!desc) return undefined
      return { ...desc, configurable: true }
    },
    getPrototypeOf() {
      return Reflect.getPrototypeOf(handle)
    },
  })
}

const active = new AsyncLocalStorage(), installations = new WeakMap()
const original = value => value?.[symbols.original] ?? value
const signature = stat => ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'].map(k => String(stat[k])).join(':')
function canonicalLocation(value, exists = fs.existsSync) {
  let current = path.resolve(value)
  const missing = []
  while (!exists(current)) {
    const parent = path.dirname(current)
    if (parent === current) fail('DIRECT_PRIVATE_PATH_INVALID_TARGET')
    missing.unshift(path.basename(current)); current = parent
  }
  return path.join(fs.realpathSync(current), ...missing)
}

export function workflowProtectedRoots(config, workspace, privateReadRoots = []) {
  const project = fs.realpathSync(config.projectRoot)
  const storage = config.storageRoot && canonicalLocation(config.storageRoot)
  const witness = path.join(storage ?? project, '.dsh', 'workflow-witnesses-v1')
  return [...new Set([config.directory,
    ...(storage && storage !== project && storage !== workspace ? [storage] : []),
    witness, ...privateReadRoots].filter(Boolean).map(root => canonicalLocation(root)))]
}

export function workflowCredentialFiles(config, credentials) {
  const homes = [resolveDshHome(), config.direct?.runtime?.instructionHomes?.dshHome].filter(Boolean)
  const hostFile = original(credentials)?.spec?.filename
  const configured = new Set([hostFile, ...homes.map(home => path.join(home, '.credentials.yaml'))])
  // Keep every configured store, including one which has not yet been created.
  // Other locations are discovery roots. Protect existing credential families
  // there without reserving imaginary directories in every clean workspace.
  return discoverFiles({ hostFile, homes: [...homes, path.join(config.projectRoot, '.dsh')] })
    .filter(file => configured.has(file) || fs.existsSync(path.dirname(file)))
}

export function roleWorkspacePathResolver(config, credentials) {
  const project = fs.realpathSync(config.projectRoot), runtime = config.direct?.runtime
  const requestedCwd = path.resolve(project, runtime?.cwd ?? '.')
  if (!withinWorkspace(project, requestedCwd)) fail('DIRECT_RUNTIME_PATH_OUTSIDE_WORKSPACE')
  const cwd = fs.realpathSync(requestedCwd)
  if (!withinWorkspace(project, cwd) || !fs.statSync(cwd).isDirectory()) fail('DIRECT_RUNTIME_PATH_OUTSIDE_WORKSPACE')
  const storage = config.storageRoot ?? project
  const privateRoots = [config.directory, path.join(storage, '.dsh', 'workflow-witnesses-v1'),
    ...(runtime?.privateReadRoots ?? []), ...(canonicalLocation(storage) === project ? [] : [storage])]
    .filter(Boolean).flatMap(root => [path.resolve(root), canonicalLocation(root)]).filter(root => inside(project, root))
  const credentialsGuard = createPrivatePathGuard({ workspaceRoot: project, protectedRoots: [], credentialFiles: workflowCredentialFiles(config, credentials) })
  return requested => {
    const target = path.resolve(project, requested)
    if (![requestedCwd, cwd].some(root => withinWorkspace(root, target))) fail('DIRECT_RUNTIME_PATH_OUTSIDE_WORKSPACE')
    const resolved = credentialsGuard.assertPath(target)
    if (!withinWorkspace(cwd, resolved)) fail('DIRECT_RUNTIME_PATH_OUTSIDE_WORKSPACE')
    if (privateRoots.some(root => inside(root, target) || inside(root, resolved))) fail('DIRECT_RUNTIME_PRIVATE_PATH_DENIED')
    return resolved
  }
}
function hook(service, method, transform) {
  service = original(service)
  if (!service || typeof service[method] !== 'function') fail('DIRECT_PRIVATE_PATH_SERVICE_UNAVAILABLE')
  let methods = installations.get(service)
  if (!methods) installations.set(service, methods = new Map())
  let entry = methods.get(method)
  if (!entry) {
    const descriptor = Object.getOwnPropertyDescriptor(service, method), previous = service[method]
    const wrapped = function (...args) {
      const scope = active.getStore()
      if (!scope || !scope.services.has(service)) return Reflect.apply(previous, this, args)
      scope.check()
      return transform(previous, this, args, scope)
    }
    Object.defineProperty(service, method, { value: wrapped, configurable: true, writable: true })
    entry = { count: 0, descriptor, previous, wrapped }; methods.set(method, entry)
  }
  entry.count++
  return {
    check() { if (service[method] !== entry.wrapped) fail('DIRECT_PRIVATE_PATH_SERVICE_CHANGED') },
    close() {
      if (--entry.count) return
      if (service[method] === entry.wrapped) {
        if (entry.descriptor) Object.defineProperty(service, method, entry.descriptor)
        else delete service[method]
      }
      methods.delete(method)
    },
  }
}

/** Per-tool private mounts. Native write confinement remains an independent layer. */
export function createPrivatePathGuard({ sandbox, subprocess, workspaceRoot, protectedRoots, credentialFiles = [],
  credentialEnvironment = () => [], maskRoot, mode = 'workspace-write', protect = true, hostSandbox = sandbox, sandboxOptions = {} }) {
  const processIsolation = Boolean(sandbox || subprocess)
  const workspace = fs.realpathSync(workspaceRoot)
  const workspaceStat = fs.statSync(workspace)
  const workspacePin = { dev: workspaceStat.dev, ino: workspaceStat.ino }
  const declaredRoots = [...new Set((protect ? protectedRoots : []).filter(Boolean).map(p => path.resolve(p)))].sort((a, b) => a.length - b.length)
  for (const root of declaredRoots) {
    const canonical = canonicalLocation(root)
    if (root === path.parse(root).root || canonical === path.parse(canonical).root || root === workspace || canonical === workspace)
      fail('DIRECT_PRIVATE_PATH_INVALID_ROOT')
  }
  const directoryPins = new Map()
  let directories = [], declaredDirectories = [], declaredTargets = [], absentDirectories = []
  const credentialLocations = [...new Set((protect ? credentialFiles : []).map(p => path.resolve(p)))].sort()
  let files = [], locations = [], credentialParents = []
  const privateTarget = target => [...directories, ...declaredTargets].some(p => inside(p, target) && !(inside(p, workspace) && inside(workspace, target)))
  const folded = p => process.platform === 'linux' ? p : p.toLowerCase()
  const credentialTarget = target => [...locations, ...files].some(file =>
    folded(target) === folded(file) || folded(target).startsWith(folded(file) + '.'))
  const refreshDirectories = () => {
    for (const [directory, pin] of directoryPins) {
      let st, real
      try { st = fs.statSync(directory); real = fs.realpathSync(directory) } catch { fail('DIRECT_PRIVATE_PATH_ROOT_CHANGED') }
      if (!st.isDirectory() || st.dev !== pin.dev || st.ino !== pin.ino || real !== directory) fail('DIRECT_PRIVATE_PATH_ROOT_CHANGED')
    }
    const nextTargets = new Set()
    const nextDeclared = new Set()
    for (const root of declaredRoots) {
      const canonical = canonicalLocation(root)
      nextTargets.add(root)
      nextTargets.add(canonical)
      const lst = fs.lstatSync(root, { throwIfNoEntry: false })
      if (!lst) {
        nextDeclared.add(canonical)
        continue
      }
      let real, st
      try { real = fs.realpathSync(root); st = fs.statSync(real) } catch { fail('DIRECT_PRIVATE_PATH_INVALID_ROOT') }
      if (real === path.parse(real).root || real === workspace || !st.isDirectory()) fail('DIRECT_PRIVATE_PATH_INVALID_ROOT')
      nextTargets.add(real)
      nextDeclared.add(real)
      const existing = directoryPins.get(real)
      if (existing) {
        if (st.dev !== existing.dev || st.ino !== existing.ino) fail('DIRECT_PRIVATE_PATH_ROOT_CHANGED')
      } else {
        directoryPins.set(real, { dev: st.dev, ino: st.ino })
      }
    }
    directories = [...directoryPins.keys()].sort((a, b) => a.length - b.length)
    declaredDirectories = [...new Set([...directories, ...nextDeclared])].sort((a, b) => a.length - b.length)
    declaredTargets = [...nextTargets].sort((a, b) => a.length - b.length)
    absentDirectories = declaredDirectories.filter(target =>
      !fs.lstatSync(target, { throwIfNoEntry: false }) &&
      !directories.some(parent => inside(parent, target) && !(inside(parent, workspace) && inside(workspace, target))),
    )
  }
  const refresh = () => {
    refreshDirectories()
    files = [...new Set(credentialLocations.filter(p => fs.existsSync(p)).map(p => fs.realpathSync(p)))]
    if (files.some(p => { const s = fs.statSync(p); return !s.isFile() || s.nlink !== 1 })) fail('DIRECT_PRIVATE_CREDENTIAL_PATH_INVALID')
    locations = [...new Set([...credentialLocations.map(file => canonicalLocation(file)), ...files])]
    credentialParents = [...new Set(locations.map(path.dirname))].filter(p => fs.existsSync(p) && !privateTarget(p)).sort((a, b) => a.length - b.length)
  }
  refresh()
  let maskFile, maskSignature
  function ensureMask() {
    if (maskFile || !locations.length) return
    const parent = fs.realpathSync(maskRoot ?? directories.find(p => !inside(workspace, p)))
    if (inside(workspace, parent) && !privateTarget(parent)) fail('DIRECT_PRIVATE_PATH_MASK_ROOT_REQUIRED')
    maskFile = path.join(parent, '.private-empty')
    let fd
    try { fd = openNoFollow(maskFile, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o400); fs.fsyncSync(fd) }
    catch (error) { if (error.code !== 'EEXIST') throw error }
    finally { if (fd !== undefined) fs.closeSync(fd) }
    const st = fs.lstatSync(maskFile, { bigint: true })
    if (!st.isFile() || st.isSymbolicLink() || st.nlink !== 1n || st.size !== 0n) fail('DIRECT_PRIVATE_PATH_MASK_INVALID')
    maskSignature = signature(st)
  }
  let closed = false, backend, tempDirectory, preparedDirectories = null
  const backendEnforcement = override => {
    if (!backend || backend.tier === 'unconfined') return 'none'
    if (typeof backend.enforcementFor === 'function') return backend.enforcementFor(policy(override))
    return backend.enforcement ?? 'full'
  }
  const directorySignature = () => JSON.stringify([directories, absentDirectories])
  const modes = ['read-only', 'workspace-write', 'danger-full-access']
  const effectiveMode = requested => {
    const activeMode = typeof mode === 'function' ? mode() : mode
    const index = Math.min(modes.indexOf(activeMode), modes.indexOf(requested ?? activeMode))
    if (index < 0) fail('DIRECT_RUNTIME_UNKNOWN_HOST_POLICY')
    return modes[index]
  }
  const policy = (override) => ({
    platform: process.platform, mode: effectiveMode(override), workspace,
    directories: [...directories],
    declaredDirectories: [...declaredDirectories],
    declaredTargets: [...declaredTargets],
    absentDirectories: [...absentDirectories],
    credentialParents, locations, probeRoot: maskRoot, tempDirectory, maskFile, ensureMask: () => { ensureMask(); return maskFile }, protect, excluded: credentialEnvironment().filter(Boolean),
  })
  const services = new Set([original(sandbox), original(subprocess)].filter(Boolean)), disposers = []
  const scope = { services, excludedEnvironment: () => new Set(credentialEnvironment().filter(Boolean)), check() {
    if (closed) fail('DIRECT_PRIVATE_PATH_GUARD_CLOSED')
    let ws, wsReal
    try { ws = fs.statSync(workspace); wsReal = fs.realpathSync(workspace) } catch { fail('DIRECT_PRIVATE_PATH_ROOT_CHANGED') }
    if (!ws.isDirectory() || ws.dev !== workspacePin.dev || ws.ino !== workspacePin.ino || wsReal !== workspace) fail('DIRECT_PRIVATE_PATH_ROOT_CHANGED')
    if (maskFile) {
      const m = fs.lstatSync(maskFile, { bigint: true })
      if (!m.isFile() || m.isSymbolicLink() || m.nlink !== 1n || signature(m) !== maskSignature) fail('DIRECT_PRIVATE_PATH_MASK_CHANGED')
    }
    refresh()
    for (const h of disposers) h.check()
  }, confine(argv, mode, signal) {
    signal?.throwIfAborted()
    const wrapped = this.wrap(argv, mode)
    this.pending.set(JSON.stringify(wrapped), { argv: [...argv], mode })
    return { argv: wrapped, enforcement: backendEnforcement(mode),
      denialSignatures: ['permission denied', 'operation not permitted', 'read-only file system', 'access is denied'],
      runnerFailureRules: [{ fatalSignatures: ['unitflow sandbox:', 'bwrap:', 'sandbox-exec:'] }] }
  }, wrap(argv, override) {
    if (!Array.isArray(argv) || !argv.length || !backend) fail('DIRECT_PRIVATE_PATH_RUNNER_UNAVAILABLE')
    return backend.wrap(argv, policy(override))
  }, windowsCancelConfig() {
    const tier = backend?.tier
    if (!maskRoot || (tier !== 'appcontainer-lpac-job' && tier !== 'restricted-token-acl-job')) {
      return null
    }
    return {
      stateDirectory: maskRoot,
      graceMs: Number.isFinite(sandboxOptions?.cancelGraceMs) && sandboxOptions.cancelGraceMs >= 0
        ? sandboxOptions.cancelGraceMs
        : WINDOWS_GRACEFUL_CANCEL_MS,
    }
  } }
  try {
    if (sandbox) disposers.push(hook(sandbox, 'confine', (_previous, _receiver, [argv, requested, signal], scope) =>
      Promise.resolve(scope.confine(argv, requested.mode, signal))))
    if (subprocess) disposers.push(hook(subprocess, 'spawn', (previous, receiver, [spec], scope) => {
      const originalEnv = { ...process.env, ...spec.env }
      const clean = terminalEnvironment(originalEnv, [...scope.excludedEnvironment()])
      // DSH merges overrides into its parent environment. Explicitly remove
      // every inherited variable outside the child allowlist.
      const env = Object.fromEntries(Object.keys(originalEnv).map(k => [k, clean[k]]))
      Object.assign(env, clean)
      if (scope.tempDirectory) env.TMPDIR = scope.tempDirectory
      const key = JSON.stringify(spec.argv)
      const issued = scope.pending.get(key)
      scope.pending.delete(key)
      const argv = issued ? scope.wrap(issued.argv, issued.mode) : scope.wrap([...spec.argv])

      // Resolve Windows graceful cancellation strictly from the ACTIVE scope so
      // multiple guards sharing one `subprocess` service never cross-contaminate
      // stateDirectory/backend/graceMs, and restrict strictly to Windows ACL tiers.
      const winCancel = scope.windowsCancelConfig?.() ?? null
      if (!winCancel) {
        return Reflect.apply(previous, receiver, [{ ...spec, argv, env }])
      }

      const cancelStateDir = winCancel.stateDirectory
      const cancelGraceMs = winCancel.graceMs
      const cancelId = randomUUID()
      const cancelNonce = randomBytes(32).toString('hex')
      const cancelFile = path.join(cancelStateDir, '.unitflow-launcher-cache', 'cancel-' + cancelId + '.sig')
      env.UNITFLOW_WIN_CANCEL_FILE = cancelFile
      env.UNITFLOW_WIN_CANCEL_NONCE = cancelNonce

      let cancelRequested = false
      let hardEscalated = false
      let settled = false
      let graceTimer = null
      let stagedCancel = null
      let escalateFn = null

      const cleanupCancelArtifact = () => {
        if (!stagedCancel) return
        const record = stagedCancel
        stagedCancel = null
        const outcome = cleanupStagedPayloadFile(record.file, record, { kind: 'cancel' })
        if (outcome.status === 'retry') {
          retainPendingStagedPayloadCleanup(record.file, record, 'cancel')
        }
      }

      const fireHardEscalation = fallbackEscalate => {
        if (settled || hardEscalated) return
        hardEscalated = true
        if (graceTimer) {
          clearTimeout(graceTimer)
          graceTimer = null
        }
        const fn = escalateFn ?? fallbackEscalate
        escalateFn = null
        if (typeof fn === 'function') {
          try { fn() } catch {}
        }
      }

      const requestGracefulCancel = escalate => {
        if (settled || hardEscalated) return
        if (!escalateFn && typeof escalate === 'function') {
          escalateFn = escalate
        }
        if (cancelRequested) return
        cancelRequested = true
        try {
          stageWindowsCancelSignal({
            stateDirectory: cancelStateDir,
            cancelId,
            nonce: cancelNonce,
            onStaged: record => { stagedCancel = record },
          })
        } catch {
          fireHardEscalation(escalate)
          return
        }
        graceTimer = setTimeout(() => {
          graceTimer = null
          fireHardEscalation()
        }, cancelGraceMs)
        graceTimer.unref?.()
      }

      const externalSignal = spec.signal
      const forwardController = externalSignal ? new AbortController() : null
      let onExternalAbort = null
      let abortListenerAttached = false

      const detachExternalAbort = () => {
        if (externalSignal && onExternalAbort && abortListenerAttached) {
          externalSignal.removeEventListener('abort', onExternalAbort)
          abortListenerAttached = false
        }
      }

      const teardown = () => {
        if (settled) return
        settled = true
        if (graceTimer) {
          clearTimeout(graceTimer)
          graceTimer = null
        }
        escalateFn = null
        detachExternalAbort()
        cleanupCancelArtifact()
      }

      if (externalSignal) {
        onExternalAbort = () => {
          requestGracefulCancel(() => {
            if (!forwardController.signal.aborted) {
              forwardController.abort(externalSignal.reason)
            }
          })
        }
        if (externalSignal.aborted) {
          onExternalAbort()
        } else {
          externalSignal.addEventListener('abort', onExternalAbort, { once: true })
          abortListenerAttached = true
        }
      }

      const nextSpec = forwardController
        ? { ...spec, argv, env, signal: forwardController.signal }
        : { ...spec, argv, env }

      let handle
      try {
        handle = Reflect.apply(previous, receiver, [nextSpec])
      } catch (error) {
        teardown()
        throw error
      }

      if (handle && typeof handle.terminate === 'function' && typeof handle.done?.finally === 'function') {
        handle.done.finally(() => {
          teardown()
        }).catch(() => {})
        return wrapSubprocessHandle(handle, () => {
          requestGracefulCancel(() => handle.terminate())
        })
      }

      // Synchronous mock or non-handle return (no async .done lifecycle):
      // never leak listeners, timers, or staged cancel artifacts.
      teardown()
      return handle
    }))
    const facts = { kind: 'host-private-paths-v1', processIsolation, protectedRoots: [...directories],
      credentialFiles: credentialLocations, workspaceRoot: workspace }
    const resolveBackend = async () => {
      const previous = backend
      const next = await resolveSandbox(policy(), { host: hostSandbox, ...sandboxOptions })
      backend = next
      if (!Object.isFrozen(facts)) facts.backend = backend.tier
      preparedDirectories = directorySignature()
      previous?.close?.()
    }
    return { facts,
      get protectedRoots() { return [...directories] },
      get declaredProtectedRoots() { return [...declaredRoots] },
      get enforcement() { return backendEnforcement() },
      confine(argv, mode, signal) {
        const current = active.getStore()
        if (!current || current.services !== services) fail('DIRECT_PRIVATE_PATH_GUARD_INACTIVE')
        return current.confine(argv, mode, signal)
      },
      async prepare() {
        if (processIsolation) {
          if (process.platform === 'darwin') tempDirectory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'unitflow-child-')))
          scope.check()
          await resolveBackend()
        }
      },
      check: () => scope.check(), run(fn) {
        const enter = () => active.run({ ...scope, tempDirectory, pending: new Map() }, fn)
        scope.check()
        const needsRebuild = Boolean(processIsolation && backend && directorySignature() !== preparedDirectories)
        if (!needsRebuild && !backend?.prepare) return enter()
        // The synchronous DSH hooks may request any mode up to the current cap.
        return active.exit(async () => {
          if (needsRebuild) await resolveBackend()
          if (backend?.prepare) {
            for (const mode of new Set(modes.map(effectiveMode))) await backend.prepare(policy(mode))
          }
          return enter()
        })
      },
      assertPath(requested) {
        if (typeof requested !== 'string') fail('DIRECT_PRIVATE_PATH_INVALID_TARGET')
        scope.check()
        const target = path.resolve(workspace, requested)
        const resolved = canonicalLocation(target, file => fs.lstatSync(file, { throwIfNoEntry: false }) !== undefined)
        if (credentialTarget(target) || credentialTarget(resolved) || privateTarget(target) || privateTarget(resolved)) fail('DIRECT_RUNTIME_PRIVATE_PATH_DENIED')
        return resolved
      },
      close() {
        if (closed) return
        closed = true
        backend?.close?.()
        for (const h of disposers.splice(0).reverse()) h.close()
        if (tempDirectory) fs.rmSync(tempDirectory, { recursive: true, force: true })
      },
    }
  } catch (error) { for (const h of disposers.reverse()) h.close(); throw error }
}

export async function preparePrivatePathGuard(options) {
  const guard = createPrivatePathGuard(options)
  try { await guard.prepare(); return guard } catch (error) { guard.close(); throw error }
}
