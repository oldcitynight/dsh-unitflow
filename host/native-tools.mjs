// SPDX-License-Identifier: GPL-3.0-only
import { sessionWorkingDirectory } from '../compat/dsh-shims.mjs'
import { resolveWindowsPowerShell } from '../platform/native/windows.mjs'
import { shellTool } from '../platform/terminal.mjs'

// Legacy Windows releases may supply only the DSH bash tool frontend. Its
// permission and timeout negotiation is reusable with a PowerShell executor.
export async function importShellPackage(name, fallback) {
  try { return await import(name) } catch (error) {
    if (error.code !== 'ERR_MODULE_NOT_FOUND' || !error.message.includes("Cannot find package '" + name + "'")) throw error
    return import(fallback)
  }
}

export function scopedShell(ctx, guard, platform = process.platform) {
  const shell = ctx.get('shell')
  if (typeof shell?.executeArgv !== 'function') throw Error('DSH shell does not expose confined argv execution')
  return {
    sandboxMode: ctx.get('sandboxPolicy').defaultMode,
    resolve(request) { return { ...shell.resolve(request), sandboxPolicy: request.sandboxPolicy ?? ctx.get('sandboxPolicy').resolve() } },
    async execute(spec) {
      const mode = spec.sandboxPolicy.mode
      const windows = shellTool('bash', platform) === 'pwsh'
      const argv = windows ? (typeof shell.argv === 'function' ? [...shell.argv(spec)] :
        ['powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', spec.command]) : ['bash', '-c', spec.command]
      if (windows && /^powershell(?:\.exe)?$/i.test(argv[0])) {
        argv[0] = resolveWindowsPowerShell(process.env)
      }
      let enforcement = 'none'
      const child = await shell.executeArgv(spec, signal => {
        const confined = guard().confine(argv, mode, signal)
        enforcement = confined.enforcement
        return confined.argv
      })
      const result = child.result.bind(child)
      let settled
      child.result = () => settled ??= result().then(value => {
        if (value.exitCode === 125 && value.stderr?.text?.includes('unitflow sandbox:')) throw Error('Sandbox launch failed')
        return { ...value, sandbox: { mode, enforcement, denied: enforcement !== 'none' && value.exitCode !== 0 &&
          /permission denied|operation not permitted|access is denied|read-only file system/i.test(value.stderr?.text ?? '') } }
      })
      return child
    },
  }
}

export async function mountNativeToolPlugin(scopedCtx, moduleName, options, fallbackCwd, guard) {
  const windowsShell = moduleName === '@deepseek-ai/dsh-tool-pwsh'
  const mod = windowsShell ? await importShellPackage(moduleName, '@deepseek-ai/dsh-tool-bash') : await import(moduleName)
  const plugin = mod?.apply ? mod : (mod?.default ?? mod)
  const overrides = new Map()
  if (!scopedCtx.get('workingDirectory') && plugin.inject?.includes('workingDirectory')) {
    const get = target => sessionWorkingDirectory(scopedCtx, target?.session ?? target) ?? fallbackCwd
    overrides.set('workingDirectory', { get, ensure: async target => get(target) })
  }
  const isShell = windowsShell || moduleName === '@deepseek-ai/dsh-tool-bash'
  if (isShell && (!scopedCtx.get('sandbox') || !scopedCtx.get('shell')?.sandboxMode ||
      (windowsShell && typeof scopedCtx.get('shell')?.argv !== 'function'))) {
    overrides.set('shell', scopedShell(scopedCtx, guard))
  }
  if (!overrides.size) { await scopedCtx.plugin(plugin, options); return }
  await scopedCtx.plugin({
    name: plugin.name, ...(plugin.Config && { Config: plugin.Config }), ...(plugin.schema && { schema: plugin.schema }),
    ...(plugin.reusable !== undefined && { reusable: plugin.reusable }),
    inject: (plugin.inject ?? []).filter(dep => !overrides.has(dep)),
    apply(pluginCtx, opts) {
      return plugin.apply(new Proxy(pluginCtx, { get(target, prop) {
        if (overrides.has(prop)) return overrides.get(prop)
        if (prop === 'get') return key => overrides.get(key) ?? target.get(key)
        const value = Reflect.get(target, prop, target)
        return typeof value === 'function' ? value.bind(target) : value
      } }), opts)
    },
  }, options)
}

export function registerShellAliases(ctx, key, requested) {
  if (shellTool('bash') !== 'pwsh') return
  const tools = typeof ctx.get === 'function' ? ctx.get('tools') : ctx.tools
  const native = tools?.get('pwsh', key) ?? tools?.get('bash', key)
  if (!native) throw Error('DSH shell tool unavailable')
  for (const name of requested) {
    if (!['bash', 'pwsh'].includes(name) || tools.get(name, key)) continue
    tools.register({ ...native, name, description: 'Execute a PowerShell command in the current DSH workspace.' })
  }
}
