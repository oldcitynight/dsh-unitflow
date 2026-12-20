// SPDX-License-Identifier: GPL-3.0-only
import path from 'node:path'
import { Context } from '@deepseek-ai/cordis'
import Llm from '@deepseek-ai/dsh-llm'
import Projections from '@deepseek-ai/dsh-session-projection'
import Prompts from '@deepseek-ai/dsh-system-prompt'
import Tools from '@deepseek-ai/dsh-tools'
import Agents from '@deepseek-ai/dsh-agent'
import AgentLoop from '@deepseek-ai/dsh-agent-loop'
import TokenMeter from '@deepseek-ai/dsh-token-meter'
import SandboxPolicy from '@deepseek-ai/dsh-sandbox-policy'
import Filesystem from '@deepseek-ai/dsh-fs-sandbox'
import Approval from '@deepseek-ai/dsh-user-approval'
import Subprocess from '@deepseek-ai/dsh-subprocess-local'
import Sandbox from '@deepseek-ai/dsh-sandbox-local'
import { importShellPackage } from './host/native-tools.mjs'
import BashShell from '@deepseek-ai/dsh-bash-sandbox'
import * as ShellEnv from '@deepseek-ai/dsh-shell-env'
import Skills from '@deepseek-ai/dsh-skill'
import * as PersistenceMod from '@deepseek-ai/dsh-session-persistence-jsonl'
import {
  importAccountPlugin,
  installNativeExecutor,
  resolveAgentLoopPluginConfig,
  resolvePersistencePlugin,
  resolveToolsPluginConfig,
  SessionsPlugin as Sessions,
} from './compat/dsh-shims.mjs'
import * as UnitFlowPlugin from './index.mjs'

/** Authentication services only; no native model adapter or message assembly. */
export async function installAccountServices(ctx) {
  const [{ default: Credentials }, { default: Authorization }, accountMod] = await Promise.all([
    import('@deepseek-ai/dsh-credentials-local'),
    import('@deepseek-ai/dsh-authorization'),
    importAccountPlugin(),
  ])
  const Account = accountMod.default ?? accountMod
  await ctx.plugin(Credentials, { watch: false })
  await ctx.plugin(Authorization)
  await ctx.plugin(Account)
}

/** Standalone acceptance host: no native model adapter, fake credentials or Web boot. */
export async function createDirectHost(input, bootOptions = {}) {
  const { omitWorkingDirectory = false, ...hostInput } = input ?? {}
  const config = UnitFlowPlugin.validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...hostInput })
  if (!config.enabled || config.transport !== 'direct' || !config.direct.runtime || config.direct.runtime.modules.includes('web')) {
    throw new Error('Standalone acceptance requires enabled direct runtime; Web providers belong to a configured DSH host')
  }
  const ctx = new Context()
  try {
    if (config.direct.auth === 'deepseek-account') await installAccountServices(ctx)
    const ToolsPlugin = bootOptions.ToolsPlugin ?? Tools
    const toolsConfig = await resolveToolsPluginConfig({
      toolsPlugin: ToolsPlugin,
      pipeline: bootOptions.pipeline,
      nativeExecutorLoader: bootOptions.nativeExecutorLoader,
    })
    for (const plugin of [Llm, Sessions, Projections, Prompts]) await ctx.plugin(plugin)
    await ctx.plugin(ToolsPlugin, toolsConfig)
    for (const plugin of [Agents, TokenMeter]) await ctx.plugin(plugin)
    await installNativeExecutor(ctx, {
      isRoot: true,
      ...(bootOptions.pipeline !== undefined ? { pipeline: bootOptions.pipeline } : {}),
      ...(bootOptions.nativeExecutorLoader !== undefined ? { nativeExecutorLoader: bootOptions.nativeExecutorLoader } : {}),
    })
    await ctx.plugin(AgentLoop, resolveAgentLoopPluginConfig(AgentLoop))
    await ctx.plugin(resolvePersistencePlugin(PersistenceMod), { root: path.join(config.directory, 'native-sessions') })
    const runtime = config.direct.runtime
    await ctx.plugin(SandboxPolicy, { ...(runtime.sandboxMode === 'auto' ? {} : { mode: runtime.sandboxMode }), workspaceRoot: config.projectRoot })
    await ctx.plugin(Filesystem, { cwd: config.projectRoot })
    if (!omitWorkingDirectory) {
      try {
        const mod = await import('@deepseek-ai/dsh-working-directory')
        await ctx.plugin(mod.default ?? mod, { defaultDirectory: config.projectRoot })
      } catch {}
    }
    await ctx.plugin(Approval, runtime.approvalPolicy === 'auto' ? {} : { policy: runtime.approvalPolicy })
    await ctx.plugin(Subprocess)
    await ctx.plugin(Sandbox)
    await ctx.plugin(ShellEnv, { dshHome: runtime.instructionHomes?.dshHome ?? path.join(config.projectRoot, '.dsh') })
    const Shell = process.platform === 'win32' ? (await importShellPackage('@deepseek-ai/dsh-pwsh-sandbox', '@deepseek-ai/dsh-bash-sandbox')).default : BashShell
    await ctx.plugin(Shell, { cwd: config.projectRoot, ...(runtime.nativeRequestControls ? { timeoutMs: 60000 } : { timeoutMs: 30000, maxTimeoutMs: 60000 }) })
    if (runtime.nativeRequestControls) await ctx.plugin(await import('@deepseek-ai/dsh-tool-call-timeout-policy'))
    await ctx.plugin(Skills)
    await ctx.plugin(UnitFlowPlugin, config)
    const runner = ctx.dynamicContext
    let closing = null
    let runnerClosed = false
    let fiberDisposed = false
    return {
      ctx,
      runner,
      unitFlow: ctx.unitFlow,
      async close() {
        if (fiberDisposed) return
        if (closing) return closing
        closing = (async () => {
          let closeError = null
          let disposeError = null
          try {
            if (!runnerClosed) {
              await (ctx.dynamicContext ?? runner)?.close?.()
              runnerClosed = true
            }
          } catch (error) {
            closeError = error
          } finally {
            if (!fiberDisposed) {
              try {
                await ctx.fiber.dispose()
                fiberDisposed = true
              } catch (error) {
                disposeError = error
              }
            }
          }
          if (closeError && disposeError) {
            throw new AggregateError([closeError, disposeError], 'Failed to close direct host cleanly')
          }
          if (closeError) throw closeError
          if (disposeError) throw disposeError
        })()
        try {
          return await closing
        } finally {
          closing = null
        }
      },
    }
  } catch (error) {
    try {
      await ctx.fiber.dispose()
    } catch (disposeError) {
      throw new AggregateError([error, disposeError], 'Failed to initialize and dispose direct host')
    }
    throw error
  }
}
