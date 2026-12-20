// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { WorkflowRegistry } from './registry.mjs'

export function installHostServices(ctx) {
  if (ctx.get('transactionGraph') || ctx.get('unitFlowHost')) throw new Error('UNITFLOW_COMMAND_OWNER_CONFLICT')
  const workflows = new WorkflowRegistry(ctx)
  const service = {
    workflows,
    inProject(session) {
      const cwd = session?.header?.cwd
      return Boolean(cwd && path.isAbsolute(cwd) && fs.statSync(cwd, { throwIfNoEntry: false })?.isDirectory())
    },
    registerWorkflowProvider: adapter => workflows.register(adapter),
    listWorkflows: agent => workflows.list(agent),
    readWorkflow: (agent, ref) => workflows.read(agent, ref),
    dispatchWorkflow: (agent, ref, op, args, signal) => workflows.dispatch(agent, ref, op, args, signal),
    subscribeWorkflows: callback => workflows.subscribe(callback),
  }
  ctx.provide('unitFlowHost', service)
  if (!ctx.get('taskGraphHost')) ctx.provide('taskGraphHost', service)
  ctx.effect(() => () => workflows.close())
  return service
}

export function installCommand(ctx, interaction) {
  ctx.inject(['commands'], scoped => {
    scoped.commands.register({
      definitionId: 'dsh-unitflow:task-graph',
      name: 'task-graph',
      description: '进入完整单元工作流',
      input: { hint: '任务说明（可留空，沿用当前会话）' },
      handler: invocation => {
        invocation.signal.throwIfAborted()
        if (!interaction.isController(invocation.agent) || !interaction.template.taskGraph.inProject(invocation.agent.session)) {
          return { kind: 'error', text: '请在受支持项目的主会话中使用 /task-graph。' }
        }
        return interaction.requestGraph(invocation)
      },
    })
  })
}
