// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { defineTool as nativeDefineTool } from '@deepseek-ai/dsh-tools'
import { fail } from 'unitflow-core/engine/core.mjs'
import {
  createControlToolSpecs,
  interactiveProposalSchema,
  submissionDescription,
} from 'unitflow-core/engine/runtime/control-tool-specs.mjs'
import { defineDshTool } from './compat/dsh-shims.mjs'

export { interactiveProposalSchema, submissionDescription }

const defineTool = options => defineDshTool(nativeDefineTool, options)

function authorizeController(ctx, runner, exec) {
  const agent = exec?.agent
  if (!agent || ctx.agents.get(agent.id) !== agent || agent === runner.current?.agent) {
    fail('DYNAMIC_CONTEXT_CONTROLLER_REQUIRED')
  }
  runner.assertController(agent)
  const cwd = agent.session?.header?.cwd
  if (!cwd) fail('DYNAMIC_CONTEXT_CONTROLLER_OUTSIDE_PROJECT')
  const relative = path.relative(fs.realpathSync(runner.config.projectRoot), fs.realpathSync(cwd))
  if (relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
    fail('DYNAMIC_CONTEXT_CONTROLLER_OUTSIDE_PROJECT')
  }
  return agent
}

/**
 * Thin Cordis tool registration adapter around UnitFlowCore's declarative
 * control-tool specs. Execution workers never receive these tools.
 */
export function registerControlTools(ctx, runner, { orchestrator = null, submit, recover } = {}) {
  const disposers = []
  const names = new Set()
  const specs = createControlToolSpecs(runner, orchestrator, { submit, recover })

  for (const spec of specs) {
    const tool = defineTool({
      name: spec.name,
      description: spec.description,
      parameters: spec.parameters,
      ...(spec.projectPlanCapability ? { projectPlanCapability: spec.projectPlanCapability } : {}),
      ...(spec.timeoutMs !== undefined ? { timeoutMs: spec.timeoutMs } : {}),
      output: {
        schema: { type: 'object', properties: {}, additionalProperties: true },
        render: (_args, result) => [{ type: 'text', text: JSON.stringify(result) }],
      },
      execute: async (args, exec) => {
        const agent = authorizeController(ctx, runner, exec)
        const result = await spec.execute(args, {
          ...exec,
          agent,
          sourceAgent: agent,
          sessionId: agent.session?.id ?? agent.id,
        })
        return runner.interaction && spec.name !== 'dynamic_context_status'
          ? runner.interaction.controllerSnapshot(agent, result)
          : result
      },
    })
    disposers.push(ctx.tools.register(tool))
    names.add(spec.name)
  }

  return {
    names,
    dispose: () => {
      for (const dispose of disposers.splice(0).reverse()) dispose()
    },
  }
}
