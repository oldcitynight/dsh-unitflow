// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { Script } from 'node:vm'
import { flattenClientModules } from './client-module.mjs'

const root = new URL('../', import.meta.url)
const pkg = JSON.parse(fs.readFileSync(new URL('package.json', root), 'utf8'))
const packageId = pkg.name

export const moduleFiles = [
  './web/partial-arguments.mjs',
  './web/settings-form.mjs',
  './web/remote.mjs',
  './web/view-model.mjs',
  './web/tool-display.mjs',
  './web/graph-client.mjs',
  './performance-common.mjs',
  './client-enhancements.mjs',
  './settings-client.mjs',
  './tool-display-names.mjs',
  './client.source.mjs',
]

export function resolveBrowserViewModelSource({ viewModelPath = null } = {}) {
  if (viewModelPath) {
    return fs.readFileSync(path.resolve(viewModelPath), 'utf8')
  }
  try {
    const resolvedUrl = import.meta.resolve('unitflow-core/view-model-browser')
    return fs.readFileSync(fileURLToPath(resolvedUrl), 'utf8')
  } catch {
    const siblingPath = fileURLToPath(new URL('../UnitFlowCore/engine/view-model-browser.mjs', root))
    if (fs.existsSync(siblingPath)) {
      return fs.readFileSync(siblingPath, 'utf8')
    }
    throw new Error('Unable to resolve unitflow-core/view-model-browser (install unitflow-core or provide --view-model <path>)')
  }
}

export function buildClientBundle({ rpcMode = 'resource', viewModelPath = null } = {}) {
  if (!['resource', 'lookup'].includes(rpcMode)) {
    throw new Error(`Invalid --rpc-mode "${rpcMode}"; expected "resource" or "lookup"`)
  }
  const sources = moduleFiles.map(specifier => [
    specifier,
    specifier === './web/view-model.mjs'
      ? resolveBrowserViewModelSource({ viewModelPath })
      : fs.readFileSync(new URL(specifier.slice(2), root), 'utf8'),
  ])
  const output = `// SPDX-License-Identifier: GPL-3.0-only
// Generated from client.source.mjs with vendored standalone PartialArguments.
// Upstream PartialArguments license: DSH-VALUES-LICENSE.txt.
window.__ModuleLoader__.load({id:${JSON.stringify(packageId)},factory(require){
const __UNITFLOW_RPC_MODE__ = ${JSON.stringify(rpcMode)};
${flattenClientModules(sources)}
const __zod = require("zod");
return createUnitFlowClient(PartialArguments, require("react"), __zod?.z ?? __zod, require("@deepseek-ai/dsh-client-ui-primitives"));
}});
`
  new Script(output, { filename: `${packageId}/client.js` })
  return output
}

function parseBuildArgs(argv) {
  let check = false
  let rpcMode = 'resource'
  let outFile = fileURLToPath(new URL('client.js', root))
  let viewModelPath = null
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--check') {
      check = true
    } else if (arg === '--rpc-mode' || arg.startsWith('--rpc-mode=')) {
      rpcMode = arg === '--rpc-mode' ? argv[++i] : arg.slice('--rpc-mode='.length)
    } else if (arg === '--out' || arg.startsWith('--out=')) {
      const raw = arg === '--out' ? argv[++i] : arg.slice('--out='.length)
      if (!raw) throw new Error('Missing --out path')
      outFile = path.resolve(raw)
    } else if (arg === '--view-model' || arg.startsWith('--view-model=')) {
      const raw = arg === '--view-model' ? argv[++i] : arg.slice('--view-model='.length)
      if (!raw) throw new Error('Missing --view-model path')
      viewModelPath = path.resolve(raw)
    } else {
      throw new Error(`Unsupported build-client argument: ${arg}. Use [--check] [--rpc-mode resource|lookup] [--out <file>] [--view-model <file>]`)
    }
  }
  if (!['resource', 'lookup'].includes(rpcMode)) {
    throw new Error(`Invalid --rpc-mode "${rpcMode}"; expected "resource" or "lookup"`)
  }
  return { check, rpcMode, outFile, viewModelPath }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const { check, rpcMode, outFile, viewModelPath } = parseBuildArgs(process.argv.slice(2))
  const output = buildClientBundle({ rpcMode, viewModelPath })
  if (check) {
    if (!fs.existsSync(outFile) || fs.readFileSync(outFile, 'utf8') !== output) {
      throw new Error('UnitFlow client bundle is stale')
    }
  } else {
    fs.writeFileSync(outFile, output)
  }
}
