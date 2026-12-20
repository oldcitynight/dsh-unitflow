#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
// Offline role-tool policy validator for UnitFlowCore + dsh-unitflow.
// Never starts a DSH session; validates policy cleanliness, native tool isolation,
// DSH Era 1/2/3 tool parity (office_* + document_*), and retirement of transaction_graph_*.
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ADAPTER_ROOT = path.resolve(fileURLToPath(new URL('../', import.meta.url)))

const RETIRED_TOOL_PATTERN = /\btransaction_graph_[a-z0-9_]*\b/g

export const DSH_NATIVE_TOOL_IDS = Object.freeze([
  'apply_patch',
  'ask_user_question',
  'bash',
  'change_host',
  'cordis_inspect',
  'cordis_inspect_list',
  'cordis_inspect_query',
  'create_goal',
  'create_worktree',
  'document_convert',
  'document_recalculate',
  'document_render',
  'edit',
  'enter_worktree',
  'exit_plan_mode',
  'exit_worktree',
  'get_goal',
  'glob',
  'grep',
  'interrupt_agent',
  'job_kill',
  'job_list',
  'job_output',
  'list_agents',
  'list_host',
  'list_mcp_resource_templates',
  'list_mcp_resources',
  'list_subagent_models',
  'load_workspace_dependencies',
  'office_convert',
  'office_recalculate',
  'office_render',
  'present',
  'propose_action',
  'pwsh',
  'ralph',
  'read',
  'read_image',
  'read_mcp_resource',
  'run_code',
  'schedule_create',
  'schedule_delete',
  'schedule_edit',
  'schedule_list',
  'schedule_update',
  'schedule_view',
  'send_message',
  'session_event_read',
  'session_event_search',
  'session_event_trace',
  'session_search',
  'session_send_message',
  'session_trace',
  'skill',
  'spawn_teammate',
  'str_replace_editor',
  'subagent',
  'team_task_create',
  'team_task_get',
  'team_task_list',
  'team_task_update',
  'terminal_close',
  'terminal_list',
  'terminal_open',
  'terminal_read',
  'terminal_send',
  'terminal_signal',
  'timeline_pull',
  'timeline_read',
  'timeline_reply',
  'timeline_tasks',
  'timeline_tree',
  'todo_write',
  'update_goal',
  'user_terminal_list',
  'user_terminal_read',
  'wait_agent',
  'web_fetch',
  'web_search',
  'workflow',
  'working_directory',
  'write',
])

const DSH_NATIVE_TOOL_SET = new Set(DSH_NATIVE_TOOL_IDS)

const REQUIRED_OFFICE_DOCUMENT_PAIRS = Object.freeze([
  ['office_render', 'document_render'],
  ['office_convert', 'document_convert'],
  ['office_recalculate', 'document_recalculate'],
])

const REQUIRED_DSH_NATIVE_TOOLS = Object.freeze([
  'office_render',
  'office_convert',
  'office_recalculate',
  'document_render',
  'document_convert',
  'document_recalculate',
  'todo_write',
  'run_code',
])

function resolveCoreRoot(adapterRoot = ADAPTER_ROOT) {
  try {
    return path.dirname(fileURLToPath(import.meta.resolve('unitflow-core/package.json')))
  } catch {
    return path.resolve(adapterRoot, '..', 'UnitFlowCore')
  }
}

function findRetiredReferences(text) {
  return [...new Set([...text.matchAll(RETIRED_TOOL_PATTERN)].map(m => m[0]))].sort()
}

function readJsonChecked(file) {
  const raw = fs.readFileSync(file, 'utf8')
  return { raw, data: JSON.parse(raw) }
}

function collectCatalogMap(catalog, errors, fileLabel) {
  const map = new Map()
  if (!Array.isArray(catalog)) {
    errors.push({ code: 'INVALID_CATALOG', file: fileLabel, message: 'Expected "catalog" to be an array' })
    return map
  }
  for (const [index, entry] of catalog.entries()) {
    if (!entry || typeof entry !== 'object' || !Array.isArray(entry.tools) || !Array.isArray(entry.roles)) {
      errors.push({ code: 'INVALID_CATALOG_ENTRY', file: fileLabel, message: `catalog[${index}] must define tools[] and roles[]` })
      continue
    }
    for (const toolId of entry.tools) {
      if (map.has(toolId)) {
        errors.push({ code: 'DUPLICATE_TOOL_DEFAULT', file: fileLabel, tool: toolId, message: `Duplicate tool default "${toolId}"` })
      } else {
        map.set(toolId, {
          id: toolId,
          family: entry.family ?? null,
          origin: entry.origin ?? null,
          roles: [...entry.roles].sort(),
        })
      }
    }
  }
  return map
}

export function inventoryInstalledDshTools() {
  let directory
  try {
    directory = path.dirname(path.dirname(fileURLToPath(import.meta.resolve('@deepseek-ai/dsh-tools/package.json'))))
  } catch {
    return { available: false, native: [], packages: [], unparsed: [] }
  }
  const native = new Set()
  const packages = []
  const unparsed = []
  for (const name of fs.readdirSync(directory).sort()) {
    const entry = path.join(directory, name, 'lib/index.js')
    if (!fs.existsSync(entry)) continue
    const source = fs.readFileSync(entry, 'utf8')
    const tools = new Set()
    const definitions = [...source.matchAll(/(?:defineTool|tools\.register)\(\{\s*name:\s*([^\n,]+)/g)]
    for (const row of definitions) {
      const literal = row[1].match(/^["']([^"']+)["']$/)
      if (literal) tools.add(literal[1])
      else if (row[1] === 'EXIT_PLAN_MODE' && /const EXIT_PLAN_MODE = ["']exit_plan_mode["']/.test(source)) tools.add('exit_plan_mode')
      else if (row[1] === 'PROPOSE_ACTION' && /const PROPOSE_ACTION = ["']propose_action["']/.test(source)) tools.add('propose_action')
      else if (row[1] === 'CHANGE_HOST_NAME' && /const CHANGE_HOST_NAME = ["']change_host["']/.test(source)) tools.add('change_host')
      else if (row[1] === 'TODO_WRITE_TOOL_NAME' && /const TODO_WRITE_TOOL_NAME = ["']todo_write["']/.test(source)) tools.add('todo_write')
      else if (row[1] === 'RUN_CODE_NAME$1' && source.includes('RUN_CODE_NAME as RUN_CODE_NAME$1')) tools.add('run_code')
      else if (row[1] === 'RUN_CODE_NAME' && /const RUN_CODE_NAME = ["']run_code["']/.test(source)) tools.add('run_code')
      else if (row[1] === 'toolName') {
        const configured = source.match(/toolName:\s*z\.string\(\)\.default\(["']([^"']+)["']\)/)
        if (configured) tools.add(configured[1])
        else if (name === 'dsh-tool-registry-ptc' && source.includes('RUN_CODE_NAME')) tools.add('run_code')
        else unparsed.push({ package: name, expression: row[1] })
      } else if (name === 'dsh-mcp-client' && row[1] === 'this.name'
        && source.includes('this.name = publicToolName(serverName, LOADER_RAW_NAME)')) {
        continue
      } else {
        unparsed.push({ package: name, expression: row[1] })
      }
    }
    if (name === 'dsh-tools') tools.add('run_code')
    if (tools.size) packages.push({ package: '@deepseek-ai/' + name, tools: [...tools].sort() })
    for (const tool of tools) native.add(tool)
  }
  return { available: true, native: [...native].sort(), packages, unparsed }
}

export function checkRoleTools({
  coreRoot = resolveCoreRoot(ADAPTER_ROOT),
  adapterRoot = ADAPTER_ROOT,
  includeInventory = false,
} = {}) {
  const errors = []
  const warnings = []
  const checks = {}

  const corePoliciesDir = path.join(coreRoot, 'engine', 'policies')
  const adapterPoliciesDir = path.join(adapterRoot, 'policies')
  const rolesPath = path.join(corePoliciesDir, 'roles.json')
  const workflowDefaultsPath = path.join(corePoliciesDir, 'workflow-tool-defaults.json')
  const dshNativeDefaultsPath = path.join(adapterPoliciesDir, 'dsh-native-tool-defaults.json')

  // 1. Validate UnitFlowCore/engine/policies/workflow-tool-defaults.json
  let coreToolMap = new Map()
  let coreRolesStrategy = {}
  if (!fs.existsSync(workflowDefaultsPath)) {
    errors.push({ code: 'MISSING_FILE', file: workflowDefaultsPath, message: 'UnitFlowCore workflow-tool-defaults.json not found' })
  } else {
    const { raw, data } = readJsonChecked(workflowDefaultsPath)
    coreRolesStrategy = data.roles ?? {}
    coreToolMap = collectCatalogMap(data.catalog, errors, workflowDefaultsPath)
    const nativeOrigins = (data.catalog ?? []).filter(entry => entry?.origin === 'native')
    if (nativeOrigins.length > 0) {
      errors.push({
        code: 'CORE_HAS_NATIVE_ORIGIN',
        file: workflowDefaultsPath,
        count: nativeOrigins.length,
        tools: nativeOrigins.flatMap(e => e.tools ?? []),
        message: 'UnitFlowCore workflow-tool-defaults.json must contain zero origin: "native" entries',
      })
    }
    const coreNativeTools = [...coreToolMap.keys()].filter(id => DSH_NATIVE_TOOL_SET.has(id))
    if (coreNativeTools.length > 0) {
      errors.push({
        code: 'CORE_HAS_DSH_NATIVE_TOOLS',
        file: workflowDefaultsPath,
        tools: coreNativeTools,
        message: `UnitFlowCore workflow-tool-defaults.json references DSH native tools: ${coreNativeTools.join(', ')}`,
      })
    }
    const retired = findRetiredReferences(raw)
    if (retired.length > 0) {
      errors.push({
        code: 'RETIRED_TRANSACTION_GRAPH_TOOL',
        file: workflowDefaultsPath,
        tools: retired,
        message: `Retired transaction_graph_* reference(s) found: ${retired.join(', ')}`,
      })
    }
    checks.workflowToolDefaults = {
      file: workflowDefaultsPath,
      toolCount: coreToolMap.size,
      roleCount: Object.keys(coreRolesStrategy).length,
      nativeOriginCount: nativeOrigins.length,
      retiredReferences: retired,
    }
  }

  // 2. Validate UnitFlowCore/engine/policies/roles.json
  if (!fs.existsSync(rolesPath)) {
    errors.push({ code: 'MISSING_FILE', file: rolesPath, message: 'UnitFlowCore roles.json not found' })
  } else {
    const { raw, data } = readJsonChecked(rolesPath)
    const nativeHits = []
    const unknownHits = []
    const strategyMismatches = []
    const rolesObj = data.roles ?? {}
    for (const [roleId, def] of Object.entries(rolesObj)) {
      const ids = def?.tools?.ids ?? []
      const mode = def?.tools?.mode
      if (Object.hasOwn(coreRolesStrategy, roleId) && mode !== coreRolesStrategy[roleId]) {
        strategyMismatches.push({ role: roleId, rolesJson: mode, workflowDefaults: coreRolesStrategy[roleId] })
      }
      for (const toolId of ids) {
        if (DSH_NATIVE_TOOL_SET.has(toolId)) nativeHits.push({ role: roleId, tool: toolId })
        if (coreToolMap.size > 0 && !coreToolMap.has(toolId)) unknownHits.push({ role: roleId, tool: toolId })
      }
    }
    if (nativeHits.length > 0) {
      errors.push({
        code: 'CORE_ROLES_HAS_DSH_NATIVE_TOOLS',
        file: rolesPath,
        hits: nativeHits,
        message: `UnitFlowCore roles.json must contain zero DSH native tools (${nativeHits.length} found)`,
      })
    }
    if (unknownHits.length > 0) {
      errors.push({
        code: 'CORE_ROLES_UNKNOWN_TOOLS',
        file: rolesPath,
        hits: unknownHits,
        message: `UnitFlowCore roles.json references tools missing from workflow-tool-defaults.json (${unknownHits.length} found)`,
      })
    }
    if (strategyMismatches.length > 0) {
      errors.push({
        code: 'CORE_ROLE_STRATEGY_MISMATCH',
        file: rolesPath,
        mismatches: strategyMismatches,
        message: 'Role tool mode in roles.json disagrees with workflow-tool-defaults.json',
      })
    }
    const retired = findRetiredReferences(raw)
    if (retired.length > 0) {
      errors.push({
        code: 'RETIRED_TRANSACTION_GRAPH_TOOL',
        file: rolesPath,
        tools: retired,
        message: `Retired transaction_graph_* reference(s) found: ${retired.join(', ')}`,
      })
    }
    checks.coreRoles = {
      file: rolesPath,
      roleCount: Object.keys(rolesObj).length,
      nativeToolHits: nativeHits.length,
      retiredReferences: retired,
    }
  }

  // 3. Validate dsh-unitflow/policies/dsh-native-tool-defaults.json (if present)
  let dshNativeMap = new Map()
  if (fs.existsSync(dshNativeDefaultsPath)) {
    const { raw, data } = readJsonChecked(dshNativeDefaultsPath)
    const entries = Array.isArray(data.nativeTools) ? data.nativeTools : data.catalog
    dshNativeMap = collectCatalogMap(entries, errors, dshNativeDefaultsPath)
    const missingRequired = REQUIRED_DSH_NATIVE_TOOLS.filter(id => !dshNativeMap.has(id))
    if (missingRequired.length > 0) {
      errors.push({
        code: 'DSH_NATIVE_DEFAULTS_MISSING_REQUIRED_TOOLS',
        file: dshNativeDefaultsPath,
        tools: missingRequired,
        message: `dsh-native-tool-defaults.json is missing required tool(s): ${missingRequired.join(', ')}`,
      })
    }
    const pairMismatches = []
    for (const [officeId, documentId] of REQUIRED_OFFICE_DOCUMENT_PAIRS) {
      const office = dshNativeMap.get(officeId)
      const doc = dshNativeMap.get(documentId)
      if (office && doc && JSON.stringify(office.roles) !== JSON.stringify(doc.roles)) {
        pairMismatches.push({ office: officeId, officeRoles: office.roles, document: documentId, documentRoles: doc.roles })
      }
    }
    if (pairMismatches.length > 0) {
      errors.push({
        code: 'DSH_OFFICE_DOCUMENT_PARITY_MISMATCH',
        file: dshNativeDefaultsPath,
        mismatches: pairMismatches,
        message: 'office_* and document_* aliases must grant identical roles in dsh-native-tool-defaults.json',
      })
    }
    if (data.nativeRoleDefaults && typeof data.nativeRoleDefaults === 'object') {
      const roleDefaultMismatches = []
      for (const [roleId, patch] of Object.entries(data.nativeRoleDefaults)) {
        const list = new Set(Array.isArray(patch?.add) ? patch.add : [])
        for (const [officeId, documentId] of REQUIRED_OFFICE_DOCUMENT_PAIRS) {
          if (list.has(officeId) !== list.has(documentId)) {
            roleDefaultMismatches.push({ role: roleId, office: officeId, document: documentId })
          }
        }
      }
      if (roleDefaultMismatches.length > 0) {
        errors.push({
          code: 'DSH_NATIVE_ROLE_DEFAULTS_PARITY_MISMATCH',
          file: dshNativeDefaultsPath,
          mismatches: roleDefaultMismatches,
          message: 'office_* and document_* must appear symmetrically in nativeRoleDefaults',
        })
      }
    }
    const retired = findRetiredReferences(raw)
    if (retired.length > 0) {
      errors.push({
        code: 'RETIRED_TRANSACTION_GRAPH_TOOL',
        file: dshNativeDefaultsPath,
        tools: retired,
        message: `Retired transaction_graph_* reference(s) found: ${retired.join(', ')}`,
      })
    }
    checks.dshNativeToolDefaults = {
      present: true,
      file: dshNativeDefaultsPath,
      toolCount: dshNativeMap.size,
      missingRequired,
      pairMismatches,
      retiredReferences: retired,
    }
  } else {
    warnings.push({
      code: 'DSH_NATIVE_DEFAULTS_ABSENT',
      file: dshNativeDefaultsPath,
      message: 'dsh-native-tool-defaults.json not present yet; skipped DSH native catalog checks',
    })
    checks.dshNativeToolDefaults = { present: false, file: dshNativeDefaultsPath }
  }

  // 4. Scan ALL policy JSON files across both policy directories for retired transaction_graph_* references
  const policyFilesScanned = []
  const alreadyChecked = new Set([rolesPath, workflowDefaultsPath, dshNativeDefaultsPath])
  for (const dir of [corePoliciesDir, adapterPoliciesDir]) {
    if (!fs.existsSync(dir)) continue
    for (const name of fs.readdirSync(dir).sort()) {
      if (!name.endsWith('.json')) continue
      const full = path.join(dir, name)
      policyFilesScanned.push(full)
      if (alreadyChecked.has(full)) continue
      const raw = fs.readFileSync(full, 'utf8')
      const retired = findRetiredReferences(raw)
      if (retired.length > 0) {
        errors.push({
          code: 'RETIRED_TRANSACTION_GRAPH_TOOL',
          file: full,
          tools: retired,
          message: `Retired transaction_graph_* reference(s) found in ${path.basename(full)}: ${retired.join(', ')}`,
        })
      }
    }
  }
  checks.retiredToolScan = { scannedFiles: policyFilesScanned.length }

  // 5. Optional installed DSH native tool inventory coverage check
  let inventory = null
  if (includeInventory) {
    inventory = inventoryInstalledDshTools()
    if (inventory.available && dshNativeMap.size > 0) {
      const unclassified = inventory.native.filter(id => !dshNativeMap.has(id) && !coreToolMap.has(id))
      inventory.unclassified = unclassified
      if (inventory.unparsed.length > 0) {
        errors.push({
          code: 'UNPARSED_NATIVE_DSH_TOOLS',
          unparsed: inventory.unparsed,
          message: `Failed to parse ${inventory.unparsed.length} installed DSH native tool definition(s)`,
        })
      }
      if (unclassified.length > 0) {
        errors.push({
          code: 'UNCLASSIFIED_NATIVE_DSH_TOOLS',
          tools: unclassified,
          message: `Installed DSH native tool(s) unclassified in dsh-native-tool-defaults.json: ${unclassified.join(', ')}`,
        })
      }
    }
  }

  return {
    ok: errors.length === 0,
    coreRoot,
    adapterRoot,
    checks,
    ...(inventory ? { inventory } : {}),
    warnings,
    errors,
  }
}

function usage() {
  return [
    'Usage: node scripts/check-role-tools.mjs [options]',
    '',
    'Validates UnitFlowCore and dsh-unitflow role-tool policy boundaries.',
    '',
    'Options:',
    '  --core-dir <path>      Override UnitFlowCore directory',
    '  --adapter-dir <path>   Override dsh-unitflow directory',
    '  --inventory            Also inventory installed @deepseek-ai/* native tools',
    '  --json                 Emit JSON output',
    '  --help                 Show this help message',
  ].join('\n')
}

function parseArgs(argv) {
  const opts = { coreRoot: undefined, adapterRoot: undefined, includeInventory: false, json: false, help: false }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--help' || arg === '-h') opts.help = true
    else if (arg === '--json') opts.json = true
    else if (arg === '--inventory') opts.includeInventory = true
    else if (arg === '--core-dir' || arg.startsWith('--core-dir=')) {
      opts.coreRoot = path.resolve(arg === '--core-dir' ? argv[++i] : arg.slice('--core-dir='.length))
    } else if (arg === '--adapter-dir' || arg.startsWith('--adapter-dir=')) {
      opts.adapterRoot = path.resolve(arg === '--adapter-dir' ? argv[++i] : arg.slice('--adapter-dir='.length))
    } else {
      throw new Error(`Unknown argument: ${arg}`)
    }
  }
  return opts
}

function main(argv) {
  const opts = parseArgs(argv)
  if (opts.help) {
    process.stdout.write(usage() + '\n')
    return 0
  }
  const report = checkRoleTools(opts)
  if (opts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n')
  } else {
    process.stdout.write(`[check-role-tools] status=${report.ok ? 'PASS' : 'FAIL'} errors=${report.errors.length} warnings=${report.warnings.length}\n`)
    for (const warn of report.warnings) {
      process.stdout.write(`  WARN  [${warn.code}] ${warn.message}\n`)
    }
    for (const err of report.errors) {
      process.stderr.write(`  ERROR [${err.code}] ${err.file ?? ''}: ${err.message}\n`)
    }
  }
  return report.ok ? 0 : 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (error) {
    process.stderr.write((error?.message ?? String(error)) + '\n')
    process.exitCode = 1
  }
}
