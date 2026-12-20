// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { pipeline } from 'node:stream/promises'
import { terminalEnvironment, windowsCommandLine } from '../terminal.mjs'
import { pathContains } from '../fs.mjs'
import { cleanupStagedPayloadFile, readWindowsOuterPayload } from './windows.mjs'

// Windows CreateProcessW lpCommandLine accepts at most 32,767 UTF-16 code units
// INCLUDING the terminating NUL ('\0'), so max command text length is 32,766.
export const MXC_MAX_COMMAND_LINE = 32766

export function assertMxcCommandLine(argv) {
  if (!Array.isArray(argv) || !argv.length || !argv.every(arg => typeof arg === 'string')) {
    throw Error('ProcessContainer requires a non-empty command vector')
  }
  const command = windowsCommandLine(argv)
  if (command.length > MXC_MAX_COMMAND_LINE) {
    throw Object.assign(
      Error(`MXC_COMMAND_TOO_LONG: Windows ProcessContainer command line exceeds CreateProcessW limit (${command.length} > ${MXC_MAX_COMMAND_LINE} UTF-16 code units)`),
      { code: 'MXC_COMMAND_TOO_LONG', length: command.length, limit: MXC_MAX_COMMAND_LINE },
    )
  }
  return command
}

async function rejectUnsupportedInput(required) {
  if (!required && !process.stdin.isTTY) {
    for await (const chunk of process.stdin) {
      if (chunk.length) throw Error('ProcessContainer cannot forward stdin')
    }
    return
  }
  throw Error('ProcessContainer cannot forward stdin')
}

async function main() {
  const rawArgs = process.argv.slice(2)
  let outerPayloadFile = null
  let outerPayloadIdentity = null
  let scratch
  try {
    let policy, argv
    if (rawArgs[0] === '--payload-file') {
      if (rawArgs.length !== 2 || !rawArgs[1]) throw Error('Expected --payload-file <path>')
      outerPayloadFile = rawArgs[1]
      ;({ policy, argv } = readWindowsOuterPayload(outerPayloadFile, identity => {
        outerPayloadIdentity = identity ?? null
      }))
      if (outerPayloadIdentity) {
        const outcome = cleanupStagedPayloadFile(outerPayloadFile, outerPayloadIdentity, { kind: 'outer' })
        if (outcome.status !== 'retry') outerPayloadIdentity = null
      }
    } else {
      const [encoded, ...rest] = rawArgs
      policy = JSON.parse(encoded)
      argv = rest
    }
    const command = assertMxcCommandLine(argv)
    if (policy.mode === 'danger-full-access') throw Error('ProcessContainer cannot provide danger-full-access')
    const mxc = await import('@microsoft/mxc-sdk/v1')
    const support = mxc.getPlatformSupport()
    if (!support.isSupported || !support.availableMethods.includes('processcontainer')) throw Error(support.reason ?? 'ProcessContainer unavailable')
    if (!mxc.spawn) await rejectUnsupportedInput(policy.requireStdin)
    const tempRoot = fs.realpathSync(os.tmpdir())
    if (pathContains(policy.workspace, tempRoot)) throw Error('ProcessContainer requires a temp directory outside the workspace')
    scratch = fs.mkdtempSync(path.join(tempRoot, 'unitflow-mxc-'))
    const environment = terminalEnvironment(process.env, policy.credentialEnvironment)
    for (const key of Object.keys(environment)) if (/^(tmp|temp|localappdata)$/i.test(key)) delete environment[key]
    const deniedPaths = [...new Set([
      ...(policy.privateRoots ?? []),
      ...(policy.stateDirectory && !pathContains(policy.workspace, policy.stateDirectory, 'win32') ? [policy.stateDirectory] : []),
    ])]
    const request = { containment: { type: 'processcontainer' }, command,
      filesystem: { readonlyPaths: [...(policy.readPaths ?? []), ...(policy.readOnly ? [policy.workspace] : [])],
        readwritePaths: [...(policy.readOnly ? [] : [policy.workspace]), scratch], deniedPaths },
      workingDirectory: process.cwd(), inheritDefaultEnvironment: false,
      environment: { ...environment, LOCALAPPDATA: scratch, TMP: scratch, TEMP: scratch } }
    if (mxc.spawn) {
      const child = await mxc.spawn(request)
      const input = child.standardInput
      try {
        if (!input) await rejectUnsupportedInput(policy.requireStdin)
        const stdout = child.standardOutput, stderr = child.standardError
        const exit = child.wait()
        // A shell can finish while the parent still has its input pipe open.
        const forwarded = input && pipeline(process.stdin, input)
        const [result] = await Promise.all([
          forwarded ? Promise.race([exit, forwarded.then(() => exit)]) : exit,
          stdout && pipeline(stdout, process.stdout, { end: false }),
          stderr && pipeline(stderr, process.stderr, { end: false }),
        ])
        process.exitCode = result.timedOut ? 124 : result.exitCode
      } finally { child.dispose() }
    } else {
      const result = await mxc.run(request)
      process.stdout.write(result.stdout)
      process.stderr.write(result.stderr)
      process.exitCode = result.timedOut ? 124 : result.exitCode
    }
  } catch (error) { console.error('unitflow sandbox:', error.message); process.exitCode = 125 }
  finally {
    if (outerPayloadIdentity && outerPayloadFile) {
      try {
        const outcome = cleanupStagedPayloadFile(outerPayloadFile, outerPayloadIdentity, { kind: 'outer' })
        if (outcome.status !== 'retry') outerPayloadIdentity = null
      } catch {}
    }
    if (scratch) fs.rmSync(scratch, { recursive: true, force: true })
  }
}

if (process.argv[1] && path.relative(process.argv[1], fileURLToPath(import.meta.url)) === '') {
  await main()
}
