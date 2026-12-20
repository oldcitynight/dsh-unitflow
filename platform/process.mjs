// SPDX-License-Identifier: GPL-3.0-only
import { spawn, spawnSync } from 'node:child_process'
import path from 'node:path'
import os from 'node:os'

export function normalizeSignal(value) {
  const name = typeof value === 'number' ? Object.keys(os.constants.signals).find(key => os.constants.signals[key] === value) :
    String(value).toUpperCase().replace(/^(?!SIG)/, 'SIG')
  if (!Object.hasOwn(os.constants.signals, name)) throw new TypeError('Unknown process signal')
  return name
}

export function spawnProcess(argv, options = {}) {
  if (!Array.isArray(argv) || !argv.length) throw new TypeError('Expected an argument vector')
  return spawn(argv[0], argv.slice(1), { ...options, shell: false, windowsHide: true, detached: process.platform !== 'win32' })
}

export function terminateTree(child, signal = 'SIGTERM') {
  if (!Number.isSafeInteger(child.pid) || child.pid <= 0 || child.exitCode != null || child.signalCode != null) return false
  if (process.platform === 'win32') {
    const tool = path.join(process.env.SystemRoot, 'System32', 'taskkill.exe')
    return spawnSync(tool, ['/PID', String(child.pid), '/T', '/F'], { timeout: 5000, windowsHide: true }).status === 0
  }
  try { process.kill(-child.pid, normalizeSignal(signal)); return true }
  catch (error) { if (error.code === 'ESRCH') return false; throw error }
}
