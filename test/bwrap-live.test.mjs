// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import test from 'node:test'
import { resolveSandbox, sandboxLaunch } from '../platform/sandbox.mjs'
import { probeConfinement } from '../platform/probe.mjs'

function __ufWinSafeRm(target) {
  if (process.platform !== 'win32') {
    fs.rmSync(target, { recursive: true, force: true })
    return
  }
  const removeNow = () => {
    const walk = dir => {
      try { fs.chmodSync(dir, 0o700) } catch {}
      let entries = []
      try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
      for (const e of entries) {
        if (e.isSymbolicLink()) continue
        const p = path.join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else { try { fs.chmodSync(p, 0o600) } catch {} }
      }
    }
    const st = fs.lstatSync(target, { throwIfNoEntry: false })
    if (st && !st.isSymbolicLink()) {
      if (st.isDirectory()) walk(target)
      else { try { fs.chmodSync(target, 0o600) } catch {} }
    }
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  }
  try {
    removeNow()
  } catch (err) {
    if (err && (err.code === 'EPERM' || err.code === 'EBUSY')) {
      setTimeout(() => { try { removeNow() } catch {} }, 25).unref()
      process.once('exit', () => { try { removeNow() } catch {} })
      return
    }
    throw err
  }
}


test('live Bubblewrap probes nested storage with TMPDIR=/tmp', { skip: process.platform !== 'linux' }, async t => {
  const available = spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true'], { encoding: 'utf8' })
  if (available.error?.code === 'ENOENT' || available.stderr?.includes('No permissions to create a new namespace'))
    return t.skip('Bubblewrap user namespaces unavailable')
  assert.equal(available.status, 0, available.stderr)
  const previous = process.env.TMPDIR
  process.env.TMPDIR = '/tmp'
  t.after(() => { if (previous === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = previous })
  assert.equal(os.tmpdir(), '/tmp')
  const base = fs.mkdtempSync('/tmp/unitflow-bwrap-')
  t.after(() => __ufWinSafeRm(base))
  const workspace = path.join(base, 'project'), storage = path.join(base, 'storage'), child = path.join(storage, 'state')
  fs.mkdirSync(workspace)
  fs.mkdirSync(child, { recursive: true })
  const policy = { platform: 'linux', mode: 'workspace-write', workspace, probeRoot: child, maskFile: path.join(child, 'unused-mask'),
    protect: true, directories: [child, storage, child], locations: [], credentialParents: [], excluded: [] }
  const selected = await resolveSandbox(policy)
  assert.equal(selected.tier, 'bwrap-seccomp', JSON.stringify(selected.probes))
  await probeConfinement(policy, (challenge, argv) => sandboxLaunch('bwrap-seccomp', challenge, argv))
})
