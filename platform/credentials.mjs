// SPDX-License-Identifier: GPL-3.0-only
import os from 'node:os'
import path from 'node:path'

export function credentialFiles({ hostFile, homes = [], platform = process.platform, env = process.env, home = os.homedir() } = {}) {
  const p = platform === 'win32' ? path.win32 : path.posix
  const profile = platform === 'win32' ? env.USERPROFILE || home : home
  const config = platform === 'win32' ? [env.APPDATA, env.LOCALAPPDATA] :
    [env.XDG_CONFIG_HOME || p.join(profile, '.config'), ...(platform === 'darwin' ? [p.join(profile, 'Library', 'Application Support')] : [])]
  const dirs = [...homes, env.DSH_HOME, p.join(profile, '.dsh'), ...config.filter(Boolean).map(root => p.join(root, 'dsh'))]
  return [...new Set([hostFile, ...dirs.filter(Boolean).map(dir => p.join(dir, '.credentials.yaml'))]
    .filter(file => typeof file === 'string' && p.isAbsolute(file)))]
}

export function credentialNames(env, extra = []) {
  return new Set([...extra.filter(Boolean), ...Object.keys(env).filter(k =>
    /(?:TOKEN|PASSWD|PASSWORD|SECRET|CREDENTIAL|API_?KEY|PRIVATE_KEY|AUTH_SOCK|AUTHORIZATION|PROXY$)/i.test(k))].map(k => k.toUpperCase()))
}

export function scrubCredentials(env, extra) {
  const excluded = credentialNames(env, extra)
  return Object.fromEntries(Object.entries(env).filter(([k]) => !excluded.has(k.toUpperCase())))
}
