// SPDX-License-Identifier: GPL-3.0-only
import path from 'node:path'
import { scrubCredentials } from './credentials.mjs'

export const shellNames = ['bash', 'sh', 'pwsh', 'powershell', 'cmd']
export const isShellTool = name => shellNames.includes(name)
export function shellTool(name, platform = process.platform) {
  const id = path.win32.basename(name).toLowerCase().replace(/\.exe$/, '')
  if (!isShellTool(id)) throw new Error('Unrecognized shell: ' + name)
  return platform === 'win32' && (id === 'bash' || id === 'sh') ? 'pwsh' : id
}

export function terminalEnvironment(env = process.env, excluded = [], platform = process.platform) {
  const p = platform === 'win32' ? path.win32 : path.posix
  const windows = platform === 'win32'
  const clean = {}
  const windowsKeys = { SYSTEMDRIVE: 'SystemDrive', PATHEXT: 'PATHEXT', PROGRAMDATA: 'ProgramData',
    USERPROFILE: 'USERPROFILE', LOCALAPPDATA: 'LOCALAPPDATA', APPDATA: 'APPDATA', COMSPEC: 'ComSpec',
    SYSTEMROOT: 'SystemRoot', WINDIR: 'WINDIR' }
  for (const [key, value] of Object.entries(scrubCredentials(env, windows ? excluded : []))) {
    if (typeof value !== 'string' || (!windows && excluded.includes(key))) continue
    const name = windows ? key.toUpperCase() : key
    if (name === 'PATH') clean.PATH = value.split(p.delimiter).filter(s => p.isAbsolute(s)).join(p.delimiter)
    else if (windows && name === 'PATHEXT') clean.PATHEXT = value.split(';').filter(s => /^\.[A-Za-z0-9]+$/.test(s)).join(';')
    else if (windows && Object.hasOwn(windowsKeys, name)) clean[windowsKeys[name]] = value
    else if (/^(?:HOME|TMPDIR|TEMP|TMP|TERM|LANG|LC_[A-Z_]+|TZ|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|SSL_CERT_DIR|GOPATH|GOMODCACHE|GOCACHE|GOROOT|GOENV|GOPROXY|GOSUMDB|GONOPROXY|GONOSUMDB|GOPRIVATE|GOFLAGS|CGO_ENABLED|PYTHONPATH|VIRTUAL_ENV|CONDA_PREFIX|CARGO_HOME|RUSTUP_HOME|NODE_PATH|YARN_CACHE_FOLDER|NPM_CONFIG_CACHE|XDG_CACHE_HOME|XDG_CONFIG_HOME|XDG_DATA_HOME|XDG_RUNTIME_DIR)$/.test(name)) clean[name] = value
  }
  return clean
}

// CreateProcessW/CommandLineToArgvW argument-vector encoding.
export const windowsCommandLine = argv => argv.map(s =>
  '"' + s.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1') + '"').join(' ')
