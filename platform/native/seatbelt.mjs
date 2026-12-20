// SPDX-License-Identifier: GPL-3.0-only
import koffi from 'koffi'
const [profile, ...argv] = process.argv.slice(2)
try {
  let sandbox
  try { sandbox = koffi.load('/usr/lib/system/libsystem_sandbox.dylib') }
  catch { sandbox = koffi.load('/usr/lib/libSystem.B.dylib') }
  const init = sandbox.func('int sandbox_init(const char *profile, uint64_t flags, _Out_ void **errorbuf)')
  const freeError = sandbox.func('void sandbox_free_error(void *errorbuf)')
  const error = [null]
  if (init(profile, 0, error) !== 0) {
    try { throw Error(error[0] ? koffi.decode(error[0], 'char', -1) : 'sandbox_init failed') }
    finally { if (error[0]) freeError(error[0]) }
  }
  const exec = koffi.load('/usr/lib/libSystem.B.dylib').func('int execvp(const char *file, const char **argv)')
  exec(argv[0], [...argv, null])
  throw Error('execvp failed')
} catch (error) { console.error('unitflow sandbox:', error.message); process.exitCode = 125 }
