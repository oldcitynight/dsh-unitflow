# SPDX-License-Identifier: GPL-3.0-only
"""Adapter launcher. Run with the system interpreter in isolated, no-site mode."""
import ctypes as C
import errno
import json
import os
import sys
import shutil

libc = C.CDLL(None, use_errno=True)
sec = C.CDLL("libseccomp.so.2", use_errno=True)
sec.seccomp_init.restype = C.c_void_p
sec.seccomp_syscall_resolve_name.argtypes = [C.c_char_p]
sec.seccomp_rule_add.argtypes = [C.c_void_p, C.c_uint32, C.c_int, C.c_uint]
sec.seccomp_export_bpf.argtypes = [C.c_void_p, C.c_int]
sec.seccomp_load.argtypes = [C.c_void_p]
sec.seccomp_release.argtypes = [C.c_void_p]


def checked(status):
    if status < 0:
        raise OSError(C.get_errno() or -status, "sandbox policy setup failed")
    return status


def syscall(name, *args):
    nr = sec.seccomp_syscall_resolve_name(name.encode())
    if nr < 0:
        raise RuntimeError("missing syscall " + name)
    return checked(libc.syscall(nr, *args))


def restrict_legacy_truncation(ctx):
    # ABI 1/2 can authorize a write-open, but cannot check a read-open that
    # also requests truncation. openat2 keeps its flags in an indirect struct.
    class ArgComparison(C.Structure):
        _fields_ = [("arg", C.c_uint), ("op", C.c_int), ("mask", C.c_uint64), ("value", C.c_uint64)]

    add = sec.seccomp_rule_add_array
    add.argtypes = [C.c_void_p, C.c_uint32, C.c_int, C.c_uint, C.POINTER(ArgComparison)]
    for name, index in [(b"open", 1), (b"openat", 2)]:
        nr = sec.seccomp_syscall_resolve_name(name)
        if nr >= 0:
            comparison = ArgComparison(index, 7, os.O_ACCMODE | os.O_TRUNC, os.O_TRUNC)  # SCMP_CMP_MASKED_EQ
            checked(add(ctx, 0x50000 | errno.EPERM, nr, 1, C.byref(comparison)))
    nr = sec.seccomp_syscall_resolve_name(b"openat2")
    if nr >= 0:
        checked(sec.seccomp_rule_add(ctx, 0x50000 | errno.ENOSYS, nr, 0))


def seccomp(backend, arch=None, abi=None):
    ctx = sec.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW, native arch only
    if not ctx:
        raise MemoryError()
    deny = ("mount umount2 pivot_root fsopen fsconfig fsmount open_tree move_mount "
            "mount_setattr ptrace process_vm_readv process_vm_writev pidfd_getfd "
            "open_by_handle_at bpf userfaultfd perf_event_open keyctl add_key request_key "
            "io_uring_setup io_uring_enter io_uring_register unshare setns")
    if backend == "landlock":
        # Landlock does not mediate these metadata operations.
        deny += (" chown fchown fchownat lchown "
                 "chmod fchmod fchmodat fchmodat2 "
                 "utime utimes futimesat utimensat utimensat_time64 "
                 "setxattr lsetxattr fsetxattr "
                 "removexattr lremovexattr fremovexattr setxattrat removexattrat "
                 "name_to_handle_at quotactl quotactl_fd fanotify_init")
        if abi < 3:
            # Before ABI 3 pathname truncation is outside Landlock mediation.
            deny += " truncate truncate64"
    try:
        if arch:
            sec.seccomp_arch_resolve_name.argtypes = [C.c_char_p]
            sec.seccomp_arch_resolve_name.restype = C.c_uint32
            sec.seccomp_arch_native.restype = C.c_uint32
            sec.seccomp_arch_add.argtypes = sec.seccomp_arch_remove.argtypes = [C.c_void_p, C.c_uint32]
            target = sec.seccomp_arch_resolve_name(arch.encode())
            if not target:
                raise ValueError("unknown BPF architecture")
            if target != sec.seccomp_arch_native():
                checked(sec.seccomp_arch_add(ctx, target))
                checked(sec.seccomp_arch_remove(ctx, sec.seccomp_arch_native()))
        for name in deny.split():
            nr = sec.seccomp_syscall_resolve_name(name.encode())
            if nr >= 0:
                checked(sec.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, nr, 0))
        if backend == "landlock":
            if abi < 3:
                restrict_legacy_truncation(ctx)
            checked(sec.seccomp_load(ctx))
        else:
            fd = os.memfd_create("unitflow-seccomp", 0)
            checked(sec.seccomp_export_bpf(ctx, fd))
            os.lseek(fd, 0, os.SEEK_SET)
            os.set_inheritable(fd, True)
            return fd
    finally:
        sec.seccomp_release(ctx)


def ruleset_attributes(abi):
    if abi < 1:
        raise RuntimeError("Landlock ABI 1 or later required")
    handled_fs = (1 << 13) - 1
    for version, bit in [(2, 13), (3, 14), (5, 15)]:
        if abi >= version:
            handled_fs |= 1 << bit
    # No network restrictions requested. IPC and signal scopes arrived in v6.
    return (C.c_uint64 * 3)(handled_fs, 0, 3 if abi >= 6 else 0)


def landlock(policy):
    workspace = os.path.realpath(policy["workspace"])
    def roots(paths):
        return list(dict.fromkeys(root for p in paths for root in (os.path.abspath(p), os.path.realpath(p))))

    denied = roots([*policy["denied"], *policy.get("absentDirectories", [])])
    storage = roots(policy["storage"])
    if policy["mode"] == "danger-full-access" and not policy.get("protect") and not (storage or denied):
        return

    def beneath(base, target):
        return os.path.commonpath([base, target]) == base

    if any(beneath(workspace, root) for root in denied + storage) or any(beneath(root, workspace) for root in denied):
        raise RuntimeError("Landlock cannot grant workspace access while excluding a nested or overlapping private path")
    abi = syscall("landlock_create_ruleset", 0, 0, 1)
    min_abi = policy.get("minAbi")
    if min_abi is not None and abi < int(min_abi):
        raise RuntimeError("Landlock ABI " + str(min_abi) + " or later required (kernel ABI " + str(abi) + ")")
    attr = ruleset_attributes(abi)
    rules = syscall("landlock_create_ruleset", C.byref(attr), C.sizeof(attr), 0)
    read = 1 | 4 | 8
    write = read | 2 | 16 | 32 | 128 | 256 | 512 | 1024 | 4096 | 8192 | 16384

    def private(target):
        return any(beneath(root, target) for root in denied) or (
            any(beneath(root, target) for root in storage) and not beneath(workspace, target))
    def grant(target, rights, best_effort=False):
        if not os.path.exists(target):
            return
        target = os.path.realpath(target)
        if private(target):
            return
        if any(beneath(target, root) for root in denied + storage):
            # Landlock rights are inherited. Never grant an ancestor of a secret.
            # Ignore symlinks and verify each eventual grant by descriptor.
            with os.scandir(target) as children:
                for child in children:
                    if not child.is_symlink():
                        grant(child.path, rights, best_effort=True)
            return
        flags = os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW
        try:
            fd = os.open(target, flags)
        except OSError as error:
            if best_effort and error.errno in (errno.ENOENT, errno.EACCES, errno.EPERM):
                return
            raise
        try:
            pinned = os.readlink("/proc/self/fd/" + str(fd))
            if pinned != target or private(pinned):
                raise RuntimeError("grant target changed")
            if not os.path.isdir(target):
                rights &= 1 | 2 | 4 | 16384
            rule = (C.c_uint64 * 2)(rights & attr[0], fd)
            syscall("landlock_add_rule", rules, 1, C.byref(rule), 0)
        finally:
            os.close(fd)
    try:
        if policy["mode"] == "danger-full-access":
            grant("/", write)
        for target in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc/self", *policy.get("readPaths", [])]:
            grant(target, read)
        for target in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"]:
            grant(target, read | (2 if target == "/dev/null" else 0))
        # Never grant the shared temp tree over a private descendant.
        if not any(beneath("/tmp", root) for root in denied + storage):
            grant("/tmp", write if policy["mode"] != "read-only" else read)
        program = shutil.which(sys.argv[3])
        if program and os.path.isfile(program):
            grant(program, read)
        grant(workspace, read if policy["mode"] == "read-only" else write)
        checked(libc.prctl(38, 1, 0, 0, 0))  # PR_SET_NO_NEW_PRIVS
        syscall("landlock_restrict_self", rules, 0)
        seccomp("landlock", abi=abi)
    finally:
        os.close(rules)


def main():
    backend = sys.argv[1]
    if backend == "--landlock-abi":
        print(syscall("landlock_create_ruleset", 0, 0, 1))
        return
    if backend == "--export-bwrap-bpf":
        with os.fdopen(seccomp("bwrap", sys.argv[2]), "rb") as source:
            sys.stdout.buffer.write(source.read())
        return
    if backend == "bwrap":
        fd = seccomp(backend)
        os.execv("/usr/bin/bwrap", ["bwrap", "--seccomp", str(fd), *sys.argv[2:]])
    if backend != "landlock":
        raise ValueError("unknown backend")
    policy = json.loads(sys.argv[2])
    for name in policy.get("excluded", []):
        os.environ.pop(name, None)
    landlock(policy)
    os.execvpe(sys.argv[3], sys.argv[3:], os.environ)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        print("unitflow sandbox:", error, file=sys.stderr)
        sys.exit(125)
