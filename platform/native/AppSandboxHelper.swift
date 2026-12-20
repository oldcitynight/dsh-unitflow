// SPDX-License-Identifier: GPL-3.0-only
// Build and sign as app-sandbox-helper with the App Sandbox and app-scope
// bookmarks entitlements. The trusted host supplies a user-authorized bookmark
// through descriptor 3. Close it before creating the workload.
import Darwin
import Foundation
import Security

private let SANDBOX_FILTER_PATH: Int32 = 1
private let SANDBOX_CHECK_NO_REPORT: Int32 = {
    // Resolve libsystem_sandbox's exported SANDBOX_CHECK_NO_REPORT constant at
    // runtime (RTLD_DEFAULT = (void *)-2 on Darwin); fall back to Darwin's
    // canonical bitmask 0x40000000 (1 << 30).
    if let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "SANDBOX_CHECK_NO_REPORT") {
        return sym.assumingMemoryBound(to: Int32.self).pointee
    }
    return 0x40000000
}()

#if arch(arm64)
// On Darwin arm64, C variadic parameters after the 3 fixed parameters start at
// [sp+0], which matches the 9th fixed argument slot after registers x0..x7.
@_silgen_name("sandbox_check")
private func sandbox_check(
    _ pid: pid_t,
    _ operation: UnsafePointer<CChar>,
    _ type: Int32,
    _ x3: Int, _ x4: Int, _ x5: Int, _ x6: Int, _ x7: Int,
    _ path: UnsafePointer<CChar>
) -> Int32

private func sandboxCheckPath(_ operation: String, _ path: String) -> Int32 {
    return operation.withCString { op in
        path.withCString { target in
            sandbox_check(getpid(), op, SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, 0, 0, 0, 0, 0, target)
        }
    }
}
#else
@_silgen_name("sandbox_check")
private func sandbox_check(
    _ pid: pid_t,
    _ operation: UnsafePointer<CChar>,
    _ type: Int32,
    _ path: UnsafePointer<CChar>
) -> Int32

private func sandboxCheckPath(_ operation: String, _ path: String) -> Int32 {
    return operation.withCString { op in
        path.withCString { target in
            sandbox_check(getpid(), op, SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, target)
        }
    }
}
#endif

struct Policy: Decodable {
    let workspace: String
    let privateRoots: [String]
    let mode: String
    let readPaths: [String]?
    let locations: [String]?
    let privateFiles: [String]?
}

func run() throws {
    let args = Array(CommandLine.arguments.dropFirst())
    guard args.count >= 4, args[0] == "--policy-json", args[2] == "--",
          let task = SecTaskCreateFromSelf(nil),
          (SecTaskCopyValueForEntitlement(task, "com.apple.security.app-sandbox" as CFString, nil) as? Bool) == true
    else { throw NSError(domain: "Invalid signed App Sandbox launcher", code: 1) }
    let policy = try JSONDecoder().decode(Policy.self, from: Data(args[1].utf8))
    // Support read-only (verified against kernel write denial below) and
    // workspace-write; danger-full-access cannot be expressed via a workspace bookmark.
    guard policy.mode == "read-only" || policy.mode == "workspace-write" else {
        throw NSError(domain: "UnitFlow", code: 6, userInfo: [NSLocalizedDescriptionKey:
            "App Sandbox bookmarks support read-only and workspace-write only. Cannot enforce mode " + policy.mode])
    }
    let input = FileHandle(fileDescriptor: 3, closeOnDealloc: false)
    let bookmark = input.readDataToEndOfFile()
    input.closeFile()
    guard !bookmark.isEmpty && bookmark.count <= 1048576 else {
        throw NSError(domain: "Invalid workspace bookmark", code: 5)
    }
    var stale = false
    let granted = try URL(resolvingBookmarkData: bookmark, options: [.withSecurityScope, .withoutUI],
                          relativeTo: nil, bookmarkDataIsStale: &stale)
    let canonicalGrant = granted.resolvingSymlinksInPath().standardizedFileURL
    let rawWorkspace = URL(fileURLWithPath: policy.workspace).standardizedFileURL.path
    let workspace = URL(fileURLWithPath: policy.workspace).resolvingSymlinksInPath().standardizedFileURL
    let workspacePath = workspace.path
    guard !stale, canonicalGrant.path == workspacePath,
          granted.startAccessingSecurityScopedResource()
    else { throw NSError(domain: "Workspace bookmark unavailable", code: 3) }
    defer { granted.stopAccessingSecurityScopedResource() }
    func trimTrailingSlash(_ p: String) -> String {
        var s = p
        while s.count > 1 && s.hasSuffix("/") { s.removeLast() }
        return s
    }
    func exactContains(_ root: String, _ target: String) -> Bool {
        let base = trimTrailingSlash(root)
        let value = trimTrailingSlash(target)
        let prefix = base.hasSuffix("/") ? base : base + "/"
        return value == base || value.hasPrefix(prefix)
    }
    func foldedContains(_ root: String, _ target: String) -> Bool {
        let base = trimTrailingSlash(root).lowercased()
        let value = trimTrailingSlash(target).lowercased()
        let prefix = base.hasSuffix("/") ? base : base + "/"
        return value == base || value.hasPrefix(prefix)
    }
    func compareInode(_ lhs: String, _ rhs: String) -> (matched: Bool, distinct: Bool) {
        var a = stat()
        var b = stat()
        let ra = stat(lhs, &a)
        let ea = errno
        let rb = stat(rhs, &b)
        let eb = errno
        if ra == 0 && rb == 0 {
            let same = a.st_dev == b.st_dev && a.st_ino == b.st_ino
            return (same, !same)
        }
        // If one path exists and its case-variant does not (ENOENT), the volume
        // is case-sensitive and the paths are distinct.
        if (ra == 0 && eb == ENOENT) || (rb == 0 && ea == ENOENT) {
            return (false, true)
        }
        return (false, false)
    }
    func pathPrefix(_ base: String, of target: String) -> String {
        let depth = base.split(separator: "/", omittingEmptySubsequences: false).count
        let parts = target.split(separator: "/", omittingEmptySubsequences: false)
        let joined = parts.prefix(depth).joined(separator: "/")
        return joined.isEmpty ? "/" : joined
    }
    func containsPath(_ root: String, _ target: String) -> Bool {
        if exactContains(root, target) { return true }
        guard foldedContains(root, target) else { return false }
        let base = trimTrailingSlash(root)
        let value = trimTrailingSlash(target)
        return compareInode(base, pathPrefix(base, of: value)).matched
    }
    func overlapsPath(_ root: String, _ target: String) -> Bool {
        if exactContains(root, target) { return true }
        guard foldedContains(root, target) else { return false }
        let base = trimTrailingSlash(root)
        let value = trimTrailingSlash(target)
        let cmp = compareInode(base, pathPrefix(base, of: value))
        // Fail closed for exclusions unless proven distinct on case-sensitive APFS.
        return cmp.matched || !cmp.distinct
    }
    func candidatePaths(_ raw: String) -> [String] {
        let url = URL(fileURLWithPath: raw)
        return [url.standardizedFileURL.path, url.resolvingSymlinksInPath().standardizedFileURL.path]
    }
    func overlapsWorkspace(_ raw: String) -> Bool {
        return candidatePaths(raw).contains(where: {
            overlapsPath(workspacePath, $0) || overlapsPath($0, workspacePath)
        })
    }
    func withinWorkspace(_ raw: String) -> Bool {
        let url = URL(fileURLWithPath: raw)
        let standardized = url.standardizedFileURL.path
        let canonical = url.resolvingSymlinksInPath().standardizedFileURL.path
        return containsPath(workspacePath, canonical) &&
            (containsPath(workspacePath, standardized) || containsPath(rawWorkspace, standardized))
    }
    for root in policy.privateRoots {
        if overlapsWorkspace(root) {
            throw NSError(domain: "UnitFlow", code: 2, userInfo: [NSLocalizedDescriptionKey:
                "App Sandbox workspace bookmark cannot exclude nested private path: " + root])
        }
    }
    for file in (policy.locations ?? []) + (policy.privateFiles ?? []) {
        if overlapsWorkspace(file) {
            throw NSError(domain: "UnitFlow", code: 9, userInfo: [NSLocalizedDescriptionKey:
                "App Sandbox workspace bookmark cannot exclude private file inside workspace: " + file])
        }
    }
    for readPath in policy.readPaths ?? [] {
        if !withinWorkspace(readPath) {
            throw NSError(domain: "UnitFlow", code: 10, userInfo: [NSLocalizedDescriptionKey:
                "App Sandbox workspace bookmark cannot grant external readPath outside workspace: " + readPath])
        }
    }
    if policy.mode == "read-only" {
        // A bookmark's filename cannot attest its rights, and access(W_OK) alone
        // can fail on a 0555 workspace root even when a writable bookmark grants
        // write access to writable descendants. Verify BOTH kernel MAC policy via
        // sandbox_check AND POSIX W_OK on the root, synthetic child, and existing
        // descendants before launching the child process.
        if access(granted.path, W_OK) == 0 || access(canonicalGrant.path, W_OK) == 0 {
            throw NSError(domain: "UnitFlow", code: 7, userInfo: [NSLocalizedDescriptionKey:
                "App Sandbox read-only bookmark grants write access; create with .securityScopeAllowOnlyReadAccess"])
        }
        let grantBase = trimTrailingSlash(canonicalGrant.path)
        let probeChild = (grantBase == "/" ? "" : grantBase) + "/.unitflow-ro-probe"
        for target in [canonicalGrant.path, granted.path, probeChild] {
            for op in ["file-write-data", "file-write-create"] {
                let rc = sandboxCheckPath(op, target)
                if rc == 0 || rc != 1 {
                    throw NSError(domain: "UnitFlow", code: 7, userInfo: [NSLocalizedDescriptionKey:
                        "App Sandbox read-only bookmark grants or failed to deny \(op) on \(target); create with .securityScopeAllowOnlyReadAccess"])
                }
            }
        }
        var queue: [(path: String, depth: Int)] = [(grantBase, 0)]
        var visited = 0
        while !queue.isEmpty && visited < 512 {
            let current = queue.removeFirst()
            guard let dp = opendir(current.path) else { continue }
            defer { closedir(dp) }
            while let entryPtr = readdir(dp) {
                if visited >= 512 { break }
                var dName = entryPtr.pointee.d_name
                let name = withUnsafePointer(to: &dName) { ptr in
                    ptr.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: dName)) {
                        String(cString: $0)
                    }
                }
                if name == "." || name == ".." { continue }
                visited += 1
                let childPath = (current.path == "/" ? "" : current.path) + "/" + name
                var st = stat()
                guard lstat(childPath, &st) == 0 else { continue }
                let fileType = st.st_mode & S_IFMT
                if fileType == S_IFLNK { continue }
                if fileType == S_IFREG || fileType == S_IFDIR {
                    if access(childPath, W_OK) == 0 || sandboxCheckPath("file-write-data", childPath) != 1 {
                        throw NSError(domain: "UnitFlow", code: 7, userInfo: [NSLocalizedDescriptionKey:
                            "App Sandbox read-only bookmark grants write access to workspace descendant \(childPath); create with .securityScopeAllowOnlyReadAccess"])
                    }
                    if fileType == S_IFDIR {
                        let subProbe = childPath + "/.unitflow-ro-probe"
                        if sandboxCheckPath("file-write-create", subProbe) != 1 {
                            throw NSError(domain: "UnitFlow", code: 7, userInfo: [NSLocalizedDescriptionKey:
                                "App Sandbox read-only bookmark grants create access in workspace descendant \(childPath); create with .securityScopeAllowOnlyReadAccess"])
                        }
                        if current.depth < 4 {
                            queue.append((childPath, current.depth + 1))
                        }
                    }
                }
            }
        }
        if access(canonicalGrant.path, R_OK) != 0 {
            throw NSError(domain: "UnitFlow", code: 8, userInfo: [NSLocalizedDescriptionKey:
                "App Sandbox read-only bookmark does not grant read access"])
        }
    }
    let process = Process()
    let executable = args[3]
    let candidates = executable.hasPrefix("/") ? [executable] :
        (ProcessInfo.processInfo.environment["PATH"] ?? "/usr/bin:/bin").split(separator: ":")
            .filter { $0.hasPrefix("/") }.map { $0 + "/" + executable }
    guard let file = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) })
    else { throw NSError(domain: "Executable unavailable", code: 4) }
    process.executableURL = URL(fileURLWithPath: file).resolvingSymlinksInPath()
    process.arguments = Array(args.dropFirst(4))
    process.standardInput = FileHandle.standardInput
    process.standardOutput = FileHandle.standardOutput
    process.standardError = FileHandle.standardError
    try process.run()
    process.waitUntilExit()
    exit(process.terminationStatus)
}
do { try run() } catch {
    FileHandle.standardError.write(Data(("unitflow sandbox: " + error.localizedDescription + "\n").utf8))
    exit(125)
}
