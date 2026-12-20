# `dsh-unitflow`

Linux (including WSL), Windows and macOS adapter package connecting [`unitflow-core`](https://github.com/oldcitynight/UnitFlowCore) (Host Protocol v1) to DeepSeek Harness (DSH) across all 10 DSH compatibility lines (`0.1.7-rc.2` through `0.2.3-alpha.3`).

## Platform requirements

The platform entry point is `dsh-unitflow/platform`. Direct keeps DSH's tool registration, permissions, timeouts and subprocess lifecycle. The adapter inspects the host sandbox first. A confined process must pass launch, workspace-write and denial probes for the effective policy. An unavailable configuration raises `DIRECT_SANDBOX_UNAVAILABLE` with each attempted backend and its reason.

| OS | Independent process backends in order | Execution lease |
| --- | --- | --- |
| Linux / WSL | Bubblewrap with seccomp (`full`), then Landlock with seccomp (`full` on kernel ABI 6 or later with signal/abstract-UNIX-socket scoping; `partial` on ABI 1–5 without signal/IPC scoping). x64 and arm64 include native-architecture cBPF for Bubblewrap. Other architectures and the Landlock launcher use system Python 3 and libseccomp. | `flock`, then exclusive owner file |
| Windows | Microsoft Execution Containers ProcessContainer, LPAC with a kill-on-close Job Object, then a restricted token with Low Integrity workspace label, private-root deny ACEs and a Job Object. The latter two compile and cache a native Win32 launcher via inbox .NET Framework `csc.exe` (falling back to PowerShell `-ExecutionPolicy Bypass -EncodedCommand` if needed) and Win32 APIs. | SQLite Windows VFS byte-range lock, then exclusive owner file |
| macOS | `sandbox_init` through Koffi, then `/usr/bin/sandbox-exec`, then a signed App Sandbox helper with a workspace bookmark. | `flock` if installed, then exclusive owner file |

Keep the workflow store outside the granted workspace. POSIX stores use directory mode `0700` and file mode `0600`. On Windows, provision the store on a volume with ACL enforcement and restrict its inherited DACL to the workflow owner and trusted administrators. Native launch depends on the effective volume, account, DSH services and OS capabilities. Landlock uses additive rules and rejects layouts where private descendants prevent the requested workspace writes. Windows ACL launches journal temporary per-invocation ACEs in the private store and recover interrupted grants on the next launch.

The optional MXC SDK requires a supported ProcessContainer deployment. The adapter supplies explicit filesystem grants, denies and child environment. [Microsoft SDK prerequisites](https://learn.microsoft.com/en-us/windows/apps/develop/mxc/quickstart)

The last macOS tier requires an operator-signed `platform/native/app-sandbox-helper` built from `AppSandboxHelper.swift` with the supplied entitlements. The trusted macOS application supplies app-scoped security bookmarks for the exact workspace, with the corresponding access level, at `.unitflow-bookmarks/read-only.bookmark` (created with `.securityScopeAllowOnlyReadAccess`; verified read-only by the helper before child launch) and `.unitflow-bookmarks/workspace-write.bookmark` in the private store (`danger-full-access` is rejected). The launcher passes the selected bookmark on descriptor 3 and closes it before starting the workload.

`compat/lines.json` pins the DSH host contract per slot. Each published tarball carries its target OS list, sandbox order and lease policy in `DSH-COMPATIBILITY.json`. Packaging checks and simulated OS tests establish artifact coverage. Native sandbox acceptance requires execution on that OS.

## Architecture

`dsh-unitflow` carries **zero core workflow business logic**. All recursive unit-graph semantics, supervision, revision, blockage handling, context budgeting, durable execution loop, checkpointing, role policy registries, and lifecycle orchestration live strictly inside `unitflow-core`.

`dsh-unitflow` provides only the thin DSH-specific integration layer:

- **Host Protocol v1 Adapter (`adapter/`)**:
  - `dsh-host.mjs`: Assembles and validates (`bindHost`) the 5 irreducible ports (`storage`, `llm`, `tools`, `workspace`, `session`) plus optional `ui` and `env` ports.
  - `storage-adapter.mjs`, `blob-store.mjs`, `sqlite-journal-store.mjs`: Bridges `StoragePort` onto DSH's `workflow.sqlite` / private `files` store, `TrackedGraphStore` witness recovery, artifact evidence verification, and cross-platform execution leases.
  - `llm-adapter.mjs`: Bridges `LlmPort` onto DSH direct HTTP/SSE wire transport, DeepSeek account/API-key auth, reasoning policy resolution, token metering, and transport retry.
  - `tools-adapter.mjs`: Exposes DSH's native tool catalog (`policies/dsh-native-tool-defaults.json`, `policies/tool-errors.json`), Era 1/2/3 native execution scopes (`direct-runtime.mjs`), native preplanning (`preplanning.mjs`), and `O_NOFOLLOW`/TOCTOU-verified workspace reads (`WorkspacePort`).
  - `session-adapter.mjs`: Bridges `SessionPort`, `UiPort`, and `EnvPort` onto Cordis sessions, `ExecutionOutput`, `RequestPerformance`, and live profile unit limits.
- **Cordis Bootstrap & Hooks (`index.mjs`, `interaction.mjs`, `control-tools.mjs`, `host/`, `interop.mjs`)**:
  - `index.mjs`: Ultra-thin Cordis plugin bootstrap providing `unitFlowHost`, role/flow registries, `dynamicContext`, and `unitFlow`.
  - `interaction.mjs`: Thin Cordis hook binder delegating workflow lifecycle and user guidance to `UnitFlowOrchestrator`.
  - `control-tools.mjs`: Thin `ctx.tools.register` adapter over `unitflow-core`'s declarative `createControlToolSpecs`.
- **Single-Codebase DSH Compatibility Shims (`compat/dsh-shims.mjs`, `compat/lines.json`)**:
  - Isolates DSH Era 1/2/3 tool registries, `office_*` / `document_*` aliases, Cordis 4.0/4.1 retry shims, `typert` `resource` vs `lookup` RPC modes, and `appendPluginRecord` fallbacks.
- **Unified Web Client (`web/`, `client.source.mjs`, `client.js`)**:
  - Single browser bundle (`id: "dsh-unitflow"`) combining the merged graph panel (`service: "unitFlowPanel"`, `namespace: "transactionGraphView"`), execution chat/trajectory projections, native presentation folding/statistics, settings card, and vendored standalone `PartialArguments`.

## Unified Entry: `/task-graph`

`/task-graph [task description]` is the single unified human command entry for activating the full recursive unit workflow in an interactive DSH project session. Legacy standalone `transaction_graph_*` tools and separate `dsh-better-task-grapth` plugin ownership are retired.

- Unactivated sessions keep native DSH behavior, native tools, and Plan mode untouched.
- Activated sessions run independent preplanning and program-managed serial unit execution with durable checkpoints and supervision.

## Migration CLI: `dsh-unitflow-convert`

Migrate legacy two-plugin deployments (`dsh-better-task-grapth` + `dsh-dynamic-context`) offline across profiles, `cordis.patch.yml`, and both `files` and `sqlite` workflow stores:

```bash
npx dsh-unitflow-convert --profile /path/to/profile.yml --workflow-dir /path/to/workflow --dry-run
npx dsh-unitflow-convert --profile /path/to/profile.yml --workflow-dir /path/to/workflow
# Or via npm script:
npm run convert -- --help
```

- Always creates a timestamped atomic backup before modifying files.
- Preserves `storageRoot`, `directory`, and cross-host session JSONL records (`plugin:dsh-dynamic-context/*`) untouched.
- Migrates frozen release tags and active resumable checkpoints cleanly to `dsh-unitflow` + `unitflow-core`.

## 10-Line Packaging (`scripts/pack-line.mjs`)

Build and verify per-line release tarballs across all 10 DSH compatibility slots (`compat/lines.json`):

```bash
npm run build                        # Rebuild client.js
npm run build -- --check             # Verify client.js freshness
npm run check:roles                  # Offline policy & tool boundary validation
npm run pack:line -- --all --dry-run # Validate all 10 slot manifests
npm run pack:line -- --slot 1        # Pack slot 1 (0.2.2-rc.5 .. 0.2.2-rc.2)
npm run pack:line -- --all           # Pack all 10 lines + SHA256SUMS.json
```

## Native Host Patcher (`scripts/patch-native-host.mjs`)

Byte-verified SHA-256 host patcher covering all 22 supported DSH host versions across `dsh-client-ui-renderer`, `dsh-agent-preset-registry` + `dsh-app-boot` (`0.2.2-alpha.2`), and `dsh-session` (`<= 0.2.1-alpha.1`):

```bash
npm run patch:host -- --list
npm run patch:host -- --dsh-root /path/to/dsh --check
npm run patch:host -- --dsh-root /path/to/dsh --apply
npm run patch:host -- --dsh-root /path/to/dsh --revert
```

## License

GPL-3.0-only (see `LICENSE`). Vendored `PartialArguments` utility carries MIT attribution in `DSH-VALUES-LICENSE.txt`; compaction policy attribution is in `DSH-COMPACTION-LICENSE.txt`.
