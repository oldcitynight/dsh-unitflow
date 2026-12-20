# UnitFlow Versioning Specification

UnitFlow uses a unified SemVer 2.0.0-compatible versioning scheme across its published packages (`unitflow-core`, `mcp-unitflow`, and all 60 host-cluster adapter archives across 6 plugins × 10 host slots).

> **Note on `unitflow-ui`**: `unitflow-ui` is a shared **source/resource repository** (`private: true`). It is **not** independently versioned, packed, or published to npm / GitHub Releases; downstream adapter repositories check out `unitflow-ui` (`main`) during CI testing and automated packaging and embed its assets directly inside their distributed artifacts.

## 1. Format

- **Host-agnostic published packages & source manifests**:
  ```text
  <MAJOR>.<MINOR>.<PATCH>-<channel><rev>
  ```
  Example: `0.1.0-rc1`, `0.19.3-rc13`, `0.1.0-release2`

- **Host-cluster adapter archives (10 fixed slots `0`–`9`)**:
  ```text
  <MAJOR>.<MINOR>.<PATCH>-<channel><rev><slot>
  ```
  Examples:
  - Initial public RC batch: **`0.1.0-rc10`** through **`0.1.0-rc19`** (`MAJOR=0`, `MINOR=1`, `PATCH=0`, `channel=rc`, `rev=1`, `slot=0..9`)
  - Multi-digit example: **`0.19.3-rc131`** (`MAJOR=0`, `MINOR=19` = 19th major line, `PATCH=3` = 4th minor line [0-indexed], `channel=rc`, `rev=13` = 13th hotfix, `slot=1` = host cluster slot 1)
  - Formal promotion example: **`0.1.0-release20`** through **`0.1.0-release29`** (`rev` inherits `rc`'s `rev + 1 = 2`, `slot=0..9`)

## 2. Segment Semantics

| Segment | Meaning | Bump Trigger |
| :--- | :--- | :--- |
| **`MAJOR`** | Formal ground-up architectural rewrite (comparable to Python 2 → Python 3). | `0` during pre-1.0 testing era; incremented only on formal ground-up rewrites. |
| **`MINOR`** | Major feature / breaking protocol line. | Breaking interface/protocol changes or introduction of major new architectural concepts. |
| **`PATCH`** | Minor compatible line (0-indexed: `.0` is the 1st minor, `.3` is the 4th). | Backwards-compatible interface additions, bug fixes, new features, routine maintenance, **and whenever the 10-slot host version cluster must be reshuffled** due to new host APIs or breaking host protocol changes. |
| **`<channel>`** | Release channel: `rc` (testing/pre-release) or `release` (formal release). | Switches from `rc` to `release` on promotion. In SemVer 2.0.0 ASCII ordering, `release* > rc*` naturally holds (`e > c`). |
| **`<rev>`** | Hotfix / build revision number within the current `MAJOR.MINOR.PATCH` line (`1`, `2`, ..., `13`, ...). | Starts at `1` for `rc`; increments on each hotfix within the same `PATCH`. On promotion to `release`, **`<rev>` inherits the previous `rc`'s `<rev> + 1`** (e.g., `rc1x` → `release2x`, `rc13x` → `release14x`). |
| **`<slot>`** | Host version-cluster slot index (`0`–`9`, fixed single trailing digit). | Always occupies the exact final digit of `<rev><slot>` (fixed 10-slot invariant makes parsing unambiguous even for multi-digit `<rev>` such as `rc131` → `rev=13, slot=1`). |

## 3. Repository Distribution Matrix (`0.1.0-rc1x`)

| Tier | Repository | Distribution | Version / Slots |
| :--- | :--- | :--- | :---: |
| Core Engine | `UnitFlowCore` (`unitflow-core`) | npm + GitHub Release | `0.1.0-rc1` |
| Shared UI Resources | `unitflow-ui` (`private: true`) | Cross-repo source checkout (`main`), embedded on pack | Unversioned resource repo |
| Level-1 MCP Host | `mcp-unitflow` | npm + GitHub Release (embeds `unitflow-ui`) | `0.1.0-rc1` |
| Level-1 Plugins | `dsh-unitflow`, `opencode-unitflow`, `pi-unitflow` | npm + GitHub Release (10-slot clusters; `opencode`/`pi` embed `unitflow-ui`) | `0.1.0-rc10` .. `0.1.0-rc19` |
| Level-2 Client Adapters | `antigravity-unitflow`, `codex-unitflow`, `chatgpt-desktop-unitflow` | GitHub Release self-contained bundles (embed core, MCP, & `unitflow-ui`) | `0.1.0-rc10` .. `0.1.0-rc19` |
