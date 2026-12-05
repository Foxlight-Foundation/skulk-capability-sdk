# Changelog

## 1.0.4 — Public local IPC helpers and cross-platform bundle ZIP headers

- Export `open_local_connection`, `start_local_server`, `LocalServer`, and
  `ClientConnected` through `skulk_capability_sdk.ipc` so custom Python managed
  children and wire-contract tests use public MIT SDK interfaces across POSIX
  Unix sockets and Windows named pipes.
- Emit canonical Unix `create_system = 3` ZIP headers in `skulk-capability-tools`
  (`0.2.5`) `archive()` so Windows and POSIX `capability-build` invocations produce
  byte-identical `bundle.pyz` artifacts.

## 1.0.3 — Windows x86_64 TypeScript/Node SDK and runtime cohort

- Adopt shared native kernel `0.7.2` across macOS ARM64, glibc Linux x86_64/ARM64,
  and Windows x86_64, adding N-API private file/directory/stdin/transport-directory
  custody and free-function discovery exchange bindings while preserving all 14 frozen
  contract profile digests.
- Add `windows-x86_64` (`Node 22.23.5` `.zip` / `node.exe`) to `skulk_capability_sdk/node_cohort.json`,
  `node_runtime`, `node_application`, and `@foxlight/skulk-capability-sdk` (`1.0.3`),
  including `Scripts\python.exe` credential-helper resolution, `--config-fd 0` stdin
  startup configuration, and NTFS reparse-point/DACL custody checks.
- Advance author tools to `0.2.4` with the `0.7.2` native cohort receipt while
  retaining issued `1.0.0`, `1.0.1`, `1.0.2`, tools `0.2.0`–`0.2.3`, and native
  `0.7.0`–`0.7.1` artifacts.

## 1.0.2 — Windows x86_64 native kernel and Python SDK cohort

- Adopt shared native kernel `0.7.1` across macOS ARM64, glibc Linux x86_64/ARM64,
  and Windows x86_64 (`win_amd64`), preserving all 14 frozen contract profile digests.
- Add Windows named-pipe local IPC, NTFS owner+SYSTEM DACL and `LockFileEx` storage
  custody, and `windows_credential_manager` credential reads in the Python SDK.
- Advance author tools to `0.2.1` with the `0.7.1` native cohort receipt while
  retaining issued `1.0.0`, `1.0.1`, tools `0.2.0`, and native `0.7.0` artifacts.

## 1.0.1 — terminal-publication patch qualification

- Preserve consecutive-call admission when a result reaches the host before its
  native send settles, in both Python and TypeScript. Generation, cleanup, late
  delegated reply correlation and publication custody retain their boundaries.
- Add deterministic real-native-IPC regressions for the failing interleave.
  Issued `1.0.0` packages and native `0.7.0` artifacts remain immutable.

## 1.0.0 — package qualification

The SDK1 author contract is frozen for Python and TypeScript. Matching package
and installed-host qualification continues; see [the cohort guide](docs/sdk1-cohort.md).

- Application setup, readiness, settings, declared credentials, four I/O modes,
  invocation-scoped clients/discovery and durable inference jobs in both languages.
- Exact descriptor observations, authorized reads and inert proposals that
  preserve the original caller's permissions and cleanup ownership.
- Author tools0.2.0 and shared native0.7.0, retaining all14 existing profile
  meanings and every previously issued cohort identity.
- SDK1-compatible starter dependencies and checked package pins; reference0.2.0
  is a new SDK1 source version, preserving issued reference0.1.0.
- Maintained governed Python protocol-four/runtime-two interfaces. Native
  composition remains read/inference; proposals do not approve execution.

Native0.7.0 is published separately. Canonical SDK1/tools publication, matching
owner/runtime delivery and normal installed qualification have their own gates.
