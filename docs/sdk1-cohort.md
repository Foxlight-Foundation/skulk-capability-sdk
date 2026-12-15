# SDK1 package and host cohort

The SDK1 author contract is frozen. Python/TypeScript **1.0.4** and author tools
**0.2.5** are [published](https://github.com/Foxlight-Foundation/skulk-capability-sdk/releases/tag/v1.0.4).
Native kernel **0.7.2** is [published separately](https://github.com/Foxlight-Foundation/skulk-capability-sdk/releases/tag/native-v0.7.2)
for macOS ARM64, glibc Linux x86_64/ARM64 and Windows x86_64. Skulk **2.5.0** is
the first stable release with the SDK1 host, and it bundles native 0.7.2. Store
capabilities built on SDK 1.0.4 run on owner **0.18.3**, signed and published
through the Store. Package publication does not qualify a particular
installation: OS-service setup and host qualification remain separate gates.

| Component | SDK1 target | Current boundary |
| --- | --- | --- |
| Python SDK | `1.0.4` | Adds public local IPC helpers (`skulk_capability_sdk.ipc`) |
| TypeScript SDK | `1.0.4` | Native addon and matching Python credential-helper cohort |
| Author tools | `0.2.5` | Positive native 0.7.2 receipt; identical `bundle.pyz` bytes on Windows and POSIX |
| Native Python/Node bindings | `0.7.2` | Published on macOS ARM64, glibc Linux x86_64/ARM64 and Windows x86_64 |
| Selected managed Node | `22.23.5` | Exact archive, executable and license identities on all four platforms |
| Owner runtime | `0.18.3` | Signed Store closure; public recipes published only for `0.18.2` (SDK 1.0.2, native 0.7.1) |
| Skulk host | Skulk `2.5.0` or later | First stable SDK1 host; normal install, service and caller qualification required |
| Model-free reference | `0.2.3` | Published signed model-free reference; earlier inputs preserved |

Start with the [public SDK1 package quickstart](native-public-quickstart.md) and
[matched runtime acquisition recipes](native-runtime-acquisition.md). The earlier
[preview quickstart](native-preview-quickstart.md) and
[preview recipes](native-preview-runtime-acquisition.md) retain their original
SDK16/native7/owner8 package identities. Do not mix those inputs with SDK1 apps.

## Work from source without a host

From a reviewed checkout of this public repository:

```sh
uv sync --frozen --all-packages --no-editable --group native-runtime
AUTHOR="$PWD/.venv/bin/skulk-cap"
"$AUTHOR" init --native --language python --name example ./example
cd example
"$AUTHOR" run --native
```

Use the author environment's absolute `skulk-cap` executable when changing
directories, as shown in the [native author guide](native-authoring.md).
Local creation, run, debug, watch, all four I/O modes and media need no model,
GPU, fleet, provider account or Foxlight account. TypeScript additionally needs
its explicitly selected Node runtime and package build; see the
[TypeScript guide](typescript-authoring.md).

Managed installation requires an explicitly trusted matching owner/runtime and
compatible Core. Package installation does not create a caller key, authorize
external processing, supply credentials or grant execution authority.

## Supported contract boundaries

Python and TypeScript share native setup, readiness, settings, declared credential
reads, unary/server/client/bidirectional I/O, invocation-scoped clients/discovery,
durable inference jobs and cancellation ownership. `CapabilityClient` supplies
exact descriptors, authorized reads and inert proposals. Preparing a proposal
does not approve or execute it.

Existing governed Python consumers retain protocol-four/runtime-two interfaces.
Native managed/2 composition admits read/inference work. An SDK dependency update
does not convert a legacy application to managed/2 or enable native provisioning.
Routing and application-specific policy remain separate from these SDK APIs.

Python 3.13 and all four named native artifact families pass the SDK's package
checks. Node authoring supports 22.18+ within the Node 22 line; managed packages
select 22.23.5. Local author sessions run on macOS and Linux only; on Windows,
author tools 0.2.5 install and build but refuse `run`, `watch`, `debug` and
`invoke`. Keep historical descriptors, journals, signed records and release
assets attached to their actual versions.

## Windows x86_64 and 1.0.2 to 1.0.4

SDK 1.0.2 added the Windows x86_64 native kernel and Python SDK: named-pipe local
IPC, NTFS owner and SYSTEM access control, `LockFileEx` storage custody and
Windows Credential Manager reads. SDK 1.0.3 added the Windows TypeScript SDK and
the Windows Node 22.23.5 runtime wheel. SDK 1.0.4 exports the local IPC helpers
through `skulk_capability_sdk.ipc` and makes `capability-build` write the same
`bundle.pyz` bytes on Windows and POSIX. All fourteen frozen contract profile
digests are unchanged, and issued 1.0.0 to 1.0.3 packages, tools 0.2.0 to 0.2.4
and native 0.7.0 to 0.7.1 remain immutable.

Skulk 2.5.0 release qualification installed a Store capability built on SDK
1.0.4, owner 0.18.3 and native 0.7.2 (Video Studio 0.2.0) from the Store and
ran it on Windows x86_64, Linux and macOS. That is
evidence for one capability on those hosts, not general qualification of every
application or of Windows hosting.

## Terminal-publication patch

With concurrency one, a host can receive a completed result and immediately send
the next request while the native send is still settling locally. SDK `1.0.0`
could count that cleaned invocation as busy and close the control connection.
The `1.0.1` patch joins only terminal publication before admitting the next call.
Generation and resource cleanup still hold capacity, late delegated replies keep
their correlation, and shutdown retains ownership of each send. Real native IPC
regressions force this interleave in Python and TypeScript without sleeps.
Published `1.0.0` packages, native `0.7.0` artifacts and prior signed inputs remain
unchanged. This patch does not change contract profiles or authorize execution.

## Current limitations

The TypeScript setup bridge still has a 64 KiB JSON/copy bound where the native
startup contract permits 256 KiB. Keep startup records within the smaller bound
until [SDK issue 52](https://github.com/Foxlight-Foundation/skulk-capability-sdk/issues/52)
is resolved; unrestricted large-startup parity is not qualified. Task routing is
outside this release's qualified contract. No public runtime recipe yet matches
SDK 1.0.4 and native 0.7.2; the [runtime recipes](native-runtime-acquisition.md)
still acquire the owner 0.18.2 closure.
