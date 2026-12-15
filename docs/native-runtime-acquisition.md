# Acquire the SDK1 native author runtime

Owner **0.18.3**, SDK **1.0.4** and kernel **0.7.2** have matching, hash-pinned
runtime recipes. Use author tools **0.2.5** from the
[public package quickstart](native-public-quickstart.md). This is the same
owner and runtime closure the current Store capabilities run. The
[SDK1 cohort](sdk1-cohort.md) separates these published inputs from final
application and Skulk-release qualification. The
[earlier preview recipes](native-preview-runtime-acquisition.md) remain available
for their original package versions.

The recipes download complete runtime wheelhouses without a private checkout,
Foxlight account, provider account, model, Rust compiler or fleet lease. The
downloaded owner has its own license, separate from the MIT SDK and author tools.
Downloading these files does not install the owner into your author environment
or grant publisher, host or caller permissions.

## Choose the binary family

Use Python 3.13 with one of these supported runtime families:

| Family / recipe file | Host | Recipe SHA256 |
| --- | --- | --- |
| `macos-arm64.json` | Apple Silicon, macOS 11+ | `cbc503595622f0fee71d7897ddba9c8c5c0e188822be4ebeedcaadd1eff1d658` |
| `linux-glibc-x86_64.json` | Linux x86_64, glibc 2.34+ | `e5e3bdcef51de7c941ab974492ff9dce4e28283a4fe58f0ce2099f1cc444ee70` |
| `linux-glibc-aarch64.json` | Linux ARM64, glibc 2.34+ | `4bb97ae65e21cf6c15bf87321d3c02038b213df65e5ad8a9fe0054741e22886c` |
| `windows-x86_64.json` | Windows x86_64, Windows 11 / Server 2025+ | `d26567fa9568157a73c34db46d046d068ae135c8800c1fb170aa00ac0d5c9ed7` |

The reviewed source copies and checksum inventory are under
[`runtime-recipes/native-owner-0.18.3`](../runtime-recipes/native-owner-0.18.3/).
The [SDK1 runtime recipe release](https://github.com/Foxlight-Foundation/skulk-capability-sdk/releases/tag/native-runtime-v0.18.3)
supplies those same four JSON files and `SHA256SUMS`. The recipe format is 2;
each file binds the exact platform, owner source, runtime identity, native ABI
cohort, wheel URLs, byte lengths and hashes.

## Download and verify a recipe

In the directory prepared by the public quickstart, choose the filename and
digest from the table. This example selects macOS ARM64:

```sh
RECIPE=macos-arm64.json
RECIPE_SHA256=cbc503595622f0fee71d7897ddba9c8c5c0e188822be4ebeedcaadd1eff1d658
BASE=https://github.com/Foxlight-Foundation/skulk-capability-sdk/releases/download/native-runtime-v0.18.3
curl --fail --location --proto '=https' --max-time 60 \
  "$BASE/$RECIPE" --output "$RECIPE"
.author-env/bin/python -I - "$RECIPE" "$RECIPE_SHA256" <<'PYTHON'
import hashlib
from pathlib import Path
import sys

if hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest() != sys.argv[2]:
    raise SystemExit("Recipe differs from the reviewed digest")
print("Recipe verified")
PYTHON
```

## Acquire the wheelhouse

Set `PLATFORM` to the chosen family without `.json`. `AUTHOR` remains the absolute
path to your public author environment's `skulk-cap` command.

```sh
PLATFORM=macos-arm64
"$AUTHOR" runtime --native --recipe "$RECIPE" --platform "$PLATFORM" \
  --output ./runtime-wheels
```

The CLI checks every anonymous HTTPS download against its reviewed size and
SHA256 before writing the wheelhouse. It refuses a nonempty output directory,
an incompatible native cohort, a platform mismatch or changed bytes. It does not
run a source build or choose a replacement version. The JSON result identifies
the platform, owner version and wheel count.

The Python reference runtime has 29 wheels on macOS, 31 on each Linux family and
30 on Windows x86_64. TypeScript applications also need the separately published
Node 22.23.5 wheel and their own compiled application asset wheel; see
[Node packaging](node-packaging.md#select-node-and-sign). Additional application
dependencies must be selected and qualified explicitly.

Continue with [native publishing](native-publishing.md) to build and sign your
application. Recipes are acquisition inputs, not a complete application feed,
publisher trust document or installation approval.

## Host and qualification scope

These inputs come from the signed model-free `foxlight.sdk-reference` 0.2.3
release, sequence 47579509572, served by the Foxlight Store. Each recipe's
release record matches the Store's signed catalog (revision 37). The recorded
build inputs are owner source `0825a56eb57b5e5d50916338366239ea698483ba`, SDK
`babecd499ad48d7b6b859f8f0ef2a5677b172595` and
[Core 04513728f](https://github.com/Foxlight-Foundation/Skulk/tree/04513728f1e180dcb5a5a0c273ff90d6d7093a34)
on `Skulk` `dev`; stable Skulk 2.5.0 contains that commit and bundles native
0.7.2. A released Skulk version must independently support the selected native
cohort before it can install the runtime. Authoring without a compiler does not
remove Core's own build and service prerequisites.

The owner's installed qualification of this runtime passed on macOS ARM64, Linux
x86_64, Linux ARM64 and Windows x86_64 before the signed release was built. The
public author CLI (`skulk-cap` 0.2.5) acquired all four wheelhouses anonymously,
each on its own platform. These receipts do not qualify application migrations,
provider-account behavior or every application built on this runtime. The
[earlier 0.18.2 recipes](../runtime-recipes/native-owner-0.18.2/) remain
published for SDK 1.0.2 and native 0.7.1.
