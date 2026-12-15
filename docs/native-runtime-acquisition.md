# Acquire the SDK1 native author runtime

The newest published runtime recipes acquire owner **0.18.2** with SDK **1.0.2**
and kernel **0.7.1**. Author tools **0.2.5** from the
[public package quickstart](native-public-quickstart.md) read them unchanged.
The wheelhouse they produce runs that 1.0.2 closure, not SDK **1.0.4** with
kernel **0.7.2**. Store releases built on SDK 1.0.4 use owner **0.18.3**, which
has no public recipe yet. The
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
| `macos-arm64.json` | Apple Silicon, macOS 11+ | `b03e4e135564a3f386608c8791a3807b039083a5e4291e13bcd02ce4f41f312f` |
| `linux-glibc-x86_64.json` | Linux x86_64, glibc 2.34+ | `d57246b3e767f78077bcde16edd7683911d39666e738d8168d80827f79637b31` |
| `linux-glibc-aarch64.json` | Linux ARM64, glibc 2.34+ | `78e73b9b1c0f240f8653580fa2ea08ae342bd82b8491ddb7bba6c003c196fabe` |
| `windows-x86_64.json` | Windows x86_64, Windows 11 / Server 2025+ | `939c4f384172dcd5e1af7e15fdcca2a91c681fe360ed3bf60b5dbec55d919de0` |

The reviewed source copies and checksum inventory are under
[`runtime-recipes/native-owner-0.18.2`](../runtime-recipes/native-owner-0.18.2/).
The [SDK1 runtime recipe release](https://github.com/Foxlight-Foundation/skulk-capability-sdk/releases/tag/native-runtime-v0.18.2)
supplies those same four JSON files and `SHA256SUMS`. The recipe format is 2;
each file binds the exact platform, owner source, runtime identity, native ABI
cohort, wheel URLs, byte lengths and hashes.

## Download and verify a recipe

In the directory prepared by the public quickstart, choose the filename and
digest from the table. This example selects macOS ARM64:

```sh
RECIPE=macos-arm64.json
RECIPE_SHA256=b03e4e135564a3f386608c8791a3807b039083a5e4291e13bcd02ce4f41f312f
BASE=https://github.com/Foxlight-Foundation/skulk-capability-sdk/releases/download/native-runtime-v0.18.2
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

These inputs come from the signed model-free `foxlight.sdk-reference` release,
sequence 47130759975, served by the Foxlight Store. The qualified host input is
[Core 3e5c45943](https://github.com/Foxlight-Foundation/Skulk/tree/3e5c459435a27b8b680eaaa351dc26cc08e5c25c),
on `Skulk` `dev`; stable Skulk 2.5.0 contains that commit. A released Skulk version must independently support the
selected native cohort before it can install the runtime. Authoring without a
compiler does not remove Core's own build and service prerequisites.

All four signed reference packages passed normal Core/owner installation,
revision-fenced enable, enrolled unary HTTP and three streaming modes with
binary media, manager/owner restart with existing access, and uninstall.
Independent production Store readback and anonymous acquisition of all 121
wheel references bind these recipes to their actual served bytes. These receipts do not qualify application migrations, provider-account behavior
or the final coordinated Skulk release. Public acquisition, independent author
journeys and installed applications retain their own acceptance receipts.
