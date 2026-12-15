# Start from public SDK1 packages

Use Python/TypeScript **1.0.4**, author tools **0.2.5**, native kernel **0.7.2**
and selected Node **22.23.5**. These packages are published as immutable GitHub
release downloads; the instructions do not assume a PyPI or npm registry release.
The [SDK1 cohort](sdk1-cohort.md) records the matching owner/runtime and host
requirements. The [earlier preview quickstart](native-preview-quickstart.md)
retains its original package identities.

You can create, run and debug a Python or TypeScript capability without a Skulk
checkout, private repository access, Foxlight account, model or fleet. Package
publication does not make a compatible Skulk host available on your machine.

Local author sessions (`run`, `watch`, `debug` and `invoke`) need macOS ARM64 or
glibc 2.34+ Linux x86_64/ARM64, `uv`, and Python 3.13. TypeScript development
also needs npm; the starter obtains its TypeScript compiler through npm. No Rust
or C compiler is needed for this local journey.

On Windows x86_64 the same script selects the Windows packages, and
`skulk-cap init` and `skulk-cap build --native` work. Author tools 0.2.5 refuse
local sessions there with "Native author sessions require a qualified macOS or
Linux runtime", so run and debug a Windows capability on a macOS or Linux machine.

## Download and install

Start in a new directory:

```sh
mkdir sdk1-author
cd sdk1-author
umask 077
export UV_PYTHON_INSTALL_DIR="$PWD/.python"
uv venv --managed-python --python 3.13 .author-env
```

`UV_PYTHON_INSTALL_DIR` gives this directory its own interpreter, installed
under the private umask. TypeScript sessions refuse a selected Python that other
users can write, and an existing uv-managed Python installed under a umask such
as `002` is group-writable.

This script selects exact public wheels for the current host, writes a
requirements file with SHA256-bound URLs, and downloads the audited TypeScript
archive and Python SDK wheel. It refuses an unsupported platform, changed bytes
or an existing output file.

```sh
.author-env/bin/python -I - <<'PYTHON'
import hashlib
import platform
from pathlib import Path
from urllib.request import urlopen

base = "https://github.com/Foxlight-Foundation/skulk-capability-sdk/releases/download/"
choices = {
    ("Darwin", "arm64"): (
        "macosx_11_0_arm64",
        "4f64b854bf120931ca94a68eedd2e9b2313253206ec48427853760a16f3fd168",
        "v0.5.13-rc.1",
        "2137ce717c312a109eec259fe469dbd4d0d34d3b5d44205b94078bfd716a668a",
    ),
    ("Linux", "x86_64"): (
        "manylinux_2_34_x86_64",
        "2da2917aea3ba7f13ca0ad0dc7a29f89e24b638a46e63c4b13a0c46e24187b17",
        "v0.5.13-rc.1",
        "1870c7d939a74934975bfbfc947820c25484a56b4d74ef25ba962549f84d9705",
    ),
    ("Linux", "aarch64"): (
        "manylinux_2_34_aarch64",
        "0b45372bb85c9ca775e74883c0d00ca2c180b0ba7ef933c890f135c1e44bfcca",
        "v0.5.13-rc.1",
        "db24b11bd9faae8e25d52940c0e9d36c9dfb63cfab5c29379c415ba68d832e1f",
    ),
    ("Windows", "AMD64"): (
        "win_amd64",
        "ea364aaab9507a08697f9979b22cc9766b819b37f5c675167f44e609adeb2673",
        "v1.0.4",
        "86691e2799b64dfcd417533a964466c8164ad799b532b958d2f7d493fd72dc82",
    ),
}
selected = choices.get((platform.system(), platform.machine()))
if selected is None:
    raise SystemExit("This release has no binary for this platform")
wheel_platform, kernel_hash, node_tag, node_hash = selected
packages = [
    ("v1.0.4", "skulk_capability_sdk-1.0.4-py3-none-any.whl",
     "3434562d4b51720ef7715e8e1c75867db92a21cac27f3d2d666676b92868a800"),
    ("v1.0.4", "skulk_capability_tools-0.2.5-py3-none-any.whl",
     "412b9d5f1af723d2cda530b06eaa41f99331b7189e5386d41365802341ee959b"),
    ("native-v0.7.2", f"skulk_capability_kernel-0.7.2-cp313-abi3-{wheel_platform}.whl", kernel_hash),
    (node_tag, f"skulk_node_runtime-22.23.5-py3-none-{wheel_platform}.whl", node_hash),
]
requirements = "".join(base + tag + "/" + name + "#sha256=" + digest + "\n"
                       for tag, name, digest in packages)
downloads = [
    ("foxlight-skulk-capability-sdk-1.0.4.tgz", 51304,
     "0b02bb35ab064470b768accb87090de19911b66856c4b84dd30db220753c7ae5"),
    ("skulk_capability_sdk-1.0.4-py3-none-any.whl", 98571,
     "3434562d4b51720ef7715e8e1c75867db92a21cac27f3d2d666676b92868a800"),
]
contents = []
for name, size, digest in downloads:
    with urlopen(base + "v1.0.4/" + name, timeout=60) as response:
        content = response.read(size + 1)
    if len(content) != size or hashlib.sha256(content).hexdigest() != digest:
        raise SystemExit(name + " differs from the selected release")
    contents.append((name, content))
with Path("author-requirements.txt").open("x") as output:
    output.write(requirements)
for name, content in contents:
    with Path(name).open("xb") as output:
        output.write(content)
print("Selected SDK 1.0.4, tools 0.2.5 and native 0.7.2 for " + wheel_platform)
PYTHON

uv pip install --no-config --python .author-env/bin/python \
  --only-binary :all: -r author-requirements.txt
AUTHOR="$PWD/.author-env/bin/skulk-cap"
SDK_TARBALL="$PWD/foxlight-skulk-capability-sdk-1.0.4.tgz"
SDK_WHEEL="$PWD/skulk_capability_sdk-1.0.4-py3-none-any.whl"
NODE_BIN="$(.author-env/bin/python -I -c 'import sys; from pathlib import Path; from skulk_capability_sdk.node_runtime import select_node; print(select_node(Path(sys.prefix)).executable.parent)')"
export PATH="$NODE_BIN:$PATH"
```

On Windows, save the script between the `PYTHON` markers as `fetch_sdk1.py` and
run it with `.author-env\Scripts\python.exe -I fetch_sdk1.py`, then install with
`--python .author-env\Scripts\python.exe`.

The hash fragments bind the selected four wheels; their ordinary dependencies
resolve from the public package index. This quickstart is not a frozen production
runtime lock. The Node wheel for macOS and Linux comes from the older
`v0.5.13-rc.1` release tag, which carries the same issued Node 22.23.5 bytes; it
does not downgrade the SDK or native kernel. The Windows Node wheel is published
with `v1.0.4`.

## Create and try a capability

Choose a language. Python uses the installed SDK:

```sh
"$AUTHOR" init --native --language python --name hello_capability \
  --sdk-package "$SDK_WHEEL" ./hello
```

TypeScript, as the alternative to the Python command:

```sh
"$AUTHOR" init --native --language typescript --name hello_capability \
  --sdk-package "$SDK_TARBALL" ./hello
cd hello
npm install --ignore-scripts
npm run build
cd ..
```

Start a local session:

```sh
"$AUTHOR" run --native --project ./hello
```

In a second terminal in `sdk1-author`, set `AUTHOR` to this directory's absolute
`.author-env/bin/skulk-cap` path and run:

```sh
"$AUTHOR" debug --native --project ./hello
"$AUTHOR" invoke --native --project ./hello \
  --capability hello.capability.echo@1.0.0 --input '{"text":"Hello"}'
"$AUTHOR" invoke --native --project ./hello \
  --capability hello.capability.collect@1.0.0 \
  --input-chunk '{"text":"one"}' --input-chunk '{"text":"two"}'
```

The unary result contains `Hello`; the collect stream completes with `onetwo`.
Stop the session with Ctrl-C. Use `watch --native --project ./hello` instead of
`run` while editing: it replaces only its own child and preserves session state.
See the [native author guide](native-authoring.md) for all four modes, media,
configuration, credentials, cancellation and stream framing.

## From local development to distribution

Local sessions supply synthetic development authority. They do not enroll a
publisher, create a client grant, install an OS service or permit provider access.
For signed builds, acquire the exact owner/runtime wheelhouse using the
[public native runtime recipes](native-runtime-acquisition.md), then follow the
[publishing guide](native-publishing.md) with a compatible Core input. The runtime
download is separate from this local author environment and requires no private
repository access. It does not by itself establish a complete independent
install/feed/Store journey.

The public-only local journey was rehearsed on 2026-12-15 from anonymously
downloaded SDK 1.0.4, tools 0.2.5, native 0.7.2 and Node packages, with no
source checkout or private runtime installed, on macOS ARM64, Linux x86_64 and
Linux ARM64. On each, both generated languages started a session, passed
`debug`, returned `Hello` from echo and completed collect with `onetwo`. On
Windows x86_64 the packages installed and `build --native` produced a bundle;
local sessions refused as described above. Existing package and CLI tests remain
separate evidence; this walkthrough does not qualify a signed release or an
installed Skulk host.
