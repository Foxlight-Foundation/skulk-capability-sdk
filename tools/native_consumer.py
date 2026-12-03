"""Install prebuilt native archives offline with compilers absent from PATH."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from tools.native_packages import ROOT, asset_digest

_FENCE_PROBE = """import ctypes,os,sys
path=os.path.join(sys.argv[1],'supervisor.lock')
fd=os.open(path,os.O_RDWR)
try:
    if sys.platform=='win32':
        import ctypes.wintypes as wt,msvcrt
        class _Ov(ctypes.Structure):
            _fields_=[('I',ctypes.c_void_p),('IH',ctypes.c_void_p),('O',wt.DWORD),('OH',wt.DWORD),('E',wt.HANDLE)]
        k32=ctypes.WinDLL('kernel32',use_last_error=True)
        k32.LockFileEx.restype=wt.BOOL
        k32.LockFileEx.argtypes=(wt.HANDLE,wt.DWORD,wt.DWORD,wt.DWORD,wt.DWORD,ctypes.POINTER(_Ov))
        k32.UnlockFileEx.restype=wt.BOOL
        k32.UnlockFileEx.argtypes=(wt.HANDLE,wt.DWORD,wt.DWORD,wt.DWORD,ctypes.POINTER(_Ov))
        ov=_Ov(None,None,0xFFFFFFFF,0x7FFFFFFF,None)
        h=msvcrt.get_osfhandle(fd)
        if k32.LockFileEx(h,3,0,1,0,ctypes.byref(ov)):
            k32.UnlockFileEx(h,0,1,0,ctypes.byref(ov))
            print('free')
        else:
            print('busy')
    else:
        import fcntl
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: print('busy')
        else:
            fcntl.flock(fd,fcntl.LOCK_UN)
            print('free')
finally:
    os.close(fd)
"""


def _run(command: list[str], env: dict[str, str], cwd: Path = ROOT) -> None:
    """Bound each isolated installer/probe and surface a real failure without replay."""
    subprocess.run(command, env=env, cwd=cwd, check=True, timeout=180)


def verify_install(wheel: Path, package: Path, output: Path) -> None:
    """Verify both archive installations and complete native observations offline.

    This proves package acquisition/ABI use without a compiler. It does not
    authorize a capability or qualify the private owner/Core installation path.
    """
    (output / "compiler-free-install.json").unlink(missing_ok=True)
    work = output / "compiler-free-consumer"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir()
    binaries = work / "bin"
    binaries.mkdir()
    exe_suffix = ".exe" if sys.platform == "win32" else ""
    if sys.platform == "win32":
        for name in ["node", "uv"]:
            executable = shutil.which(name)
            if executable is None:
                raise ValueError("Native consumer prerequisite is unavailable")
            shutil.copy2(Path(executable).resolve(), binaries / f"{name}{exe_suffix}")
        npm_found = shutil.which("npm")
        if npm_found is None:
            raise ValueError("Native consumer prerequisite is unavailable")
        npm_cli = Path(npm_found).resolve().parent / "node_modules/npm/bin/npm-cli.js"
        if not npm_cli.is_file():
            node_found = shutil.which("node")
            if node_found is not None:
                npm_cli = (
                    Path(node_found).resolve().parent
                    / "node_modules/npm/bin/npm-cli.js"
                )
        if not npm_cli.is_file():
            raise ValueError("Native consumer npm CLI script is unavailable")
        npm_command = [str(binaries / "node.exe"), str(npm_cli)]
    else:
        for name in ["node", "npm", "uv"]:
            executable = shutil.which(name)
            if executable is None:
                raise ValueError("Native consumer prerequisite is unavailable")
            (binaries / name).symlink_to(Path(executable).resolve())
        npm_command = [str(binaries / "npm")]
    node_bin = str(binaries / f"node{exe_suffix}")
    uv_bin = str(binaries / f"uv{exe_suffix}")
    env = {**os.environ, "PATH": str(binaries), "UV_LINK_MODE": "copy"}
    for name in ["cargo", "rustc", "cc", "clang", "gcc", "cmake", "cl", "link"]:
        if shutil.which(name, path=env["PATH"]) is not None:
            raise ValueError("Compiler unexpectedly available to native consumer")
    installed = work / "python"
    _run(
        [
            uv_bin,
            "pip",
            "install",
            "--no-deps",
            "--no-index",
            "--python",
            sys.executable,
            "--target",
            str(installed),
            str(wheel),
        ],
        env,
    )
    python_env = {**env, "PYTHONPATH": str(installed)}
    _run(
        [
            sys.executable,
            "-c",
            (
                "import _skulk_capability_kernel as k; from pathlib import Path; "
                "import sys; assert Path(k.__file__).resolve().is_relative_to("
                "Path(sys.argv[1]).resolve())"
            ),
            str(installed),
        ],
        python_env,
    )
    node = work / "node"
    node.mkdir()
    (node / "package.json").write_text('{"private":true,"type":"module"}\n')
    _run(
        [
            *npm_command,
            "install",
            "--ignore-scripts",
            "--offline",
            "--no-audit",
            "--no-fund",
            "--package-lock=false",
            str(package),
        ],
        env,
        node,
    )
    facade = (
        node
        / "node_modules"
        / "@foxlight/skulk-capability-kernel-qualification"
        / "dist/portable.js"
    )
    if not facade.is_file():
        raise ValueError("Installed Node facade is absent")
    # These probes use the actual compiler-free installations, not build-tree
    # addons. The early fence is a local API, not a new serialized wire profile.
    _run(
        [
            sys.executable,
            "-c",
            """import asyncio,subprocess,sys
from pathlib import Path
import _skulk_capability_kernel as kernel
async def main():
    directory=Path(sys.argv[1])
    probe=sys.argv[2]
    held=await kernel.open_process_fence(str(directory))
    try:
        state=subprocess.check_output([sys.executable,'-c',probe,str(directory)],text=True).strip()
        if state!='busy':
            raise AssertionError('native/Python fence mismatch')
    finally:
        held.close()
        held.close()
    state=subprocess.check_output([sys.executable,'-c',probe,str(directory)],text=True).strip()
    assert state=='free'
    assert [p.name for p in directory.iterdir()]==['supervisor.lock']
asyncio.run(main())
""",
            str(work / "early-fence"),
            _FENCE_PROBE,
        ],
        python_env,
    )
    _run(
        [
            node_bin,
            "-e",
            """const native=require(process.argv[1]);
const {execFileSync}=require('node:child_process');
const assert=require('node:assert/strict');
const probe=process.argv[4];
async function main(){
    const held=await native.openProcessFence(process.argv[2]);
    const read=()=>execFileSync(process.argv[3],['-c',probe,process.argv[2]],
        {encoding:'utf8'}).trim();
    try{ assert.equal(read(),'busy'); }
    finally{ held.close(); held.close(); }
    assert.equal(read(),'free');
}
main().catch(error=>{console.error(error);process.exitCode=1});
""",
            str(facade.parent / "loader.cjs"),
            str(work / "early-fence"),
            sys.executable,
            _FENCE_PROBE,
        ],
        env,
    )
    for kind in [
        "portable",
        "managed",
        "handshake",
        "transport",
        "composition",
        "calls",
        "inference-author",
        "inference-composition",
        "inference-execution",
        "inference-transport",
        "inference-calls",
        "inference-managed",
        "inference-handshake",
        "discovery",
    ]:
        for backend in ["python", "node"]:
            command = [
                sys.executable,
                "-m",
                "tools.check_inference_profiles"
                if kind
                in ("inference-author", "inference-composition", "inference-execution")
                else f"tools.check_{kind.removeprefix('inference-')}_profile",
                "--backend",
                backend,
                "--report",
                str(work / f"{kind}-{backend}.json"),
            ]
            if kind in (
                "inference-author",
                "inference-composition",
                "inference-execution",
            ):
                command += ["--kind", kind]
            elif kind.startswith("inference-"):
                command.append("--inference")
            if backend == "node":
                command += [
                    "--node-facade",
                    str(
                        facade.with_name("loader.cjs")
                        if kind == "discovery"
                        else facade
                    ),
                ]
            _run(command, python_env)
    for kind in [
        "portable",
        "managed",
        "handshake",
        "transport",
        "composition",
        "calls",
        "inference-author",
        "inference-composition",
        "inference-execution",
        "inference-transport",
        "inference-calls",
        "inference-managed",
        "inference-handshake",
        "discovery",
    ]:
        expected = json.loads((output / f"{kind}-rust.json").read_text())
        for backend in ["python", "node"]:
            observed = json.loads((work / f"{kind}-{backend}.json").read_text())
            if {k: v for k, v in expected.items() if k != "backend"} != {
                k: v for k, v in observed.items() if k != "backend"
            }:
                raise ValueError("Installed native package observations differ")
    (output / "compiler-free-install.json").write_text(
        json.dumps(
            {
                "format": 1,
                "wheel_sha256": asset_digest(wheel),
                "npm_sha256": asset_digest(package),
                "compilers_available": False,
                "network_required": False,
                "runtime_adoption": False,
            },
            indent=2,
        )
        + "\n"
    )
