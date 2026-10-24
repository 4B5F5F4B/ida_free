"""Build our native host against the hash-pinned public SDK; never copy Pro code."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

from . import core, downloads
from .pe import PE

LOCK = json.loads((core.REPO / "headless-lock.json").read_text(encoding="utf-8"))
EXPORTS = {"init_library", "open_database", "close_database", "enable_console_messages", "set_screen_ea", "get_library_version", "make_signatures", "ida_free_headless_abi"}


def compiler_environment():
    where = Path(os.environ.get("ProgramFiles(x86)", "C:/Program Files (x86)")) / "Microsoft Visual Studio/Installer/vswhere.exe"
    if not where.is_file():
        raise ValueError("Headless build needs Visual Studio/Build Tools with Desktop development with C++, or --native-dir pointing to a prebuilt native artifact")
    found = subprocess.run([str(where), "-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"], capture_output=True, text=True, check=True)
    folder = found.stdout.strip()
    if not folder:
        raise ValueError("MSVC x64 build tools not found; install the C++ workload or use --native-dir")
    script = Path(folder) / "VC/Auxiliary/Build/vcvars64.bat"
    if any(c in str(script) for c in '\"&|<>^%!\r\n'):
        raise ValueError("Unsupported shell characters in the compiler installation path")
    cmd = Path(os.environ["SystemRoot"]) / "System32/cmd.exe"
    command = f'"{cmd}" /d /s /c ""{script}" >nul && set"'
    result = subprocess.run(command, executable=str(cmd), capture_output=True, text=True, check=True)
    env = {}
    for line in result.stdout.splitlines():
        if "=" in line and not line.startswith("="):
            name, value = line.split("=", 1)
            env[name] = value
    if not any(name.upper() == "VCTOOLSINSTALLDIR" for name in env):
        raise RuntimeError("MSVC environment initialization failed")
    return env


def build(cache, output, offline=False):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    archive = downloads.fetch_asset(LOCK["sdk"], cache, offline)
    env = compiler_environment()
    tools = Path(next(v for k, v in env.items() if k.upper() == "VCTOOLSINSTALLDIR")) / "bin/Hostx64/x64"
    with tempfile.TemporaryDirectory(prefix="ida-free-native-") as temporary:
        stage = Path(temporary)
        downloads.safe_extract(archive, stage / "sdk")
        headers = list((stage / "sdk").rglob("include/ida.hpp"))
        libs = list((stage / "sdk").rglob("x64_win_64/ida.lib"))
        if len(headers) != 1 or len(libs) != 1:
            raise ValueError("Unexpected SDK archive layout")
        for name, target in (("free_idalib", "idalib.dll"), ("nexus_launcher", "ida-nexus.exe")):
            args = [str(tools / "cl.exe"), "/nologo", "/O2", "/MT", "/EHsc", "/std:c++17", "/Brepro", "/D__NT__", "/D__EA64__",
                    "/I" + str(headers[0].parent), str(core.REPO / "native" / (name + ".cpp")), "/Fo" + str(stage / (name + ".obj"))]
            if target.endswith(".dll"):
                args.append("/LD")
            args += ["/link", "/INCREMENTAL:NO", "/Brepro", "/OUT:" + str(output / target)]
            if target.endswith(".dll"):
                args += [str(libs[0]), "/IMPLIB:" + str(stage / "host.lib")]
            subprocess.run(args, cwd=stage, env=env, check=True)
    host = PE(output / "idalib.dll")
    if host.machine != 0x8664 or not EXPORTS <= host.exports():
        raise ValueError("Built native host has an invalid architecture or API")
    manifest = {"schema": 1, "abi": LOCK["abi"], "sdk_sha256": LOCK["sdk"]["sha256"],
                "source_sha256": {p.name: downloads.sha256(p) for p in sorted((core.REPO / "native").glob("*.cpp"))},
                "files": {n: downloads.sha256(output / n) for n in ("idalib.dll", "ida-nexus.exe")}}
    core.atomic_json(output / "build.json", manifest)
    return output


def verify_bundle(folder):
    folder = Path(folder).resolve(strict=True)
    data = json.loads((folder / "build.json").read_text(encoding="utf-8"))
    expected = {p.name: downloads.sha256(p) for p in sorted((core.REPO / "native").glob("*.cpp"))}
    if data.get("schema") != 1 or data.get("abi") != LOCK["abi"] or data.get("sdk_sha256") != LOCK["sdk"]["sha256"] or data.get("source_sha256") != expected:
        raise ValueError("Prebuilt native artifact does not match this source/SDK version")
    if set(data["files"]) != {"idalib.dll", "ida-nexus.exe"}:
        raise ValueError("Unexpected native artifact files")
    for name, digest in data["files"].items():
        if downloads.sha256(folder / name) != digest or PE(folder / name).machine != 0x8664:
            raise ValueError(f"Native artifact hash/architecture mismatch: {name}")
    if not EXPORTS <= PE(folder / "idalib.dll").exports():
        raise ValueError("Native host exports are incomplete")
    return data
