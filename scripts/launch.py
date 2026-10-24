"""Installed alongside the manifest; does not depend on the cloned repository."""
import json
import os
from pathlib import Path
import subprocess
import sys
import winreg


def main():
    state = Path(__file__).resolve().parent
    root = state.parent
    manifest = json.loads((state / "manifest.json").read_text(encoding="utf-8"))
    if manifest["status"] != "installed" or Path(manifest["root"]).resolve() != root:
        raise RuntimeError("Installation is incomplete or was moved; reinstall it.")
    dll = Path(manifest["python_dll"])
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Hex-Rays\IDA") as key:
        configured, _ = winreg.QueryValueEx(key, "Python3TargetDLL")
    if Path(os.path.expandvars(configured)).resolve() != dll.resolve():
        raise RuntimeError("IDA's shared Python3TargetDLL setting changed. Run installer verify for details.")
    env = os.environ.copy()
    for name in ("IDADIR", "PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV", "IDAPYTHON_VENV_EXECUTABLE", "IDAPYTHON_FORCE_UNCONFIGURED", "IDAPYTHON_DYNLOAD_BASE"):
        env.pop(name, None)
    env["PATH"] = str(dll.parent) + os.pathsep + env.get("PATH", "")
    subprocess.Popen([str(root / "ida.exe"), *sys.argv[1:]], cwd=root, env=env)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"Cannot start IDA Free: {exc}", file=sys.stderr)
        raise SystemExit(1)
