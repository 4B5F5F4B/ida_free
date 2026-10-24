"""Runtime configuration shared by the server and interactive GUI launcher."""
import hashlib
import json
import os
from pathlib import Path
import sys

STATE = Path(__file__).resolve().parent
ROOT = STATE.parent


def configuration():
    import winreg
    data = json.loads((STATE / "manifest.json").read_text(encoding="utf-8"))
    if data["status"] != "installed" or Path(data["root"]).resolve() != ROOT:
        raise RuntimeError("MCP installation is incomplete or moved; reinstall it")
    for name, digest in data["target"]["core_sha256"].items():
        if name not in ("ida.exe", "ida.dll"):
            raise ValueError("Invalid core file")
        with (ROOT / name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise RuntimeError("IDA core changed; verify and reinstall MCP")
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Hex-Rays\IDA") as key:
        dll, _ = winreg.QueryValueEx(key, "Python3TargetDLL")
    if Path(os.path.expandvars(dll)).resolve() != Path(data["python_dll"]).resolve():
        raise RuntimeError("IDA's shared Python DLL changed; reinstall MCP for the selected runtime")
    return data


def environment(data):
    env = os.environ.copy()
    for key in ("IDADIR", "PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV", "IDAPYTHON_VENV_EXECUTABLE", "IDAPYTHON_FORCE_UNCONFIGURED", "IDAPYTHON_DYNLOAD_BASE", "IDA_NEXUS_IDALIB_ONLY", "IDA_FREE_MCP_WORKER", "IDA_FREE_MCP_SUFFIX", "IDA_FREE_MCP_GRACE"):
        env.pop(key, None)
    env["PATH"] = str(Path(data["python_dll"]).parent) + os.pathsep + env.get("PATH", "")
    env["IDAUSR"] = str(STATE / "user")
    env["IDA_NEXUS_STATE_DIR"] = str(STATE / "nexus")
    env["IDA_MCP_STATE_DIR"] = str(STATE / "logs")
    return env


def prepare():
    data = configuration()
    # Only child processes receive the full cleaned environment.
    for key in ("IDAUSR", "IDA_NEXUS_STATE_DIR", "IDA_MCP_STATE_DIR"):
        os.environ[key] = environment(data)[key]
    sys.path.insert(0, str(STATE / "site"))
    return data
