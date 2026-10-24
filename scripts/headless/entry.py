"""Run official ida-mcp, selecting only its native idalib backend."""
import json
import hashlib
import os
from pathlib import Path
import sys

STATE = Path(__file__).resolve().parent
ROOT = STATE.parent


def configure():
    data = json.loads((STATE / "manifest.json").read_text(encoding="utf-8"))
    if data["status"] != "installed" or Path(data["root"]).resolve() != ROOT:
        raise RuntimeError("Incomplete or moved headless installation; reinstall")
    critical = {**data["target"]["core_sha256"], "idalib.dll": data["details"]["native_build"]["files"]["idalib.dll"]}
    for name, digest in critical.items():
        if name not in ("ida.exe", "ida.dll", "idalib.dll"):
            raise ValueError("Invalid native manifest path")
        with (ROOT / name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise RuntimeError(f"Native host/kernel changed: {name}; run HeadlessVerify")
    for name in ("PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV", "IDAPYTHON_VENV_EXECUTABLE", "IDAPYTHON_FORCE_UNCONFIGURED", "IDAPYTHON_DYNLOAD_BASE"):
        os.environ.pop(name, None)
    os.environ["IDADIR"] = str(ROOT)
    os.environ["IDAUSR"] = str(STATE / "user")
    os.environ["IDA_NEXUS_STATE_DIR"] = str(STATE / "nexus")
    os.environ["IDA_MCP_STATE_DIR"] = str(STATE / "logs")
    os.environ["IDA_NEXUS_IDALIB_ONLY"] = "1"
    os.environ["PATH"] = str(STATE / "runtime") + os.pathsep + str(ROOT) + os.pathsep + os.environ.get("PATH", "")
    sys.path.insert(0, str(STATE / "site"))


if __name__ == "__main__":
    configure()
    from ida_mcp.cli import main
    raise SystemExit(main())
