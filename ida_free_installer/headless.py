"""Install the native Free host and an isolated, official MCP/idalib runtime."""
from contextlib import contextmanager
from pathlib import Path
import shutil
import tempfile

from . import core, downloads, mcp, native, windows
from .pe import PE, audit_bindings

STATE = ".ida-free-headless"
MANIFEST = STATE + "/manifest.json"
POLICY = {"state": STATE, "launcher": "", "extra": ("idalib.dll",)}


def download(cache, offline=False):
    return [*mcp.download(cache, offline), downloads.fetch_asset(native.LOCK["sdk"], cache, offline)]


def verify(root):
    data = mcp.read_manifest(root, **POLICY)
    if data["status"] != "installed":
        raise ValueError("Interrupted headless installation; run HeadlessUninstall before reinstalling")
    mcp.verify_files(root, data)
    if data["target"]["core_sha256"]["ida.dll"] != native.LOCK["kernel_sha256"]:
        raise ValueError("This native host has not been validated against the selected kernel")
    core.check_python(data["python_dll"])
    print(f"Headless verified: {len(data['files'])} files; native idalib host; official MCP/Nexus; independent Python runtime.", flush=True)
    return data


def require_closed(root):
    windows.require_closed(root)
    pids = windows.running_target(root / STATE / "runtime", "python.exe")
    if pids:
        raise ValueError(f"Stop headless MCP clients/workers before changing the installation (PID: {pids})")


def check_removal(root):
    require_closed(root)
    data = mcp.read_manifest(root, **POLICY)
    core.verify_files(root, data, allow_missing=data['status'] in ('installing', 'removing'))


def uninstall(root):
    check_removal(root)
    mcp.uninstall(root, **POLICY)


@contextmanager
def prepare_install(root, cache, offline=False, native_dir=None):
    """Stage and preflight MCP before the combined installer changes IDAPython."""
    require_closed(root)
    if ";" in str(root):
        raise ValueError("IDAUSR cannot contain a semicolon")
    target = core.check_target(root)
    if target["core_sha256"]["ida.dll"] != native.LOCK["kernel_sha256"]:
        raise ValueError("Headless host currently supports only the validated Free 9.4.260915 kernel")
    if core.contained(root, MANIFEST).exists():
        verify(root)
        yield None
        return
    archives = mcp.download(cache, offline)
    with tempfile.TemporaryDirectory(prefix="ida-free-headless-") as temporary:
        stage = Path(temporary)
        artifact = Path(native_dir) if native_dir else native.build(cache, stage / "native", offline)
        build = native.verify_bundle(artifact)
        missing = PE(artifact / "idalib.dll").imports().get("ida.dll", set()) - PE(root / "ida.dll").exports()
        if missing:
            raise ValueError(f"Native host has missing kernel imports: {sorted(missing)}")
        payload = stage / STATE
        downloads.safe_extract(archives[0], payload / "runtime")
        site = payload / "site"
        site.mkdir()
        for archive in archives[1:]:
            downloads.safe_extract(archive, site)
        (payload / "runtime/Scripts").mkdir()
        shutil.copy2(artifact / "ida-nexus.exe", payload / "runtime/Scripts/ida-nexus.exe")
        for source in (core.REPO / "scripts/headless").glob("*.py"):
            shutil.copy2(source, payload / source.name)
        (payload / "user").mkdir()
        core.atomic_json(payload / "build.json", build)
        core.atomic_json(payload / "mcp-config.json", {"mcpServers": {"ida-free-headless": {
            "command": str(root / STATE / "runtime/python.exe"),
            "args": [str(root / STATE / "entry.py"), "stdio", "--agent=codex"]}}})
        pairs = [(p, p.relative_to(stage).as_posix()) for p in sorted(payload.rglob("*")) if p.is_file()]
        pairs.append((artifact / "idalib.dll", "idalib.dll"))
        mcp.preflight(root, pairs)
        yield {'pairs': pairs, 'target': target, 'build': build}


def install_prepared(root, prepared):
    require_closed(root)
    if prepared is None:
        return verify(root)
    if audit_bindings(root / "ida.dll", root) != 52:
        raise ValueError("Install the complete matching IDAPython 9.4 bindings first")
    dependencies = {p.relative_to(root).as_posix(): downloads.sha256(p) for p in [root / "plugins/idapython3.dll", root / "cfg/idapython.cfg", *sorted((root / "python").rglob("*.pyd"))]}
    data = mcp.deploy(root, prepared['pairs'], prepared['target'], root / STATE / "runtime/python313.dll", dependencies,
                      **POLICY, details={"native_build": prepared['build'], "native_lock": native.LOCK})
    print(f"Headless MCP installed: {root / STATE / 'mcp-config.json'}", flush=True)
    return data


def install(root, cache, offline=False, native_dir=None):
    with prepare_install(root, cache, offline, native_dir) as prepared:
        return install_prepared(root, prepared)
