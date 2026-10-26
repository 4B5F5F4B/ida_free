"""Reproducible, separately removable MCP add-on; never changes shared Python settings."""
import json
import os
from pathlib import Path
import re
import shutil
import tempfile

from . import core, downloads, windows
from .pe import audit_bindings

STATE = ".ida-free-mcp"
MANIFEST = STATE + "/manifest.json"
LAUNCHER = "Start-IDA-Free-With-MCP.ps1"
LOCK = json.loads((core.REPO / "mcp-lock.json").read_text(encoding="utf-8"))


def download(cache, offline=False):
    paths = [downloads.fetch("python", cache, offline)]
    paths.extend(downloads.fetch_asset(asset, cache, offline) for asset in LOCK["wheels"])
    return paths


def read_manifest(root, *, state=STATE, launcher=LAUNCHER, extra=()):
    manifest = state + "/manifest.json"
    data = json.loads(core.contained(root, manifest).read_text(encoding="utf-8"))
    if data.get("schema") != 1 or Path(data["root"]).resolve() != root.resolve():
        raise ValueError("MCP manifest belongs to a different directory or schema")
    seen = set()
    for row in data["files"]:
        path = row["path"]
        core.contained(root, path)
        key = path.casefold()
        if key in seen or not (key.startswith(state + "/") or key == launcher.lower() or key in extra) or key == manifest or type(row["owned"]) is not bool or not re.fullmatch("[0-9a-f]{64}", row["sha256"]):
            raise ValueError("Invalid MCP manifest entry")
        seen.add(key)
    return data


def verify_files(root, data, allow_missing=False):
    core.verify_files(root, data, allow_missing)
    for relative, digest in data.get("idapython_sha256", {}).items():
        if not (relative.startswith("python/") or relative in ("plugins/idapython3.dll", "cfg/idapython.cfg")):
            raise ValueError("Invalid IDAPython dependency path")
        if downloads.sha256(core.contained(root, relative)) != digest:
            raise ValueError(f"IDAPython changed: {relative}; reinstall MCP")


def verify(root):
    data = read_manifest(root)
    if data["status"] != "installed":
        raise ValueError("Interrupted MCP installation; run MCPUninstall, then MCPInstall")
    verify_files(root, data)
    selected = windows.Registry().get()
    if not selected or Path(os.path.expandvars(selected["value"])).resolve() != Path(data["python_dll"]).resolve():
        raise ValueError("Shared Python3TargetDLL changed; reinstall MCP for the selected DLL")
    core.check_python(data["python_dll"])
    print(f"MCP verified: {len(data['files'])} files; pinned official packages; IDA core unchanged.", flush=True)
    return data


def uninstall(root, *, state=STATE, launcher=LAUNCHER, extra=()):
    manifest = state + "/manifest.json"
    data = read_manifest(root, state=state, launcher=launcher, extra=extra)
    # An intentional IDAPython update must not prevent removal of the MCP add-on.
    core.verify_files(root, data, allow_missing=data["status"] in ("installing", "removing"))
    data["status"] = "removing"
    core.atomic_json(core.contained(root, manifest), data)
    for row in reversed(data["files"]):
        if row["owned"]:
            core.contained(root, row["path"]).unlink(missing_ok=True)
    data["status"] = "removed"
    core.atomic_json(core.contained(root, state + "/last-uninstall.json"), data)
    core.contained(root, manifest).unlink()
    print("MCP removed; IDAPython, Python registry, databases and reports retained.", flush=True)


def preflight(root, pairs):
    """Validate all destination conflicts without changing the target."""
    rows, seen = [], set()
    for src, rel in pairs:
        dest = core.contained(root, rel)
        if rel.casefold() in seen:
            raise ValueError(f"Duplicate MCP path: {rel}")
        seen.add(rel.casefold())
        digest = downloads.sha256(src)
        owned = not dest.exists()
        if not owned and (not dest.is_file() or downloads.sha256(dest) != digest):
            raise ValueError(f"Conflicting MCP file; nothing changed: {dest}")
        rows.append({"path": rel, "sha256": digest, "owned": owned})
    return rows


def deploy(root, pairs, target, dll, dependencies, *, state=STATE, launcher=LAUNCHER, extra=(), details=None):
    manifest = state + "/manifest.json"
    rows = preflight(root, pairs)
    data = {"schema": 1, "status": "installing", "root": str(root), "target": target,
            "python_dll": str(dll), "idapython_sha256": dependencies, "lock": LOCK, "files": rows, "details": details or {}}
    core.atomic_json(core.contained(root, manifest), data)
    try:
        for (source, rel), row in zip(pairs, rows):
            if row["owned"]:
                core.atomic_copy_new(source, core.contained(root, rel))
        verify_files(root, data)
        data["status"] = "installed"
        core.atomic_json(core.contained(root, manifest), data)
    except BaseException:
        try:
            uninstall(root, state=state, launcher=launcher, extra=extra)
        except Exception as exc:
            print(f"MCP recovery journal retained: {exc}", flush=True)
        raise
    return data


def install(root, cache, offline=False):
    if ";" in str(root):
        raise ValueError("MCP's isolated IDAUSR path cannot contain a semicolon")
    target = core.check_target(root)
    if core.contained(root, MANIFEST).exists():
        return verify(root)
    if not (root / "plugins/idapython3.dll").is_file():
        raise ValueError("Install IDAPython first: Install-IDAPython.ps1 -Action Install")
    if audit_bindings(root / "ida.dll", root) != 52:
        raise ValueError("Expected the complete official IDAPython 9.4 bindings")
    selected = windows.Registry().get()
    if not selected:
        raise ValueError("Configure IDAPython's Python3TargetDLL first")
    dll = Path(os.path.expandvars(selected["value"])).resolve(strict=True)
    core.check_python(dll)
    # Pin the installed native bindings/configuration used by this add-on.
    deps = [root / "plugins/idapython3.dll", root / "cfg/idapython.cfg", *sorted((root / "python").rglob("*.pyd"))]
    dependencies = {p.relative_to(root).as_posix(): downloads.sha256(p) for p in deps}
    archives = download(cache, offline)
    with tempfile.TemporaryDirectory(prefix="ida-free-mcp-stage-") as temp:
        stage = Path(temp)
        payload = stage / STATE
        downloads.safe_extract(archives[0], payload / "runtime")
        site = payload / "site"
        site.mkdir()
        for archive in archives[1:]:
            if not archive.name.endswith("-py3-none-any.whl"):
                raise ValueError("MCP lock must contain universal pure Python wheels")
            downloads.safe_extract(archive, site)
        for src in (core.REPO / "scripts/mcp").glob("*.py"):
            if src.name != "plugin.py":
                shutil.copy2(src, payload / src.name)
        plugin = payload / "user/plugins/ida_free_mcp.py"
        plugin.parent.mkdir(parents=True)
        shutil.copy2(core.REPO / "scripts/mcp/plugin.py", plugin)
        config = {"mcpServers": {"ida-free": {"command": str(root / STATE / "runtime/python.exe"),
                   "args": [str(root / STATE / "server.py"), "stdio", "--agent=codex"]}}}
        core.atomic_json(payload / "mcp-config.json", config)
        pairs = [(p, p.relative_to(stage).as_posix()) for p in sorted(payload.rglob("*")) if p.is_file()]
        pairs.append((core.REPO / "scripts" / LAUNCHER, LAUNCHER))
        data = deploy(root, pairs, target, dll, dependencies)
    print(f"MCP installed. Client configuration: {root / STATE / 'mcp-config.json'}", flush=True)
    print(f"Interactive GUI: {root / LAUNCHER}", flush=True)
    return data
