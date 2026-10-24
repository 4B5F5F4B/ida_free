import contextlib
import datetime
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tempfile

from .downloads import ASSETS, fetch, safe_extract, sha256
from .pe import PE, audit_bindings
from . import windows

STATE_DIR = ".ida-free-idapython"
MANIFEST = f"{STATE_DIR}/manifest.json"
REPO = Path(__file__).resolve().parent.parent


def contained(root, relative):
    """Reject absolute/traversal paths and all existing Windows reparse points."""
    rel = PurePosixPath(str(relative).replace("\\", "/"))
    if rel.is_absolute() or not rel.parts or any(p in ("..", ".") or ":" in p for p in rel.parts):
        raise ValueError(f"Unsafe relative path: {relative}")
    root = Path(root).resolve()
    current = root
    for part in rel.parts:
        current = current / part
        if current.exists() or current.is_symlink():
            st = current.lstat()
            if current.is_symlink() or getattr(st, "st_file_attributes", 0) & 0x400:
                raise ValueError(f"Reparse point in destination: {current}")
    if not current.resolve().is_relative_to(root) or current == root:
        raise ValueError("Destination escapes IDA directory")
    return current


def atomic_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)


def atomic_copy_new(source, destination):
    """Never expose a partial installed file, and never overwrite an existing file."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".ida-free-copy-", suffix=".tmp", dir=destination.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as out, Path(source).open("rb") as incoming:
            shutil.copyfileobj(incoming, out)
            out.flush()
            os.fsync(out.fileno())
        if os.name == "nt":
            os.rename(temporary, destination)  # Windows rename refuses an existing target.
        else:
            os.link(temporary, destination)  # Same guarantee for platform-independent unit tests.
    finally:
        temporary.unlink(missing_ok=True)


@contextlib.contextmanager
def installation_lock(root):
    import msvcrt
    path = contained(root, f"{STATE_DIR}/operation.lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as lock:
        if path.stat().st_size == 0:
            lock.write(b"0")
            lock.flush()
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise RuntimeError("Another installer operation is using this directory") from exc
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def check_target(root):
    root = Path(root).resolve(strict=True)
    if not str(root).isascii():
        raise ValueError("This IDA Free build cannot load its native modules from a non-ASCII installation path. Install IDA in an English/ASCII path (spaces are supported).")
    if PE(root / "ida.exe").machine != 0x8664 or PE(root / "ida.dll").machine != 0x8664:
        raise ValueError("IDA must be the Windows AMD64 build")
    version = windows.file_version(root / "ida.exe")
    if version[:2] != (9, 4):
        raise ValueError(f"Expected IDA 9.4, got {version[0]}.{version[1]}")
    # Check edition without opening or copying any license contents.
    if not list(root.glob("idafree*.hexlic")) and not (root / "Uninstall IDA Free 9.4.lnk").exists():
        raise ValueError("No IDA Free installation marker found; check --ida-dir")
    return {"version": list(version), "core_sha256": {n: sha256(root / n) for n in ("ida.exe", "ida.dll")}}


def clean_environment(root, dll, isolated_user=None):
    env = os.environ.copy()
    for name in ("IDADIR", "PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV", "IDAPYTHON_VENV_EXECUTABLE", "IDAPYTHON_FORCE_UNCONFIGURED", "IDAPYTHON_DYNLOAD_BASE"):
        env.pop(name, None)
    env["PATH"] = str(Path(dll).parent) + os.pathsep + env.get("PATH", "")
    if isolated_user is not None:
        env["IDAUSR"] = str(isolated_user)
    return env


def check_python(dll):
    dll = Path(dll).resolve(strict=True)
    if PE(dll).machine != 0x8664 or not (dll.parent / "python3.dll").is_file():
        raise ValueError("Python needs AMD64 python3.dll and python3xx.dll in the same directory")
    executable = dll.parent / "python.exe"
    code = "import sys,struct,json; print(json.dumps({'version':list(sys.version_info[:3]),'bits':struct.calcsize('P')*8}))"
    result = subprocess.run([str(executable), "-I", "-c", code], capture_output=True, text=True, check=True, timeout=30,
                            env=clean_environment(dll.parent, dll))
    info = json.loads(result.stdout.strip())
    if info["bits"] != 64 or info["version"][:2] not in ([3, 11], [3, 12], [3, 13]):
        raise ValueError(f"Expected CPython 3.11-3.13 x64, got {info}")
    expected_name = f"python{info['version'][0]}{info['version'][1]}.dll"
    if dll.name.lower() != expected_name:
        raise ValueError("Python DLL and python.exe versions differ")
    return info


def read_manifest(root):
    data = json.loads(contained(root, MANIFEST).read_text(encoding="utf-8"))
    if data.get("schema") != 1 or Path(data["root"]).resolve() != root.resolve():
        raise ValueError("Manifest belongs to another directory or schema; moving an installed IDA requires reinstalling")
    seen = set()
    for row in data["files"]:
        contained(root, row["path"])
        key = row["path"].casefold()
        allowed = key in ("plugins/idapython3.dll", "cfg/idapython.cfg", "start-ida-free.ps1", f"{STATE_DIR}/launch.py") or key.startswith(("python/", f"{STATE_DIR}/runtime/"))
        if key in seen or not allowed or type(row["owned"]) is not bool or not re.fullmatch("[0-9a-f]{64}", row["sha256"]):
            raise ValueError("Invalid manifest file entry")
        seen.add(key)
    return data


def verify_files(root, data, allow_missing=False):
    for name, digest in data["target"]["core_sha256"].items():
        if name not in ("ida.exe", "ida.dll") or sha256(root / name) != digest:
            raise ValueError(f"IDA core changed: {name}")
    for row in data["files"]:
        path = contained(root, row["path"])
        if allow_missing and not path.exists():
            continue
        if not path.is_file() or sha256(path) != row["sha256"]:
            raise ValueError(f"Installed file missing or modified; refusing to overwrite/remove: {row['path']}")


def verify(root, registry=None):
    registry = registry or windows.Registry()
    data = read_manifest(root)
    if data["status"] != "installed":
        raise ValueError("Interrupted installation. Run uninstall to recover before reinstalling.")
    verify_files(root, data)
    if registry.get() != data["registry_installed"]:
        raise ValueError("IDA's shared Python3TargetDLL setting changed; reinstall after uninstall, or select this DLL again: " + data["python_dll"])
    check_python(data["python_dll"])
    print(f"Verified {len(data['files'])} files; IDA core unchanged; Python configured.", flush=True)
    return data


def restore_registry(registry, data):
    if registry.get() == data["registry_installed"]:
        previous = data["registry_previous"]
        # Avoid restoring a dangling value after another managed installation was removed.
        if previous and not Path(os.path.expandvars(previous["value"])).is_file():
            print("Previous Python DLL no longer exists; removing the stale setting.", flush=True)
            previous = None
        registry.set(previous)
    else:
        print("Python registry setting was changed separately; preserving the current value.", flush=True)


def uninstall(root, registry=None):
    registry = registry or windows.Registry()
    data = read_manifest(root)
    verify_files(root, data, allow_missing=data["status"] in ("installing", "removing"))
    data["status"] = "removing"
    atomic_json(contained(root, MANIFEST), data)
    # Restore registry before deleting the runtime to avoid leaving a dangling DLL path.
    restore_registry(registry, data)
    for row in reversed(data["files"]):
        if row["owned"]:
            contained(root, row["path"]).unlink(missing_ok=True)
    data["status"] = "removed"
    atomic_json(contained(root, f"{STATE_DIR}/last-uninstall.json"), data)
    contained(root, MANIFEST).unlink()
    print("Uninstalled managed files; pre-existing matching files, caches and test reports retained.", flush=True)


def deploy(root, pairs, target, python_dll, registry=None):
    """Journal first; no overwrite of conflicting files; crash recovery via uninstall."""
    registry = registry or windows.Registry()
    rows, seen = [], set()
    for src, relative in pairs:
        dst = contained(root, relative)
        key = str(relative).casefold()
        if key in seen:
            raise ValueError(f"Duplicate install path: {relative}")
        seen.add(key)
        digest = sha256(src)
        owned = not dst.exists()
        if not owned and (not dst.is_file() or sha256(dst) != digest):
            raise ValueError(f"Conflicting existing file (nothing changed): {dst}")
        rows.append({"path": str(relative), "sha256": digest, "owned": owned})
    data = {
        "schema": 1, "status": "installing", "root": str(root), "target": target,
        "installed_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "assets": ASSETS, "python_dll": str(python_dll),
        "registry_previous": registry.get(), "registry_installed": {"value": str(python_dll), "type": 1},
        "files": rows,
    }
    atomic_json(contained(root, MANIFEST), data)
    try:
        for (source, relative), row in zip(pairs, rows):
            if row["owned"]:
                dst = contained(root, relative)
                atomic_copy_new(source, dst)
        registry.set(data["registry_installed"])
        verify_files(root, data)
        data["status"] = "installed"
        atomic_json(contained(root, MANIFEST), data)
    except BaseException:
        # Keep the journal if cleanup cannot safely complete (e.g. partial/modified file).
        try:
            uninstall(root, registry)
        except Exception as cleanup_error:
            print(f"Recovery journal retained: {cleanup_error}", flush=True)
        raise
    return data


def install(root, cache, offline=False, python_dll=None):
    target = check_target(root)
    if contained(root, MANIFEST).exists():
        return verify(root)
    archive = fetch("idapython", cache, offline)
    config = fetch("config", cache, offline)
    runtime_archive = fetch("python", cache, offline) if python_dll is None else None
    with tempfile.TemporaryDirectory(prefix="ida-free-stage-") as folder:
        stage = Path(folder)
        safe_extract(archive, stage / "payload")
        payload = stage / "payload/idapython-windows"
        modules = audit_bindings(root / "ida.dll", payload)
        print(f"IDA 9.4 x64: {modules} native modules have matching kernel imports.", flush=True)
        pairs = []
        for src in sorted(payload.rglob("*")):
            if src.is_file():
                relative = src.relative_to(payload).as_posix()
                if not (relative.startswith("python/") or relative == "plugins/idapython3.dll"):
                    raise ValueError(f"Unexpected upstream payload: {relative}")
                pairs.append((src, relative))
        pairs.append((config, "cfg/idapython.cfg"))
        if runtime_archive:
            runtime = stage / "runtime"
            safe_extract(runtime_archive, runtime)
            check_python(runtime / "python313.dll")
            python_dll = contained(root, f"{STATE_DIR}/runtime/python313.dll")
            pairs.extend((p, f"{STATE_DIR}/runtime/{p.relative_to(runtime).as_posix()}") for p in sorted(runtime.rglob("*")) if p.is_file())
        else:
            python_dll = Path(python_dll).resolve(strict=True)
            check_python(python_dll)
        pairs.extend([(REPO / "scripts/launch.py", f"{STATE_DIR}/launch.py"),
                      (REPO / "scripts/Start-IDA-Free.ps1", "Start-IDA-Free.ps1")])
        data = deploy(root, pairs, target, python_dll)
    print("Installed. Start IDA with Start-IDA-Free.ps1; run 'smoke' for an actual runtime test.", flush=True)
    return data
