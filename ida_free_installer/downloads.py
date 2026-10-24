import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import time
import urllib.request
import zipfile

ASSETS = json.loads((Path(__file__).resolve().parent.parent / "assets.json").read_text(encoding="utf-8"))


def sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fetch(name, cache, offline=False):
    return fetch_asset(ASSETS[name], cache, offline)


def fetch_asset(asset, cache, offline=False):
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    target = cache / asset["filename"]
    if target.is_file() and sha256(target) == asset["sha256"]:
        return target
    if offline:
        raise ValueError(f"Offline cache missing or corrupt: {target}")
    temporary = target.with_name(target.name + f".{os.getpid()}.part")
    try:
        for attempt in range(3):
            try:
                print(f"Downloading {asset['url']}", flush=True)
                request = urllib.request.Request(asset["url"], headers={"User-Agent": "ida-free-idapython/1.0"})
                with urllib.request.urlopen(request, timeout=60) as response, temporary.open("wb") as out:
                    total = 0
                    while chunk := response.read(1024 * 1024):
                        total += len(chunk)
                        if total > asset["max_bytes"]:
                            raise ValueError("Download exceeded expected maximum size")
                        out.write(chunk)
                if sha256(temporary) != asset["sha256"]:
                    raise ValueError(f"SHA-256 mismatch: {asset['filename']}")
                temporary.replace(target)
                return target
            except (OSError, TimeoutError):
                if attempt == 2:
                    raise
                time.sleep(attempt + 1)
    finally:
        temporary.unlink(missing_ok=True)


def safe_extract(archive, destination):
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    seen, total = set(), 0
    with zipfile.ZipFile(archive) as z:
        if len(z.infolist()) > 10000:
            raise ValueError("Too many ZIP entries")
        validated = []
        for info in z.infolist():
            name = info.filename.replace("\\", "/")
            rel = PurePosixPath(name)
            if rel.is_absolute() or any(p in ("..", ".") or ":" in p or p.endswith((" ", ".")) for p in rel.parts):
                raise ValueError(f"Unsafe ZIP path: {name}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise ValueError(f"ZIP symlink rejected: {name}")
            key = name.rstrip("/").casefold()
            if key in seen:
                raise ValueError(f"Duplicate ZIP path: {name}")
            seen.add(key)
            total += info.file_size
            if total > 512 * 1024 * 1024:
                raise ValueError("ZIP expands beyond limit")
            path = (destination / str(rel)).resolve()
            if not path.is_relative_to(destination) or path == destination:
                raise ValueError(f"ZIP escapes destination: {name}")
            validated.append((info, path))
        for info, path in validated:
            if info.is_dir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with z.open(info) as source, path.open("xb") as target:
                    while chunk := source.read(1024 * 1024):
                        target.write(chunk)
