import argparse
import os
from pathlib import Path
import sys

from . import core, downloads, windows


def main(argv=None):
    parser = argparse.ArgumentParser(description="Install matching IDAPython into Windows x64 IDA Free 9.4; never patch IDA binaries.")
    parser.add_argument("action", choices=["install", "verify", "uninstall", "smoke", "download"])
    parser.add_argument("--ida-dir", type=Path)
    parser.add_argument("--cache-dir", type=Path, default=Path(os.environ.get("LOCALAPPDATA", Path.home())) / "ida-free-idapython/cache")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--python-dll", type=Path, help="Use an existing CPython 3.11-3.13 x64 DLL instead of the managed runtime")
    parser.add_argument("--timeout", type=int, default=90, help="Runtime smoke test timeout (seconds)")
    args = parser.parse_args(argv)
    try:
        if args.action == "download":
            for name in downloads.ASSETS:
                downloads.fetch(name, args.cache_dir, args.offline)
            print(f"All pinned assets verified in {args.cache_dir}")
            return 0
        if os.name != "nt":
            raise ValueError("Installation is supported only on Windows x64")
        if args.ida_dir is None:
            raise ValueError("--ida-dir is required")
        root = args.ida_dir.resolve(strict=True)
        core.check_target(root)
        if args.action in ("install", "uninstall"):
            windows.require_closed(root)
        with core.installation_lock(root):
            if args.action == "install":
                core.install(root, args.cache_dir, args.offline, args.python_dll)
            elif args.action == "verify":
                core.verify(root)
            elif args.action == "uninstall":
                core.uninstall(root)
            else:
                if not 10 <= args.timeout <= 600:
                    raise ValueError("--timeout must be between 10 and 600 seconds")
                from .smoke import smoke
                smoke(root, args.timeout)
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        if isinstance(exc, PermissionError):
            print("Use an elevated PowerShell for a protected IDA folder, under the SAME Windows user account.", file=sys.stderr)
        return 1
