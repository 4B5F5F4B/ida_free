import argparse
import os
from pathlib import Path
import sys

from . import core, downloads, windows


def main(argv=None):
    parser = argparse.ArgumentParser(description="Install matching IDAPython into Windows x64 IDA Free 9.4; never patch IDA binaries.")
    parser.add_argument("action", choices=["install", "verify", "uninstall", "smoke", "download", "mcpinstall", "mcpverify", "mcpuninstall", "mcpsmoke", "mcpdownload", "headlessinstall", "headlessverify", "headlessuninstall", "headlesssmoke", "headlessdownload"])
    parser.add_argument("--ida-dir", type=Path)
    parser.add_argument("--cache-dir", type=Path, default=Path(os.environ.get("LOCALAPPDATA", Path.home())) / "ida-free-idapython/cache")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--python-dll", type=Path, help="Use an existing CPython 3.11-3.13 x64 DLL instead of the managed runtime")
    parser.add_argument("--native-dir", type=Path, help="Prebuilt native artifact for HeadlessInstall; otherwise compile with MSVC x64")
    parser.add_argument("--timeout", type=int, default=90, help="Runtime smoke test timeout (seconds)")
    args = parser.parse_args(argv)
    try:
        if args.action == "headlessdownload":
            from . import headless
            headless.download(args.cache_dir, args.offline)
            return 0
        if args.action == "mcpdownload":
            from . import mcp
            mcp.download(args.cache_dir, args.offline)
            print(f"All pinned MCP assets verified in {args.cache_dir}")
            return 0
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
        if args.action in ("install", "uninstall", "mcpuninstall"):
            windows.require_closed(root)
        with core.installation_lock(root):
            if args.action.startswith("headless"):
                from . import headless
                if args.action == "headlessinstall":
                    headless.install(root, args.cache_dir, args.offline, args.native_dir)
                elif args.action == "headlessverify":
                    headless.verify(root)
                elif args.action == "headlessuninstall":
                    headless.uninstall(root)
                else:
                    from .headless_smoke import smoke
                    smoke(root, args.timeout)
            elif args.action.startswith("mcp"):
                from . import mcp
                if args.action == "mcpinstall":
                    mcp.install(root, args.cache_dir, args.offline)
                elif args.action == "mcpverify":
                    mcp.verify(root)
                elif args.action == "mcpuninstall":
                    pids = windows.running_target(root / mcp.STATE / "runtime", "python.exe")
                    if pids:
                        raise ValueError(f"Stop MCP clients/servers before uninstall (PID: {pids})")
                    mcp.uninstall(root)
                else:
                    from .mcp_smoke import smoke
                    smoke(root, args.timeout)
            elif args.action == "install":
                core.install(root, args.cache_dir, args.offline, args.python_dll)
            elif args.action == "verify":
                core.verify(root)
            elif args.action == "uninstall":
                if (root / ".ida-free-headless/manifest.json").exists():
                    raise ValueError("Run HeadlessUninstall before uninstalling IDAPython")
                if (root / ".ida-free-mcp/manifest.json").exists():
                    raise ValueError("Run MCPUninstall before uninstalling IDAPython")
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
