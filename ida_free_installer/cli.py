import argparse
import os
from pathlib import Path
import sys

from . import core, downloads, windows


def main(argv=None):
    parser = argparse.ArgumentParser(description="Install IDAPython and build/install Ghidra into Windows x64 IDA Free 9.4; never patch IDA binaries.")
    parser.add_argument("action", choices=["install", "verify", "uninstall", "smoke", "download", "ghidrainstall", "ghidraverify", "ghidrauninstall", "ghidradownload", "mcpinstall", "mcpverify", "mcpuninstall", "mcpsmoke", "mcpdownload", "headlessinstall", "headlessverify", "headlessuninstall", "headlesssmoke", "headlessdownload"])
    parser.add_argument("--ida-dir", type=Path)
    parser.add_argument("--cache-dir", type=Path, default=Path(os.environ.get("LOCALAPPDATA", Path.home())) / "ida-free-idapython/cache")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--python-dll", type=Path, help="Use an existing CPython 3.11-3.13 x64 DLL instead of the managed runtime")
    parser.add_argument("--native-dir", type=Path, help="Prebuilt native artifact for HeadlessInstall; otherwise compile with MSVC x64")
    parser.add_argument("--skip-ghidra", action="store_true", help="Install/Download only IDAPython (default includes Ghidra)")
    parser.add_argument("--ghidra-artifact", type=Path, help="Use an extracted matching Ghidra artifact instead of compiling")
    parser.add_argument("--ghidra-source", type=Path, help="Existing clean pinned Ghidra checkout")
    parser.add_argument("--sdk-dir", type=Path, help="Existing pinned IDA SDK src directory")
    parser.add_argument("--build-jobs", type=int, default=6, help="Ghidra compiler parallelism (1..64)")
    parser.add_argument("--timeout", type=int, default=90, help="Runtime smoke test timeout (seconds)")
    args = parser.parse_args(argv)
    try:
        if args.skip_ghidra and args.action not in ("install", "download"):
            raise ValueError("--skip-ghidra is only valid with Install or Download")
        if args.skip_ghidra and args.ghidra_artifact:
            raise ValueError("--skip-ghidra cannot be combined with --ghidra-artifact")
        if args.ghidra_artifact and args.action not in ("install", "ghidrainstall"):
            raise ValueError("--ghidra-artifact is only valid with Install or GhidraInstall")
        if not 1 <= args.build_jobs <= 64:
            raise ValueError("--build-jobs must be between 1 and 64")
        if args.action == "ghidradownload":
            from . import ghidra
            ghidra.download(args.cache_dir, args.offline, args.ghidra_source, args.sdk_dir)
            return 0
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
            if not args.skip_ghidra:
                from . import ghidra
                ghidra.download(args.cache_dir, args.offline, args.ghidra_source, args.sdk_dir)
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
            if args.action.startswith("ghidra"):
                from . import ghidra
                if args.action == "ghidrainstall":
                    ghidra.require_closed(root)
                    artifact = ghidra.prepare_install(root, args.cache_dir, args.offline, args.ghidra_artifact,
                                                     args.build_jobs, args.ghidra_source, args.sdk_dir)
                    ghidra.install_prepared(root, artifact)
                elif args.action == "ghidraverify":
                    ghidra.verify(root)
                else:
                    ghidra.uninstall(root)
            elif args.action.startswith("headless"):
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
                if not args.skip_ghidra:
                    from . import ghidra
                    ghidra.require_closed(root)
                    # Build and check file conflicts before changing IDAPython or HKCU.
                    artifact = ghidra.prepare_install(root, args.cache_dir, args.offline, args.ghidra_artifact,
                                                     args.build_jobs, args.ghidra_source, args.sdk_dir)
                    ghidra.require_closed(root)
                core.install(root, args.cache_dir, args.offline, args.python_dll)
                if not args.skip_ghidra:
                    try:
                        ghidra.install_prepared(root, artifact)
                    except BaseException:
                        print("IDAPython is installed, but Ghidra did not finish. Run GhidraUninstall if its journal exists, then retry Install.", file=sys.stderr)
                        raise
                    print("Installed and verified IDAPython + Ghidra. Restart IDA and press F5 in an x86/x64 function.", flush=True)
            elif args.action == "verify":
                core.verify(root)
                from . import ghidra
                if ghidra.active(root):
                    ghidra.verify(root)
            elif args.action == "uninstall":
                if (root / ".ida-free-headless/manifest.json").exists():
                    raise ValueError("Run HeadlessUninstall before uninstalling IDAPython")
                if (root / ".ida-free-mcp/manifest.json").exists():
                    raise ValueError("Run MCPUninstall before uninstalling IDAPython")
                from . import ghidra
                if ghidra.active(root):
                    # Refuse IDAPython conflicts before removing either component.
                    data = core.read_manifest(root)
                    core.verify_files(root, data, allow_missing=data['status'] in ('installing', 'removing'))
                    ghidra.uninstall(root)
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
