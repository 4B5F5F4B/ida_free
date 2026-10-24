"""Official ida-mcp with one version-locked Nexus spawner adapter for IDA Free."""
import dataclasses
import os
from pathlib import Path
import struct
import subprocess
import sys

# Embedded CPython's ._pth deliberately omits the script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT, STATE, environment, prepare


def detect_file_type(path):
    with Path(path).open("rb") as stream:
        header = stream.read(64)
        if header[:2] == b"MZ" and len(header) == 64:
            stream.seek(struct.unpack_from("<I", header, 0x3C)[0])
            pe = stream.read(6)
            if pe[:4] == b"PE\0\0":
                return {0x8664: "Portable executable for AMD64 (PE)", 0x14C: "Portable executable for 80386 (PE)"}.get(struct.unpack_from("<H", pe, 4)[0])
    return None


def install_adapter(data):
    from importlib.metadata import version
    if version("ida-nexus") != "0.14.1" or version("ida-mcp") != "20261023.0.2":
        raise RuntimeError("Unsupported upstream version; restore the locked MCP packages")
    import ida_nexus.handle as handle
    from ida_nexus._launch import plan_input, ida_switches
    from ida_nexus._resolver import SpawnedWorker
    from ida_nexus._registry import LOG_DIR, ensure_private_directory

    def spawn(source, expected_idb, lease_grace, options):
        input_path, options, output = plan_input(source, expected_idb, options)
        if Path(input_path).suffix.lower() not in (".i64", ".idb") and not options.file_type:
            kind = detect_file_type(input_path)
            if kind is None:
                raise ValueError("Free automatic loading requires x86/x64 PE, an existing .i64, or an explicit supported load_options.file_type. Open other formats with the GUI launcher first.")
            options = dataclasses.replace(options, file_type=kind)
        suffix = os.urandom(3).hex()
        log = ensure_private_directory(LOG_DIR) / (suffix + ".log")
        options = dataclasses.replace(options, log_file=str(log), load_resources=False)
        args = [str(ROOT / "ida.exe"), *ida_switches(options, output_database=output, defer_analysis=False), input_path]
        env = environment(data)
        if not options.gui:
            env.update(IDA_FREE_MCP_WORKER="1", IDA_FREE_MCP_SUFFIX=suffix, IDA_FREE_MCP_GRACE=str(lease_grace))
        startup = subprocess.STARTUPINFO()
        startup.dwFlags = subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = 1 if options.gui else 0
        process = subprocess.Popen(args, env=env, cwd=ROOT, startupinfo=startup,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return SpawnedWorker(process, log, suffix, "gui")

    resolve = handle.resolve_instance
    def free_resolve(*args, **kwargs):
        # Keep upstream locking, discovery, leases, crash recovery and dispatch.
        return resolve(*args, **kwargs, spawner=spawn)
    handle.resolve_instance = free_resolve


def main():
    data = prepare()
    install_adapter(data)
    # Adapt user-visible capability descriptions to the actual Qt host.
    # Tool implementations, validation, protocol and results stay upstream.
    from typing import Annotated
    from ida_mcp import mcp as official
    methods = official.mcp.tools.methods
    methods["open_database"].__doc__ = """Open an x86/x64 PE or existing IDA database in IDA Free 9.4. Reuse an attached GUI database when available. Otherwise start a managed Qt worker, initially hidden, requiring an interactive Windows desktop. gui=true opens a normal visible GUI that remains open after the lease is released. Use reference before execute_python. Loader options apply only to newly opened databases."""
    methods["open_database"].__annotations__["gui"] = Annotated[bool, "Open a visible GUI that stays open. Use only when the user asks for a GUI; otherwise use an initially hidden managed Qt worker."]
    methods["close_database"].__doc__ = """Release this client's database lease. The last lease on an automatically started Free Qt worker saves and closes that worker; final_lease is true. Manually opened GUI databases remain open. Other clients' leases are preserved."""
    official.CloseDatabaseResult.__annotations__["final_lease"] = Annotated[bool, "True if this release saved and shut down the last managed Qt worker lease. False for other active leases or manually opened GUI databases."]
    methods["list_databases"].__doc__ = """List databases in this IDA Free installation's isolated Nexus registry, including managed Qt workers and GUI instances started with Start-IDA-Free-With-MCP.ps1."""
    official._gui_plugin_installed = lambda: (STATE / "user/plugins/ida_free_mcp.py").is_file()
    official.mcp.instructions = "IDA Free 9.4 analysis via official IDA MCP with a Qt worker adapter. Use reference before execute_python. Automatically started workers use the desktop GUI runtime, initially hidden; they are not idat/idalib. Read and write supported database APIs; decompilation depends on the installed Free cloud decompiler."
    from ida_mcp.cli import main as official_main
    return official_main()


if __name__ == "__main__":
    raise SystemExit(main())
