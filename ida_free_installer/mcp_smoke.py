"""Exercise the six official tools over real MCP stdio, including lease sharing."""
import json
from pathlib import Path
import queue
import subprocess
import threading
import time
import uuid

from . import core, mcp
from .smoke import make_fixture


class Client:
    def __init__(self, root, folder, timeout, *, state_dir=mcp.STATE, entry="server.py"):
        self.timeout, self.serial, self.queue = timeout, 0, queue.Queue()
        self.error = (folder / (uuid.uuid4().hex[:8] + "-server.log")).open("wb")
        state = root / state_dir
        self.process = subprocess.Popen([str(state / "runtime/python.exe"), str(state / entry), "stdio", "--agent=ida-free-smoke"],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.error,
                                        creationflags=subprocess.CREATE_NO_WINDOW)
        def reader():
            for line in self.process.stdout:
                self.queue.put(line)
            self.queue.put(None)
        threading.Thread(target=reader, daemon=True).start()
        try:
            self.request("initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "ida-free-smoke", "version": "1"}})
            self.process.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            self.process.stdin.flush()
        except BaseException:
            self.close()
            raise

    def request(self, method, params):
        self.serial += 1
        message = {"jsonrpc": "2.0", "id": self.serial, "method": method, "params": params}
        self.process.stdin.write((json.dumps(message) + "\n").encode())
        self.process.stdin.flush()
        while True:
            line = self.queue.get(timeout=self.timeout)
            if line is None:
                raise RuntimeError("MCP server exited; inspect test server log")
            response = json.loads(line)
            if response.get("id") != self.serial:
                continue
            if "error" in response:
                raise RuntimeError(response["error"])
            return response["result"]

    def tool(self, name, **arguments):
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        if result.get("isError"):
            raise RuntimeError(result)
        if "structuredContent" in result:
            return result["structuredContent"]
        content = result.get("content", [])
        text = "\n".join(c["text"] for c in content if c["type"] == "text")
        try:
            return json.loads(text)
        except ValueError:
            return text

    def close(self):
        if self.process.poll() is None:
            self.process.stdin.close()
            try:
                self.process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                self.process.wait(timeout=10)
        self.error.close()


def smoke(root, timeout=90):
    if not 10 <= timeout <= 600:
        raise ValueError("MCP timeout must be between 10 and 600 seconds")
    data = mcp.verify(root)
    nonce = uuid.uuid4().hex
    folder = core.contained(root, mcp.STATE + "/tests/" + nonce)
    folder.mkdir(parents=True)
    fixture = folder / "fixture.exe"
    make_fixture(fixture)
    print(f"MCP stdio smoke test: {folder}", flush=True)
    clients, report = [], {"ok": False, "nonce": nonce, "fixture": str(fixture)}
    gui_process = None
    try:
        a = Client(root, folder, timeout)
        clients.append(a)
        names = {t["name"] for t in a.request("tools/list", {})["tools"]}
        required = {"open_database", "execute_python", "reference", "list_databases", "save_database", "close_database"}
        if not required <= names:
            raise AssertionError(f"Missing MCP tools: {required - names}")
        report["tools"] = sorted(required)
        reference = a.tool("reference", query="Functions.get_all get_disassembly set_name get_comment set_comment")
        if "get_disassembly" not in str(reference):
            raise AssertionError("API reference lookup failed")
        report["open"] = a.tool("open_database", path=str(fixture))
        code = (
            "import os,sys,ida_kernwin,ida_funcs,ida_bytes,ida_name,idautils\n"
            "f=db.functions.get_at(0x140001000)\n"
            "assert f is not None\n"
            f"assert ida_funcs.set_func_cmt(f, {nonce!r}, False)\n"
            "assert ida_name.set_name(f.start_ea, 'mcp_verified_add', ida_name.SN_CHECK)\n"
            "{'pid':os.getpid(),'executable':sys.executable,'kernel':ida_kernwin.get_kernel_version(),"
            "'functions':[{'ea':v.start_ea,'asm':db.functions.get_disassembly(v)} for v in db.functions],"
            "'callers':[x.frm for x in idautils.XrefsTo(f.start_ea)],'bytes':ida_bytes.get_bytes(f.start_ea,4).hex()}"
        )
        report["execution"] = a.tool("execute_python", code=code, timeout=30)
        value = report["execution"]["result"]
        if Path(value["executable"]).resolve() != root / "ida.exe" or value["kernel"] != "9.4" or value["bytes"] != "8d0411c3" or len(value["functions"]) != 2 or not value["callers"]:
            raise AssertionError(value)
        report["list"] = a.tool("list_databases")
        b = Client(root, folder, timeout)
        clients.append(b)
        b.tool("open_database", path=str(fixture))
        second = b.tool("execute_python", code="import os\nos.getpid()")
        if second["result"] != value["pid"]:
            raise AssertionError("Two clients did not share the same Free process")
        report["save"] = a.tool("save_database")
        report["first_close"] = a.tool("close_database")
        if report["first_close"]["final_lease"]:
            raise AssertionError("First client closed another client's worker")
        b.tool("execute_python", code="len(list(db.functions))")
        report["last_close"] = b.tool("close_database")
        if not report["last_close"]["final_lease"]:
            raise AssertionError("Last client did not shut down the managed Qt worker")
        idb = report["save"]["path"]
        a.tool("open_database", path=idb)
        report["persisted"] = a.tool("execute_python", code="import ida_funcs,ida_name\nf=ida_funcs.get_func(0x140001000)\n{'name':ida_name.get_name(f.start_ea),'comment':ida_funcs.get_func_cmt(f,False)}")
        if report["persisted"]["result"] != {"name": "mcp_verified_add", "comment": nonce}:
            raise AssertionError("Saved changes did not survive reopening")
        a.tool("close_database")
        # Start a separate ordinary GUI host ourselves (hidden only for this test).
        # It must survive release of the final MCP lease.
        gui_fixture = folder / "gui-fixture.exe"
        make_fixture(gui_fixture)
        env = core.clean_environment(root, data["python_dll"], root / mcp.STATE / "user")
        for key in ("IDA_FREE_MCP_WORKER", "IDA_FREE_MCP_SUFFIX", "IDA_FREE_MCP_GRACE"):
            env.pop(key, None)
        env["IDA_NEXUS_STATE_DIR"] = str(root / mcp.STATE / "nexus")
        startup = subprocess.STARTUPINFO()
        startup.dwFlags = subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = 0
        gui_process = subprocess.Popen([str(root / "ida.exe"), "-c", "-TPortable executable for AMD64 (PE)",
                                        f"-L{folder / 'gui.log'}", str(gui_fixture)], env=env, cwd=root, startupinfo=startup)
        deadline = time.monotonic() + timeout
        while True:
            instances = a.tool("list_databases")["instances"]
            if any(Path(row["path"]).resolve() == gui_fixture for row in instances):
                break
            if gui_process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("Ordinary GUI did not register; inspect gui.log")
            time.sleep(0.2)
        a.tool("open_database", path=str(gui_fixture))
        gui_pid = a.tool("execute_python", code="import os\nos.getpid()")
        if gui_pid["result"] != gui_process.pid:
            raise AssertionError("MCP did not attach to the manually opened GUI")
        report["manual_gui_close"] = a.tool("close_database")
        if report["manual_gui_close"]["final_lease"] or gui_process.poll() is not None:
            raise AssertionError("Releasing a manual GUI lease closed its process")
        a.tool("open_database", path=str(gui_fixture))
        a.tool("save_database")
        try:
            a.tool("execute_python", code="import ida_kernwin,ida_pro\nida_kernwin.execute_ui_requests((lambda: ida_pro.qexit(0),))")
        except RuntimeError:
            # IDA can complete qexit before sending the RPC result. The exact
            # Popen handle and successful exit code below are authoritative.
            pass
        if gui_process.wait(timeout=20) != 0:
            raise AssertionError("Manual GUI test helper did not exit cleanly")
        report["ok"] = True
    finally:
        for client in reversed(clients):
            client.close()
        if gui_process is not None and gui_process.poll() is None:
            gui_process.terminate()  # Only the private test helper started above.
            gui_process.wait(timeout=10)
        core.atomic_json(folder / "result.json", report)
    core.atomic_json(root / mcp.STATE / "last-smoke.json", report)
    print("PASS: six MCP tools; actual Free process; analysis, xrefs, edits, save/reopen; shared leases and automatic shutdown; manual GUI retained.", flush=True)
    return report
