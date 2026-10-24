"""Actual official MCP/idalib integration tests, with native-process evidence."""
from pathlib import Path
import struct
import time
import uuid

from . import core, headless, windows
from .mcp_smoke import Client
from .smoke import make_fixture

EVIDENCE = '''import ctypes,os,sys,ida_kernwin,ida_hexrays
k=ctypes.WinDLL('kernel32')
k.GetModuleHandleW.argtypes=[ctypes.c_wchar_p]
k.GetModuleHandleW.restype=ctypes.c_void_p
k.GetModuleFileNameW.argtypes=[ctypes.c_void_p,ctypes.c_wchar_p,ctypes.c_uint]
def module_path(name):
    module=k.GetModuleHandleW(name)
    if not module: return None
    buf=ctypes.create_unicode_buffer(32768)
    k.GetModuleFileNameW(module,buf,len(buf))
    return buf.value
u=ctypes.WinDLL('user32')
window_count=[0]
CALLBACK=ctypes.WINFUNCTYPE(ctypes.c_int,ctypes.c_void_p,ctypes.c_void_p)
@CALLBACK
def window_callback(hwnd,param):
    pid=ctypes.c_uint()
    u.GetWindowThreadProcessId(ctypes.c_void_p(hwnd),ctypes.byref(pid))
    if pid.value==os.getpid(): window_count[0]+=1
    return 1
u.EnumWindows(window_callback,0)
{'pid':os.getpid(),'executable':sys.executable,'kernel':ida_kernwin.get_kernel_version(),
 'is_library':ida_kernwin.is_ida_library(None,0,None),'is_gui':ida_kernwin.is_idaq(),
 'kernel_path':module_path('ida.dll'),'host_path':module_path('idalib.dll'),
 'qt_modules':[module_path(n) for n in ('Qt6Core.dll','Qt6Gui.dll','Qt6Widgets.dll')],
 'windows':window_count[0],'python':sys.version.split()[0],
 'host_abi':ctypes.CDLL(module_path('idalib.dll')).ida_free_headless_abi()}
'''


def smoke(root, timeout=90):
    if not 10 <= timeout <= 600:
        raise ValueError("--timeout must be between 10 and 600 seconds")
    headless.verify(root)
    nonce = uuid.uuid4().hex
    folder = core.contained(root, headless.STATE + "/tests/" + nonce)
    folder.mkdir(parents=True)
    fixture = folder / "fixture with spaces.exe"
    make_fixture(fixture)
    data = bytearray(fixture.read_bytes())
    text = b"headless-native-string\0"
    struct.pack_into("<I", data, 0x190, 512)  # Include the data string in VirtualSize.
    data[640:640 + len(text)] = text
    fixture.write_bytes(data)
    gui_before = windows.running_target(root)
    runtime_before = windows.running_target(root / headless.STATE / "runtime", "python.exe")
    report = {"ok": False, "nonce": nonce, "fixture": str(fixture), "gui_before": gui_before}
    clients = []
    def client():
        value = Client(root, folder, timeout, state_dir=headless.STATE, entry="entry.py")
        clients.append(value)
        return value
    print(f"Official headless MCP smoke: {folder}", flush=True)
    try:
        a = client()
        required = {"reference", "list_databases", "open_database", "execute_python", "save_database", "close_database"}
        schemas = a.request("tools/list", {})["tools"]
        if not required <= {t["name"] for t in schemas}:
            raise AssertionError("Official MCP tools missing")
        report["tools"] = sorted(required)
        a.tool("reference", query="Functions.get_disassembly apply_declaration get_comment get_all")
        report["open"] = a.tool("open_database", path=str(fixture))
        if report["open"]["backend"] != "idalib":
            raise AssertionError("Headless call used a different backend")
        evidence = a.tool("execute_python", code=EVIDENCE)["result"]
        report["process"] = evidence
        if (evidence["kernel"] != "9.4" or not evidence["is_library"] or evidence["is_gui"] or evidence["windows"] != 0
            or any(evidence["qt_modules"]) or evidence["host_abi"] != 1
            or Path(evidence["kernel_path"]).resolve() != root / "ida.dll"
            or Path(evidence["host_path"]).resolve() != root / "idalib.dll"
            or Path(evidence["executable"]).name.lower() != "python.exe"):
            raise AssertionError(f"Not the expected native Free headless process: {evidence}")
        code = (
            "import ida_funcs,ida_name,ida_bytes,idautils\n"
            "f=db.functions.get_at(0x140001000)\n"
            "assert f is not None\n"
            "assert db.functions.apply_declaration(f,'int __fastcall headless_add(int a, int b);')\n"
            "assert ida_name.set_name(f.start_ea,'headless_add',ida_name.SN_CHECK)\n"
            f"assert ida_funcs.set_func_cmt(f,{nonce!r},False)\n"
            "ida_bytes.patch_byte(0x140001015,0x24)\n"
            "assert ida_bytes.is_strlit(ida_bytes.get_flags(0x140001080))\n"
            "{'functions':[{'ea':v.start_ea,'asm':db.functions.get_disassembly(v)} for v in db.functions],"
            "'callers':[x.frm for x in idautils.XrefsTo(f.start_ea)],'signature':str(db.functions.get_signature(f)),"
            "'strings':[str(s) for s in idautils.Strings()],'patch':ida_bytes.get_byte(0x140001015)}"
        )
        report["analysis"] = a.tool("execute_python", code=code)["result"]
        analysis = report["analysis"]
        if len(analysis["functions"]) != 2 or not analysis["callers"] or "headless-native-string" not in analysis["strings"] or analysis["patch"] != 0x24:
            raise AssertionError(analysis)
        b = client()
        b.tool("open_database", path=str(fixture))
        if b.tool("execute_python", code="import os\nos.getpid()")["result"] != evidence["pid"]:
            raise AssertionError("Two agents did not share the native worker")
        report["list"] = a.tool("list_databases")
        report["save"] = a.tool("save_database")
        report["first_close"] = a.tool("close_database")
        if report["first_close"]["final_lease"]:
            raise AssertionError("A different agent's lease was terminated")
        # Exercise actual cancellation, then reuse the same worker successfully.
        try:
            b.tool("execute_python", code="while True:\n    pass", timeout=1)
        except RuntimeError as exc:
            if "timed out" not in str(exc):
                raise
            report["timeout_error"] = str(exc)
        else:
            raise AssertionError("Infinite Python loop did not time out")
        if b.tool("execute_python", code="6*7", timeout=10)["result"] != 42:
            raise AssertionError("Worker did not recover after cancellation")
        report["last_close"] = b.tool("close_database")
        if not report["last_close"]["final_lease"]:
            raise AssertionError("Final lease did not close native worker")
        a.tool("open_database", path=report["save"]["path"])
        persisted = a.tool("execute_python", code="import ida_funcs,ida_name,ida_bytes\nf=ida_funcs.get_func(0x140001000)\n{'name':ida_name.get_name(f.start_ea),'comment':ida_funcs.get_func_cmt(f,False),'patch':ida_bytes.get_byte(0x140001015)}")["result"]
        report["persisted"] = persisted
        if persisted != {"name": "headless_add", "comment": nonce, "patch": 0x24}:
            raise AssertionError("Database changes did not survive headless reopen")
        raw = folder / "raw with spaces.bin"
        raw.write_bytes(bytes.fromhex("b82a000000c3"))
        report["raw_open"] = a.tool("open_database", path=str(raw), set_current=False,
            load_options={"processor": "metapc", "file_type": "binary", "image_base": 0x4000, "entry_point": 0x4000})
        raw_id = report["raw_open"]["instance_id"]
        report["raw"] = a.tool("execute_python", instance_id=raw_id,
            code="import ida_bytes,ida_ida,os\n{'base':ida_ida.inf_get_min_ea(),'bytes':ida_bytes.get_bytes(0x4000,6).hex(),'pid':os.getpid()}")["result"]
        current_pid = a.tool("execute_python", code="import os\nos.getpid()")["result"]
        if (report["raw_open"]["backend"] != "idalib" or report["raw"]["base"] != 0x4000
            or report["raw"]["bytes"] != "b82a000000c3" or report["raw"]["pid"] == current_pid):
            raise AssertionError("Independent raw database or explicit load options failed")
        try:
            a.tool("open_database", path=str(folder / "missing.exe"))
        except RuntimeError as exc:
            report["missing_file_error"] = str(exc)
        else:
            raise AssertionError("Missing input was accepted")
        if a.tool("execute_python", code="ida_name.get_name(0x140001000)")["result"] != "headless_add":
            raise AssertionError("Failed open damaged the current database")
        a.tool("close_database", instance_id=raw_id)
        a.tool("close_database")
        # EOF must release the last lease, even without an explicit close tool.
        eof = client()
        eof.tool("open_database", path=str(raw))
        report["eof_pid"] = eof.tool("execute_python", code="import os\nos.getpid()")["result"]
        for c in reversed(clients):
            c.close()
        deadline = time.monotonic() + 15
        while True:
            runtime_after = windows.running_target(root / headless.STATE / "runtime", "python.exe")
            if runtime_after == runtime_before:
                break
            if time.monotonic() >= deadline:
                raise AssertionError(f"Headless process leak: before={runtime_before}, after={runtime_after}")
            time.sleep(0.2)
        report["runtime_before"], report["runtime_after"] = runtime_before, runtime_after
        report["gui_after"] = windows.running_target(root)
        if report["gui_after"] != gui_before:
            raise AssertionError("A GUI process was created or stopped")
        report["ok"] = True
    except BaseException as exc:
        report["error"] = str(exc)
        raise
    finally:
        for c in reversed(clients):
            c.close()
        core.atomic_json(folder / "result.json", report)
    core.atomic_json(root / headless.STATE / "last-smoke.json", report)
    print("PASS: official MCP idalib backend; Free kernel, no Qt/windows; analysis, types, strings, xrefs, patches, save/reopen, sharing, timeout recovery, raw input, multiple databases and EOF cleanup.", flush=True)
    return report
