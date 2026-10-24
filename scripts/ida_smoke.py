"""Executed inside the target IDA. All database writes target a generated fixture."""
import ctypes
import importlib
import json
import os
from pathlib import Path
import sys
import traceback

folder = Path(os.environ["IDA_FREE_TEST_DIR"])
root = Path(os.environ["IDA_FREE_TEST_ROOT"]).resolve()
nonce = os.environ["IDA_FREE_TEST_NONCE"]
result = {"pid": os.getpid(), "nonce": nonce, "ok": False}
try:
    import ida_auto, ida_bytes, ida_diskio, ida_kernwin, ida_loader, ida_pro, idautils
    assert ida_auto.auto_wait()
    result["kernel"] = ida_kernwin.get_kernel_version()
    result["python_version"] = sys.version.split()[0]
    assert result["kernel"] == "9.4"
    assert Path(ida_diskio.idadir("")).resolve() == root
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
    kernel.GetModuleHandleW.restype = ctypes.c_void_p
    kernel.GetModuleFileNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint]
    def loaded_path(name):
        handle = kernel.GetModuleHandleW(name) if name else None
        assert handle or name is None
        buffer = ctypes.create_unicode_buffer(32768)
        assert kernel.GetModuleFileNameW(handle, buffer, len(buffer))
        return Path(buffer.value).resolve()
    expected = {None: root / "ida.exe", "ida.dll": root / "ida.dll",
                "idapython3.dll": root / "plugins/idapython3.dll"}
    python_dll = Path(os.environ["IDA_FREE_TEST_DLL"]).resolve()
    expected[python_dll.name] = python_dll
    result["native_modules"] = {}
    for name, path in expected.items():
        actual = loaded_path(name)
        result["native_modules"][name or "ida.exe"] = str(actual)
        assert actual == path.resolve(), (actual, path)
    result["wrapper_imports"] = {}
    for file in sorted((root / "python").glob("ida_*.py")):
        importlib.import_module(file.stem)
        result["wrapper_imports"][file.stem] = "ok"
    result["wrapper_count"] = len(result["wrapper_imports"])
    assert result["wrapper_count"] == 51
    functions = list(idautils.Functions())
    result["function_count"] = len(functions)
    result["segment_count"] = len(list(idautils.Segments()))
    assert len(functions) >= 2
    address = functions[0]
    assert ida_bytes.get_bytes(address, 4) == bytes.fromhex("8d0411c3")
    previous = ida_bytes.get_cmt(address, False)
    assert ida_bytes.set_cmt(address, nonce, False)
    assert ida_bytes.get_cmt(address, False) == nonce
    assert ida_bytes.set_cmt(address, previous or "", False)
    result["comment_roundtrip"] = True
    plugin_source = '''import idaapi, json, os
from pathlib import Path
class Module(idaapi.plugmod_t):
    def run(self, arg):
        Path(os.environ["IDA_FREE_TEST_DIR"], "plugin.json").write_text(json.dumps({"arg": arg, "pid": os.getpid(), "nonce": os.environ["IDA_FREE_TEST_NONCE"]}), encoding="utf-8")
        return True
class Plugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_MULTI
    comment = "Temporary integration test"
    help = ""
    wanted_name = "IDA Free IDAPython smoke test"
    wanted_hotkey = ""
    def init(self): return Module()
def PLUGIN_ENTRY(): return Plugin()
'''
    plugin_path = folder / "test_plugin.py"
    plugin_path.write_text(plugin_source, encoding="utf-8")
    plugin = ida_loader.load_plugin(str(plugin_path))
    assert plugin and ida_loader.run_plugin(plugin, 94)
    plugin_result = json.loads((folder / "plugin.json").read_text(encoding="utf-8"))
    assert plugin_result == {"arg": 94, "pid": os.getpid(), "nonce": nonce}
    result["plugin_run"] = True
    actions = ida_kernwin.get_registered_actions()
    assert all(a in actions for a in ["Execute", "ExecuteLine", "FocusCLI"])
    result["script_actions"] = True
    result["ok"] = True
except BaseException:
    result["error"] = traceback.format_exc()
(folder / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
import ida_pro
ida_pro.qexit(0 if result["ok"] else 1)
