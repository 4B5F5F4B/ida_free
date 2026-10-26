"""Enable the local Ghidra ida_hexrays backend and Free's ida_domain packages."""
import importlib.util
import sys
from pathlib import Path

import ida_diskio
import ida_idaapi
import ida_kernwin

def _belongs_to_this_installation() -> bool:
    return (
        Path(ida_diskio.idadir('plugins')).resolve() == Path(__file__).resolve().parent
        and ida_kernwin.get_kernel_version() == '9.4'
    )


class GhidraDomainPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_FIX | ida_idaapi.PLUGIN_HIDE
    comment = 'IDA Free local Ghidra backend for IDAPython decompilation'
    help = ''
    wanted_name = 'IDA Free Ghidra Python Backend'
    wanted_hotkey = ''

    def init(self):
        self._bindings = []
        if not _belongs_to_this_installation():
            return ida_idaapi.PLUGIN_SKIP
        # Direct GUI startup may not have a venv on sys.path. Use the packages
        # already shipped with this Free installation, without editing IDAUSR.
        if importlib.util.find_spec('ida_domain') is None:
            root = Path(__file__).resolve().parents[1]
            for relative in ('.ida-free-ghidra/site', '.ida-free-mcp/site', '.ida-free-headless/site'):
                site = root / relative
                if (site / 'ida_domain/__init__.py').is_file():
                    if str(site) not in sys.path:
                        sys.path.append(str(site))
                    break
        try:
            import ida_free_ghidra_hexrays
            self._bindings = ida_free_ghidra_hexrays.install()
        except (ImportError, ValueError) as exc:
            ida_kernwin.msg(f'[IDA Free Ghidra] Python backend unavailable: {exc}\n')
            return ida_idaapi.PLUGIN_SKIP
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        pass

    def term(self):
        if self._bindings:
            import ida_free_ghidra_hexrays
            ida_free_ghidra_hexrays.uninstall(self._bindings)
            self._bindings = []


def PLUGIN_ENTRY():
    return GhidraDomainPlugin()
