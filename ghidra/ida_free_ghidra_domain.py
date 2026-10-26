"""Use local Ghidra for ida-domain text in this IDA Free installation only.

The shared ida_domain package is never written to. Its ctree APIs remain
unchanged; only Pseudocode.get_text is adapted in this IDA process.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING, List, Union

import ida_diskio
import ida_idaapi
import ida_kernwin

if TYPE_CHECKING:
    from ida_funcs import func_t


def _belongs_to_this_installation() -> bool:
    return (
        Path(ida_diskio.idadir('plugins')).resolve() == Path(__file__).resolve().parent
        and ida_kernwin.get_kernel_version() == '9.4'
    )


def _ghidra_get_text(
    self,
    ea_or_func: Union[int, func_t],
    remove_tags: bool = True,
) -> List[str]:
    """Return local Ghidra pseudocode as lines, accepting an address or func_t.

    remove_tags strips IDA formatting tags when requested; Ghidra normally
    returns plain text. Backend failures raise PseudocodeError.
    """
    import ida_lines
    from ida_funcs import func_t
    from ida_domain.pseudocode import PseudocodeError

    try:
        import ghidra_decompiler
    except ImportError as exc:
        raise PseudocodeError(
            f'Ghidra backend is unavailable: {exc}. '
            'Install ghidra_decompiler.py in the IDA Free python directory.'
        ) from exc

    ea = ea_or_func.start_ea if isinstance(ea_or_func, func_t) else ea_or_func
    try:
        text = ghidra_decompiler.get_pseudocode(ea)
    except ghidra_decompiler.GhidraError as exc:
        raise PseudocodeError(
            f'Ghidra failed to decompile function at 0x{ea:x}: {exc}',
            errea=ea,
        ) from exc

    lines = text.splitlines()
    return [ida_lines.tag_remove(line) for line in lines] if remove_tags else lines


class GhidraDomainPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_FIX | ida_idaapi.PLUGIN_HIDE
    comment = 'IDA Free local Ghidra backend for db.pseudocode.get_text'
    help = ''
    wanted_name = 'IDA Free Ghidra Domain Text'
    wanted_hotkey = ''

    def init(self):
        self._handler = None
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
            from ida_domain.base import check_db_open
            from ida_domain.pseudocode import Pseudocode
        except ImportError as exc:
            ida_kernwin.msg(f'[IDA Free Ghidra] ida-domain unavailable: {exc}\n')
            return ida_idaapi.PLUGIN_SKIP

        self._previous = Pseudocode.get_text
        self._replacement = check_db_open(_ghidra_get_text)
        self._replacement.__name__ = 'get_text'
        self._replacement.__qualname__ = 'Pseudocode.get_text'
        Pseudocode.get_text = self._replacement
        self._handler = Pseudocode
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        pass

    def term(self):
        if self._handler is not None and self._handler.get_text is self._replacement:
            self._handler.get_text = self._previous
        self._handler = None


def PLUGIN_ENTRY():
    return GhidraDomainPlugin()
