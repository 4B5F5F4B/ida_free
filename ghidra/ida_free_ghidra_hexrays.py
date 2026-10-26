"""Ghidra text compatibility for this IDA Free installation's ida_hexrays.

No native cfunc/ctree pointers are created. Shared ida_domain files and the
upstream IDAPython files remain unchanged; the Free startup plugin binds these
functions in memory before clients use the decompiler API.
"""
import operator
from pathlib import Path
import sys

import ida_hexrays as hx
import ida_idaapi


class hexrays_failure_t:
    """Failure details without an unavailable native Hex-Rays allocation."""

    def __init__(self, other=None):
        self.code = hx.MERR_OK if other is None else other.code
        self.errea = ida_idaapi.BADADDR if other is None else other.errea
        self.str = '' if other is None else other.str

    def desc(self):
        return self.str

    def __repr__(self):
        return f'{self.errea:x}: {self.desc()}'


class GhidraCfunc:
    """Text facade, not a native cfuncptr_t or a Hex-Rays syntax tree."""

    backend = 'ghidra'
    maturity = hx.CMAT_ZERO  # No Hex-Rays ctree; also supports ida_domain repr().

    def __init__(self, entry_ea, text):
        import ida_kernwin
        import ida_pro
        self.entry_ea = entry_ea
        self._lines = ida_pro.strvec_t()
        lines = text.splitlines()
        for line in lines:
            self._lines.push_back(ida_kernwin.simpleline_t(line))
        self.hdrlines = next((i for i, line in enumerate(lines)
                             if line.strip() == '{'), len(lines))

    def get_pseudocode(self):
        """IDA strvec_t with untagged .line values, as expected by ida_domain."""
        return self._lines

    def __str__(self):
        return '\n'.join(line.line for line in self._lines)

    def __repr__(self):
        return f'GhidraPseudocode(ea=0x{self.entry_ea:x})'

    def __getattr__(self, name):
        if name in hx.cfuncptr_t.__dict__:
            raise NotImplementedError(
                f'{name} requires a native Hex-Rays cfunc/ctree; '
                'the IDA Free Ghidra backend provides pseudocode text only')
        raise AttributeError(name)


def decompile_function(func_ea, hf=None, decomp_flags=0):
    """Return Ghidra text or None with details in hf; results are not cached.

    Supports DECOMP_NO_WAIT, DECOMP_NO_CACHE and DECOMP_GXREFS_NOUPD.
    Flags requiring Hex-Rays-specific behavior report failure.
    """
    ea = operator.index(func_ea)
    flags = operator.index(decomp_flags)
    if hf is not None:
        hf.code, hf.errea, hf.str = hx.MERR_OK, ida_idaapi.BADADDR, ''

    def fail(code, message):
        if hf is not None:
            hf.code, hf.errea, hf.str = code, ea, message
        return None

    if not 0 <= ea < ida_idaapi.BADADDR:
        return fail(hx.MERR_BADRANGES, 'Ghidra: invalid function address')
    supported_flags = hx.DECOMP_NO_WAIT | hx.DECOMP_NO_CACHE | hx.DECOMP_GXREFS_NOUPD
    if flags & ~supported_flags:
        return fail(hx.MERR_EXTERN,
                    f'Ghidra does not support decompilation flags 0x{flags:x}')
    try:
        import ghidra_decompiler
    except ImportError as error:
        return fail(hx.MERR_EXTERN, f'Cannot load ghidra_decompiler: {error}')

    def run():
        import ida_funcs
        func = ida_funcs.get_func(ea)
        if func is None:
            return fail(hx.MERR_BADRANGES, f'Ghidra: no function at 0x{ea:x}')
        text = ghidra_decompiler.get_pseudocode(func.start_ea)
        return GhidraCfunc(func.start_ea, text)

    try:
        return ghidra_decompiler._main_thread(run)
    except (ghidra_decompiler.GhidraError, OSError) as error:
        return fail(hx.MERR_EXTERN, f'Ghidra: {error}')


def decompile(ea, hf=None, flags=0):
    """Decompile an address or func_t with the local Ghidra backend."""
    return decompile_function(getattr(ea, 'start_ea', ea), hf, flags)


def decompile_func(pfn, hf=None, decomp_flags=0):
    """Compatibility for the deprecated func_t entry point."""
    return decompile_function(pfn.start_ea, hf, decomp_flags)


def install():
    """Bind local decompilation APIs and return records for conditional restore."""
    import ida_diskio
    local_python = Path(ida_diskio.idadir('python')).resolve()
    if (Path(__file__).resolve().parent != local_python
            or Path(hx.__file__).resolve().parent != local_python):
        raise ValueError('Ghidra adaptation requires this IDA Free python directory')
    bindings = []
    for module in (hx, sys.modules.get('idaapi')):
        if module is None:
            continue
        for name in ('hexrays_failure_t', 'decompile_function', 'decompile_func', 'decompile'):
            replacement = globals()[name]
            if hasattr(module, name) and getattr(module, name) is not replacement:
                bindings.append((module, name, getattr(module, name), replacement))
                setattr(module, name, replacement)
    return bindings


def uninstall(bindings):
    """Restore our bindings while preserving subsequent user overrides."""
    for module, name, previous, replacement in reversed(bindings):
        if getattr(module, name) is replacement:
            setattr(module, name, previous)
