"""Local Ghidra pseudocode for IDA 9.4 (GUI and headless IDAPython).

Returns C-like text, not Hex-Rays cfunc_t/ctree objects. No network services.
"""
import ctypes
import operator
from pathlib import Path

_library = None


class GhidraError(RuntimeError):
    """Plugin loading, input, cancellation, or native decompilation error."""


def _main_thread(callback):
    import ida_kernwin, ida_pro
    if ida_pro.is_main_thread():
        return callback()
    values, errors = [], []

    def run():
        try:
            values.append(callback())
        except BaseException as error:
            errors.append(error)
        return 1

    status = ida_kernwin.execute_sync(run, ida_kernwin.MFF_READ)
    if errors:
        raise errors[0]
    if status < 0 or not values:
        raise GhidraError("IDA could not schedule decompilation on its main thread")
    return values[0]


def _load():
    global _library
    if _library is None:
        import ida_diskio, ida_loader
        path = Path(ida_diskio.idadir("plugins")) / "ida_ghidra.dll"
        if not ida_loader.load_plugin(str(path)):
            raise GhidraError("Could not load ida_ghidra.dll; open an x86/x64 database first")
        library = ctypes.CDLL(str(path))
        for name in ("ida_ghidra_version", "ida_ghidra_error", "ida_ghidra_decompile"):
            getattr(library, name).restype = ctypes.c_char_p
        library.ida_ghidra_version.argtypes = []
        library.ida_ghidra_error.argtypes = []
        library.ida_ghidra_decompile.argtypes = [ctypes.c_uint64, ctypes.c_uint]
        _library = library
    return _library


def version():
    return _main_thread(lambda: _load().ida_ghidra_version().decode("utf-8"))


def decompile(function_or_ea=None, *, timeout_ms=60000):
    """Decompile a function/containing address; None uses the GUI cursor.

    timeout_ms is a cooperative budget (100..600000 ms), checked while
    decoding and between optimization actions. It is not a hard process limit.
    Supports ordinary scalar/pointer prototypes; complex types are inferred.
    """
    timeout_ms = operator.index(timeout_ms)
    if not 100 <= timeout_ms <= 600000:
        raise ValueError("timeout_ms must be 100..600000")
    if function_or_ea is not None:
        address = operator.index(getattr(function_or_ea, "start_ea", function_or_ea))
        if not 0 <= address < (1 << 64) - 1:
            raise ValueError("Invalid function address")
    else:
        address = None

    def run():
        import ida_kernwin
        ea = ida_kernwin.get_screen_ea() if address is None else address
        library = _load()
        result = library.ida_ghidra_decompile(ea, timeout_ms)
        if result is None:
            raise GhidraError(library.ida_ghidra_error().decode("utf-8", "replace"))
        return result.decode("utf-8", "replace")

    return _main_thread(run)


get_pseudocode = decompile
