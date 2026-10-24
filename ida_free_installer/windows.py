"""Windows integration kept separate so transaction logic can be tested."""
import ctypes
from ctypes import wintypes as wt
import os
from pathlib import Path

KEY = r"Software\Hex-Rays\IDA"
VALUE = "Python3TargetDLL"


def file_version(path):
    version = ctypes.WinDLL("version", use_last_error=True)
    version.GetFileVersionInfoSizeW.argtypes = [wt.LPCWSTR, ctypes.POINTER(wt.DWORD)]
    version.GetFileVersionInfoSizeW.restype = wt.DWORD
    version.GetFileVersionInfoW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p]
    version.VerQueryValueW.argtypes = [ctypes.c_void_p, wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.UINT)]
    size = version.GetFileVersionInfoSizeW(str(path), None)
    if not size:
        raise ValueError(f"No Windows version resource: {path}")
    buffer = ctypes.create_string_buffer(size)
    if not version.GetFileVersionInfoW(str(path), 0, size, buffer):
        raise ctypes.WinError(ctypes.get_last_error())
    value, length = ctypes.c_void_p(), wt.UINT()
    if not version.VerQueryValueW(buffer, "\\", ctypes.byref(value), ctypes.byref(length)):
        raise ValueError("Cannot read version information")
    words = ctypes.cast(value, ctypes.POINTER(wt.DWORD))
    if length.value < 16 or words[0] != 0xFEEF04BD:
        raise ValueError("Invalid version resource")
    ms, ls = words[2], words[3]
    return (ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)


def running_target(root, executable="ida.exe"):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    psapi.EnumProcesses.argtypes = [ctypes.POINTER(wt.DWORD), wt.DWORD, ctypes.POINTER(wt.DWORD)]
    kernel.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    kernel.OpenProcess.restype = wt.HANDLE
    kernel.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
    kernel.CloseHandle.argtypes = [wt.HANDLE]
    pids = (wt.DWORD * 32768)()
    needed = wt.DWORD()
    if not psapi.EnumProcesses(pids, ctypes.sizeof(pids), ctypes.byref(needed)):
        raise ctypes.WinError(ctypes.get_last_error())
    if needed.value == ctypes.sizeof(pids):
        raise RuntimeError("Process list truncated; cannot establish that IDA is closed")
    expected = os.path.normcase(str((root / executable).resolve()))
    found = []
    for pid in pids[:needed.value // ctypes.sizeof(wt.DWORD)]:
        handle = kernel.OpenProcess(0x1000, False, pid)
        if handle:
            try:
                text, length = ctypes.create_unicode_buffer(32768), wt.DWORD(32768)
                if kernel.QueryFullProcessImageNameW(handle, 0, text, ctypes.byref(length)):
                    if os.path.normcase(text.value) == expected:
                        found.append(pid)
            finally:
                kernel.CloseHandle(handle)
    return found


class Registry:
    def get(self):
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                value, kind = winreg.QueryValueEx(key, VALUE)
        except FileNotFoundError:
            return None
        if kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
            raise ValueError(f"Unexpected type for HKCU\\{KEY}\\{VALUE}")
        return {"value": value, "type": kind}

    def set(self, record):
        import winreg
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
            if record is None:
                try:
                    winreg.DeleteValue(key, VALUE)
                except FileNotFoundError:
                    pass
            else:
                winreg.SetValueEx(key, VALUE, 0, record["type"], record["value"])


def require_closed(root):
    pids = running_target(root)
    if pids:
        raise RuntimeError(f"Close IDA in {root} first (PID: {', '.join(map(str, pids))}).")
