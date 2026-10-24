"""Run the real Free GUI (not -A/-S) against a tiny generated, non-executed PE."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import uuid

from .core import REPO, STATE_DIR, atomic_json, clean_environment, contained, verify


def make_fixture(path):
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x22)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<III", data, opt + 4, 512, 0, 0)
    struct.pack_into("<IIQ", data, opt + 16, 0x1010, 0x1000, 0x140000000)
    struct.pack_into("<II", data, opt + 32, 4096, 512)
    struct.pack_into("<HHHHHH", data, opt + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<II", data, opt + 56, 8192, 512)
    struct.pack_into("<HH", data, opt + 68, 3, 0x100)
    struct.pack_into("<QQQQII", data, opt + 72, 0x100000, 4096, 0x100000, 4096, 0, 16)
    section = opt + 240
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 64, 4096, 512, 512)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    data[512:516] = bytes.fromhex("8d0411c3")  # add(int,int): lea eax,[rcx+rdx]; ret
    # entry: sub rsp,28h; mov edx,35; mov ecx,7; call add; add rsp,28h; ret
    code = bytes.fromhex("4883ec28ba23000000b907000000e8ddffffff4883c428c3")
    data[528:528 + len(code)] = code
    Path(path).write_bytes(data)


def smoke(root, timeout=90):
    data = verify(root)
    nonce = uuid.uuid4().hex
    folder = contained(root, f"{STATE_DIR}/tests/{nonce}")
    folder.mkdir(parents=True)
    user = folder / "user"
    user.mkdir()
    fixture = folder / "fixture.exe"
    make_fixture(fixture)
    result_file = folder / "result.json"
    env = clean_environment(root, data["python_dll"], user)
    env.update({"IDA_FREE_TEST_DIR": str(folder), "IDA_FREE_TEST_NONCE": nonce,
                "IDA_FREE_TEST_DLL": data["python_dll"], "IDA_FREE_TEST_ROOT": str(root)})
    script = folder / "ida_smoke.py"
    shutil.copy2(REPO / "scripts/ida_smoke.py", script)
    # IDAPython parses its option list on semicolons. Fail rather than silently truncate paths.
    if ";" in str(script):
        raise ValueError("Smoke test repository path cannot contain a semicolon")
    args = [str(root / "ida.exe"), "-c", "-TPortable executable for AMD64 (PE)",
            f"-L{folder / 'ida.log'}", f"-OIDAPython:run_script={script};run_script_when=ui_ready",
            f"-o{folder / 'fixture.i64'}", str(fixture)]
    startup = subprocess.STARTUPINFO()
    startup.dwFlags = subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0
    process = subprocess.Popen(args, cwd=root, env=env, startupinfo=startup)
    print(f"Smoke test running: PID {process.pid}; results: {folder}", flush=True)
    try:
        code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.terminate()  # Only the helper process created by this function.
        process.wait(timeout=15)
        raise RuntimeError(f"Smoke test timed out (possible license/dialog issue). Helper stopped; inspect {folder / 'ida.log'}")
    if not result_file.is_file():
        raise RuntimeError(f"IDA exited {code} without Python results; inspect {folder / 'ida.log'}")
    result = json.loads(result_file.read_text(encoding="utf-8"))
    if code != 0 or not result.get("ok") or result.get("pid") != process.pid or result.get("nonce") != nonce:
        raise RuntimeError(f"Runtime smoke test failed: {result}")
    atomic_json(contained(root, f"{STATE_DIR}/last-smoke.json"), result)
    print(f"PASS: IDA {result['kernel']}; Python {result['python_version']}; {result['wrapper_count']} modules; database and plugin operations.", flush=True)
    return result
