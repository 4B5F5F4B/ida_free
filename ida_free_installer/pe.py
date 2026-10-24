"""Small read-only PE import/export reader. No third-party dependencies."""
import struct
from pathlib import Path


class PE:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        if self.data[:2] != b"MZ":
            raise ValueError(f"Not a PE file: {path}")
        nt = self.u32(0x3C)
        if self.data[nt:nt + 4] != b"PE\0\0":
            raise ValueError(f"Invalid PE signature: {path}")
        self.machine = self.u16(nt + 4)
        count = self.u16(nt + 6)
        opt_size = self.u16(nt + 20)
        opt = nt + 24
        magic = self.u16(opt)
        if magic not in (0x10B, 0x20B):
            raise ValueError("Unsupported PE optional header")
        self.is64 = magic == 0x20B
        self.headers_size = self.u32(opt + 60)
        directory = opt + (112 if self.is64 else 96)
        self.directories = [self.unpack("<II", directory + 8 * i) for i in range(2)]
        self.sections = []
        for i in range(count):
            s = opt + opt_size + 40 * i
            vs, va, raw_size, raw = self.unpack("<IIII", s + 8)
            self.sections.append((va, max(vs, raw_size), raw, raw_size))

    def unpack(self, fmt, offset):
        try:
            return struct.unpack_from(fmt, self.data, offset)
        except struct.error as exc:
            raise ValueError(f"Truncated PE: {self.path}") from exc

    def u16(self, at):
        return self.unpack("<H", at)[0]

    def u32(self, at):
        return self.unpack("<I", at)[0]

    def offset(self, rva):
        if 0 <= rva < min(self.headers_size, len(self.data)):
            return rva
        for va, size, raw, raw_size in self.sections:
            if va <= rva < va + size and rva - va < raw_size:
                result = raw + rva - va
                if result < len(self.data):
                    return result
        raise ValueError(f"Unmapped RVA {rva:#x}: {self.path}")

    def string(self, rva):
        start = self.offset(rva)
        end = self.data.find(b"\0", start, start + 4096)
        if end < 0:
            raise ValueError("Unterminated PE string")
        return self.data[start:end].decode("ascii")

    def exports(self):
        rva, _ = self.directories[0]
        if not rva:
            return set()
        at = self.offset(rva)
        base, functions, count, _, names, _ = self.unpack("<IIIIII", at + 16)
        result = {f"#{base + i}" for i in range(functions)}
        at = self.offset(names) if count else 0
        for i in range(count):
            result.add(self.string(self.u32(at + 4 * i)))
        return result

    def imports(self):
        rva, size = self.directories[1]
        if not rva:
            return {}
        result = {}
        for i in range(min(size // 20 + 1, 4096)):
            at = self.offset(rva + 20 * i)
            original, stamp, chain, name, thunk = self.unpack("<IIIII", at)
            if not any((original, stamp, chain, name, thunk)):
                return result
            dll = self.string(name).lower()
            imported = result.setdefault(dll, set())
            table = self.offset(original or thunk)
            width = 8 if self.is64 else 4
            ordinal_mask = 1 << (width * 8 - 1)
            for j in range(len(self.data) // width):
                value = self.unpack("<Q" if self.is64 else "<I", table + width * j)[0]
                if not value:
                    break
                imported.add(f"#{value & 0xffff}" if value & ordinal_mask else self.string(value + 2))
            else:
                raise ValueError("Unterminated PE import thunk")
        raise ValueError("Unterminated PE import directory")


def audit_bindings(ida_dll, payload):
    exports = PE(ida_dll).exports()
    failures = {}
    modules = [payload / "plugins/idapython3.dll", *sorted((payload / "python").rglob("*.pyd"))]
    for path in modules:
        pe = PE(path)
        if pe.machine != 0x8664:
            raise ValueError(f"Not an AMD64 module: {path}")
        missing = pe.imports().get("ida.dll", set()) - exports
        if missing:
            failures[path.name] = sorted(missing)
    if failures:
        raise ValueError(f"IDAPython / IDA ABI mismatch: {failures}")
    return len(modules)
