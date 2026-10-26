import hashlib
import importlib.util
from importlib.machinery import ModuleSpec
from pathlib import Path
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

from ghidra import domain


class DomainPluginTests(unittest.TestCase):
    def setUp(self):
        class Func:
            start_ea = 0x140001000

        class PseudocodeError(RuntimeError):
            def __init__(self, message, errea=None):
                super().__init__(message)
                self.errea = errea

        # Model the unmodified ida_domain call chain. Real IDA integration is
        # exercised separately; no native Hex-Rays call may reach these mocks.
        class Pseudocode:
            def decompile(self, ea):
                hx = sys.modules['ida_hexrays']
                hf = hx.hexrays_failure_t()
                result = hx.decompile(ea, hf, 0)
                if result is None:
                    raise PseudocodeError(hf.str, hf.errea)
                return result

            def get_text(self, ea, remove_tags=True):
                if not self.open:
                    raise RuntimeError('Database closed')
                lines = [line.line for line in self.decompile(ea).get_pseudocode()]
                return [line.replace('\x01', '') for line in lines] if remove_tags else lines

        class Strvec(list):
            push_back = list.append

        self.root = Path(__file__).resolve().parent / 'fake-free'
        self.Pseudocode, self.Func, self.Error = Pseudocode, Func, PseudocodeError
        self.original, self.original_decompile = Pseudocode.get_text, Pseudocode.decompile
        self.native = Mock(side_effect=AssertionError('Native Hex-Rays called'))
        native_api = {name: self.native for name in
                      ('decompile', 'decompile_function', 'decompile_func', 'hexrays_failure_t')}
        self.modules = {}
        attrs = {
            'ida_diskio': {'idadir': lambda name: str(self.root / name)},
            'ida_idaapi': {'plugin_t': object, 'PLUGIN_FIX': 128, 'PLUGIN_HIDE': 16,
                          'PLUGIN_SKIP': 0, 'PLUGIN_KEEP': 2, 'BADADDR': (1 << 64) - 1},
            'ida_kernwin': {'get_kernel_version': lambda: '9.4', 'msg': Mock(),
                            'simpleline_t': lambda line: SimpleNamespace(line=line)},
            'ida_pro': {'strvec_t': Strvec},
            'ida_funcs': {'func_t': Func, 'get_func': lambda ea: Func() if Func.start_ea <= ea < Func.start_ea + 4 else None},
            'ida_hexrays': {**native_api, '__file__': str(self.root / 'python/ida_hexrays.py'),
                            'MERR_OK': 0, 'MERR_BADRANGES': -30, 'MERR_EXTERN': -28,
                            'CMAT_ZERO': 0, 'DECOMP_NO_WAIT': 1, 'DECOMP_NO_CACHE': 2,
                            'DECOMP_GXREFS_NOUPD': 128,
                            'cfuncptr_t': type('NativeCfunc', (), {'body': None, 'mba': None})},
            'idaapi': dict(native_api),
            'ida_domain': {},
            'ghidra_decompiler': {'get_pseudocode': Mock(return_value='int f()\r\n{\r\n\x01  return 42;\r\n}\r\n'),
                                 '_main_thread': lambda call: call(),
                                 'GhidraError': type('GhidraError', (RuntimeError,), {})},
        }
        for name, fields in attrs.items():
            module = ModuleType(name)
            module.__spec__ = ModuleSpec(name, loader=None)
            module.__dict__.update(fields)
            self.modules[name] = module
        replaced = patch.dict(sys.modules, self.modules)
        replaced.start(); self.addCleanup(replaced.stop)
        source = Path(__file__).resolve().parents[1] / 'ghidra'
        def load(name, installed_path):
            spec = importlib.util.spec_from_file_location(name, source / (name + '.py'))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            module.__file__ = str(self.root / installed_path)
            sys.modules[name] = module
            return module
        self.adapter = load('ida_free_ghidra_hexrays', 'python/ida_free_ghidra_hexrays.py')
        self.module = load('ida_free_ghidra_domain', 'plugins/ida_free_ghidra_domain.py')
        self.plugin = self.module.PLUGIN_ENTRY()

    def test_all_entry_points_use_ghidra_and_domain_methods_stay_unchanged(self):
        self.assertEqual(self.plugin.init(), 2)
        handler = self.Pseudocode(); handler.open = True
        self.assertEqual(handler.get_text(self.Func()), ['int f()', '{', '  return 42;', '}'])
        self.assertIn('\x01', handler.get_text(self.Func.start_ea, remove_tags=False)[2])
        self.assertIs(self.Pseudocode.get_text, self.original)
        self.assertIs(self.Pseudocode.decompile, self.original_decompile)
        for module in (self.modules['ida_hexrays'], self.modules['idaapi']):
            for result in (module.decompile(self.Func()), module.decompile_function(self.Func.start_ea + 1),
                           module.decompile_func(self.Func())):
                self.assertEqual(result.entry_ea, self.Func.start_ea)
                self.assertEqual(result.backend, 'ghidra')
                self.assertIn('return 42', str(result))
                self.assertEqual(result.hdrlines, 1)
                with self.assertRaises(NotImplementedError): result.body
        self.native.assert_not_called()
        self.assertEqual(self.adapter.install(), [])  # idempotent binding
        self.plugin.term()
        self.assertIs(self.modules['ida_hexrays'].decompile, self.native)
        self.assertIs(self.modules['idaapi'].hexrays_failure_t, self.native)

    def test_failure_details_invalid_addresses_flags_and_recovery(self):
        self.plugin.init()
        hx = self.modules['ida_hexrays']; hf = hx.hexrays_failure_t()
        for ea in (0, -1, (1 << 64) - 1):
            self.assertIsNone(hx.decompile(ea, hf))
            self.assertEqual(hf.code, hx.MERR_BADRANGES)
        self.assertIsNone(hx.decompile(self.Func(), hf, 4))
        self.assertIn('flags', hf.desc())
        gh = self.modules['ghidra_decompiler']
        gh.get_pseudocode.side_effect = gh.GhidraError('backend failed')
        with self.assertRaises(self.Error) as raised:
            self.Pseudocode().decompile(self.Func())
        self.assertEqual(raised.exception.errea, self.Func.start_ea)
        self.assertIn('backend failed', str(raised.exception))
        gh.get_pseudocode.side_effect = None
        self.assertIsNotNone(hx.decompile(self.Func(), hf, hx.DECOMP_NO_CACHE | hx.DECOMP_NO_WAIT))
        self.assertEqual((hf.code, hf.errea, hf.str), (0, (1 << 64) - 1, ''))
        self.native.assert_not_called()

    def test_database_guard_and_missing_backend(self):
        self.plugin.init()
        handler = self.Pseudocode(); handler.open = False
        with self.assertRaisesRegex(RuntimeError, 'Database closed'):
            handler.get_text(123)
        self.modules['ghidra_decompiler'].get_pseudocode.assert_not_called()
        handler.open = True
        with patch.dict(sys.modules, {'ghidra_decompiler': None}):
            with self.assertRaisesRegex(self.Error, 'Cannot load ghidra_decompiler'):
                handler.get_text(self.Func())

    def test_other_installation_or_version_is_not_patched(self):
        with patch.object(self.modules['ida_diskio'], 'idadir', return_value=str(self.root / 'Pro/plugins')):
            self.assertEqual(self.plugin.init(), 0)
        with patch.object(self.modules['ida_kernwin'], 'get_kernel_version', return_value='9.5'):
            self.assertEqual(self.plugin.init(), 0)
        with patch.object(self.modules['ida_hexrays'], '__file__', str(self.root / 'Pro/python/ida_hexrays.py')):
            self.assertEqual(self.plugin.init(), 0)
        self.assertIs(self.modules['ida_hexrays'].decompile, self.native)
        self.assertIs(self.Pseudocode.get_text, self.original)

    def test_term_preserves_a_subsequent_override(self):
        self.plugin.init()
        replacement = lambda *args: 'user result'
        self.modules['ida_hexrays'].decompile = replacement
        self.plugin.term()
        self.assertIs(self.modules['ida_hexrays'].decompile, replacement)
        self.assertIs(self.modules['idaapi'].decompile, self.native)


class DomainDependencyTests(unittest.TestCase):
    def test_pinned_wheels_stage_offline_and_preserve_license_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wheel = root / 'fixture-1-py3-none-any.whl'
            with zipfile.ZipFile(wheel, 'w') as archive:
                archive.writestr('ida_domain/__init__.py', '# unchanged upstream\n')
                archive.writestr('fixture-1.dist-info/licenses/LICENSE', 'upstream license')
            asset = {'filename': wheel.name, 'sha256': hashlib.sha256(wheel.read_bytes()).hexdigest()}
            with patch.object(domain, 'LOCK', {'wheels': [asset]}):
                files = domain.stage(root, root / 'site', offline=True)
                self.assertEqual(len(files), 2)
                self.assertEqual((root / 'site/ida_domain/__init__.py').read_text(), '# unchanged upstream\n')
                domain.stage(root, root / 'site', offline=True)
                wheel.write_bytes(b'corrupt')
                with self.assertRaisesRegex(ValueError, 'Offline cache missing or corrupt'):
                    domain.stage(root, root / 'site', offline=True)


if __name__ == '__main__':
    unittest.main()
