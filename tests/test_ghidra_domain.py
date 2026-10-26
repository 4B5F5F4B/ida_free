import functools
import hashlib
import importlib.util
from importlib.machinery import ModuleSpec
from pathlib import Path
import sys
import tempfile
from types import ModuleType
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

        class Pseudocode:
            def get_text(self, *args):
                raise AssertionError('Hex-Rays text path called')

            def decompile(self, *args):
                raise AssertionError('ctree must remain unchanged')

        def check_db_open(function):
            @functools.wraps(function)
            def checked(handler, *args, **kwargs):
                if not handler.open:
                    raise RuntimeError('Database closed')
                return function(handler, *args, **kwargs)
            return checked

        self.root = Path(__file__).resolve().parent / 'fake-free'
        self.Pseudocode, self.Func, self.Error = Pseudocode, Func, PseudocodeError
        self.original, self.ctree = Pseudocode.get_text, Pseudocode.decompile
        self.modules = {}
        attrs = {
            'ida_diskio': {'idadir': Mock(return_value=str(self.root / 'plugins'))},
            'ida_idaapi': {'plugin_t': object, 'PLUGIN_FIX': 128, 'PLUGIN_HIDE': 16,
                          'PLUGIN_SKIP': 0, 'PLUGIN_KEEP': 2},
            'ida_kernwin': {'get_kernel_version': lambda: '9.4', 'msg': Mock()},
            'ida_funcs': {'func_t': Func},
            'ida_lines': {'tag_remove': lambda line: line.replace('\x01', '')},
            'ida_domain': {},
            'ida_domain.base': {'check_db_open': check_db_open},
            'ida_domain.pseudocode': {'Pseudocode': Pseudocode, 'PseudocodeError': PseudocodeError},
            'ghidra_decompiler': {'get_pseudocode': Mock(return_value='int f()\r\n{\r\n\x01  return 42;\r\n}\r\n'),
                                 'GhidraError': type('GhidraError', (RuntimeError,), {})},
        }
        for name, fields in attrs.items():
            module = ModuleType(name)
            module.__spec__ = ModuleSpec(name, loader=None)
            module.__dict__.update(fields)
            self.modules[name] = module
        replaced = patch.dict(sys.modules, self.modules)
        replaced.start(); self.addCleanup(replaced.stop)
        source = Path(__file__).resolve().parents[1] / 'ghidra/ida_free_ghidra_domain.py'
        spec = importlib.util.spec_from_file_location('free_domain_test', source)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.module.__file__ = str(self.root / 'plugins/ida_free_ghidra_domain.py')
        self.plugin = self.module.PLUGIN_ENTRY()
        self.addCleanup(lambda: setattr(Pseudocode, 'get_text', self.original))

    def test_default_text_inputs_tags_and_restore(self):
        self.assertEqual(self.plugin.init(), 2)
        handler = self.Pseudocode(); handler.open = True
        self.assertEqual(handler.get_text(self.Func()), ['int f()', '{', '  return 42;', '}'])
        self.modules['ghidra_decompiler'].get_pseudocode.assert_called_once_with(self.Func.start_ea)
        self.assertIn('\x01', handler.get_text(self.Func.start_ea, remove_tags=False)[2])
        self.assertIs(self.Pseudocode.decompile, self.ctree)
        self.plugin.term()
        self.assertIs(self.Pseudocode.get_text, self.original)

    def test_failure_is_not_sent_to_hexrays(self):
        self.plugin.init()
        handler = self.Pseudocode(); handler.open = True
        gh = self.modules['ghidra_decompiler']
        failure = gh.GhidraError('No IDA function')
        gh.get_pseudocode.side_effect = failure
        with self.assertRaises(self.Error) as raised:
            handler.get_text(123)
        self.assertIs(raised.exception.__cause__, failure)
        self.assertEqual(raised.exception.errea, 123)

    def test_database_guard_and_missing_backend(self):
        self.plugin.init()
        handler = self.Pseudocode(); handler.open = False
        with self.assertRaisesRegex(RuntimeError, 'Database closed'):
            handler.get_text(123)
        self.modules['ghidra_decompiler'].get_pseudocode.assert_not_called()
        handler.open = True
        with patch.dict(sys.modules, {'ghidra_decompiler': None}):
            with self.assertRaises(self.Error) as raised:
                handler.get_text(123)
        self.assertIsInstance(raised.exception.__cause__, ImportError)

    def test_other_installation_or_version_is_not_patched(self):
        with patch.object(self.modules['ida_diskio'], 'idadir', return_value=str(self.root / 'Pro/plugins')):
            self.assertEqual(self.plugin.init(), 0)
        with patch.object(self.modules['ida_kernwin'], 'get_kernel_version', return_value='9.5'):
            self.assertEqual(self.plugin.init(), 0)
        self.assertIs(self.Pseudocode.get_text, self.original)

    def test_term_preserves_a_subsequent_override(self):
        self.plugin.init()
        replacement = lambda *args: ['user text']
        self.Pseudocode.get_text = replacement
        self.plugin.term()
        self.assertIs(self.Pseudocode.get_text, replacement)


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
