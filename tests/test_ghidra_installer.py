import contextlib
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ghidra'))
import install as ghidra_install


class GhidraInstallerTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='ghidra installer test ')
        self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name)/'IDA Free'; self.root.mkdir()
        self.artifact=Path(temporary.name)/'artifact'; self.artifact.mkdir()
        self.payload={'ida_ghidra.dll':b'native plugin',
                      'ghidra_decompiler.py':b'python wrapper',
                      'ida_free_ghidra_domain.py':b'Free-only domain adapter',
                      'ida_free_ghidra_hexrays.py':b'Free-only lower-level adapter',
                      'domain-site/ida_domain/pseudocode.py':b'unmodified upstream library',
                      'ida_ghidra_data/languages/x86.sla':b'sleigh specification'}
        self.files={}
        for name,content in self.payload.items():
            path=self.artifact/name; path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(content)
            self.files[name]=hashlib.sha256(content).hexdigest()
        for name in ('ida.exe','ida.dll'): (self.root/name).write_bytes(b'IDA original')
        target={'core_sha256':{name:hashlib.sha256(b'IDA original').hexdigest() for name in ('ida.exe','ida.dll')}}
        for mock in (patch.object(ghidra_install,'bundle',return_value={'files':self.files}),
                     patch.object(ghidra_install.core,'check_target',return_value=target),
                     patch.object(ghidra_install.core,'installation_lock',lambda root:contextlib.nullcontext())):
            mock.start(); self.addCleanup(mock.stop)

    def test_conflict_preflight_writes_no_payload_or_manifest(self):
        path=self.root/'python/ghidra_decompiler.py'; path.parent.mkdir(); path.write_bytes(b'user file')
        with self.assertRaisesRegex(ValueError,'Existing file differs'):
            ghidra_install.install(self.root,self.artifact)
        self.assertFalse((self.root/'plugins/ida_ghidra.dll').exists())
        self.assertFalse((self.root/ghidra_install.MANIFEST).exists())
        self.assertEqual(path.read_bytes(),b'user file')

    def test_idempotence_and_uninstall_preserves_preexisting_and_unrelated(self):
        existing=self.root/'python/ghidra_decompiler.py'; existing.parent.mkdir()
        existing.write_bytes(self.payload['ghidra_decompiler.py'])
        unrelated=self.root/'python/user.py'; unrelated.write_bytes(b'user code')
        ghidra_install.install(self.root,self.artifact)
        ghidra_install.install(self.root,self.artifact)
        self.assertEqual((self.root/'plugins/ida_free_ghidra_domain.py').read_bytes(),
                         self.payload['ida_free_ghidra_domain.py'])
        self.assertEqual((self.root/'python/ida_free_ghidra_hexrays.py').read_bytes(),
                         self.payload['ida_free_ghidra_hexrays.py'])
        self.assertEqual((self.root/'.ida-free-ghidra/site/ida_domain/pseudocode.py').read_bytes(),
                         self.payload['domain-site/ida_domain/pseudocode.py'])
        ghidra_install.uninstall(self.root)
        self.assertTrue(existing.is_file()); self.assertEqual(unrelated.read_bytes(),b'user code')
        self.assertFalse((self.root/'plugins/ida_ghidra.dll').exists())
        self.assertFalse((self.root/'plugins/ida_free_ghidra_domain.py').exists())
        self.assertFalse((self.root/'python/ida_free_ghidra_hexrays.py').exists())
        self.assertFalse((self.root/'.ida-free-ghidra/site/ida_domain/pseudocode.py').exists())

    def test_preexisting_domain_adapter_is_preserved_on_uninstall(self):
        existing=self.root/'plugins/ida_free_ghidra_domain.py'; existing.parent.mkdir()
        existing.write_bytes(self.payload['ida_free_ghidra_domain.py'])
        ghidra_install.install(self.root,self.artifact)
        ghidra_install.uninstall(self.root)
        self.assertEqual(existing.read_bytes(),self.payload['ida_free_ghidra_domain.py'])

    def test_modified_domain_adapter_blocks_uninstall(self):
        ghidra_install.install(self.root,self.artifact)
        existing=self.root/'plugins/ida_free_ghidra_domain.py'
        existing.write_bytes(b'user adapter')
        with self.assertRaisesRegex(ValueError,'missing or modified'):
            ghidra_install.uninstall(self.root)
        self.assertTrue((self.root/'plugins/ida_ghidra.dll').is_file())

    def test_modified_file_blocks_all_removal(self):
        ghidra_install.install(self.root,self.artifact)
        changed=self.root/'python/ghidra_decompiler.py'; changed.write_bytes(b'local edit')
        with self.assertRaisesRegex(ValueError,'missing or modified'):
            ghidra_install.uninstall(self.root)
        self.assertEqual(changed.read_bytes(),b'local edit')
        self.assertTrue((self.root/'plugins/ida_ghidra.dll').is_file())

    def test_manifest_cannot_escape_private_site(self):
        ghidra_install.install(self.root,self.artifact)
        path=self.root/ghidra_install.MANIFEST
        data=json.loads(path.read_text())
        data['files'][0]['path']='.ida-free-ghidra/site/../../ida.dll'
        path.write_text(json.dumps(data))
        with self.assertRaises(ValueError): ghidra_install.uninstall(self.root)
        self.assertEqual((self.root/'ida.dll').read_bytes(),b'IDA original')

    def test_tampered_manifest_cannot_remove_arbitrary_files(self):
        ghidra_install.install(self.root,self.artifact)
        path=self.root/ghidra_install.MANIFEST
        data=json.loads(path.read_text()); data['files'][0]['path']='plugins/../../outside.dll'
        path.write_text(json.dumps(data))
        with self.assertRaises(ValueError): ghidra_install.uninstall(self.root)
        self.assertTrue((self.root/'plugins/ida_ghidra.dll').is_file())


if __name__=='__main__': unittest.main()
