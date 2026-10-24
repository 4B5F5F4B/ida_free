import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ida_free_installer import core, downloads, mcp
from ida_free_installer.smoke import make_fixture


class MCPInstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in ("ida.exe", "ida.dll"):
            make_fixture(self.root / name)
        self.target = {"core_sha256": {n: downloads.sha256(self.root / n) for n in ("ida.exe", "ida.dll")}}
        self.source = self.root / "source.py"
        self.source.write_text("print('test')")
        self.relative = mcp.STATE + "/server.py"

    def deploy(self, pairs=None):
        return mcp.deploy(self.root, pairs or [(self.source, self.relative)], self.target, self.root / "python311.dll", {})

    def test_install_uninstall_preserves_existing_matching_files(self):
        dest = self.root / self.relative
        dest.parent.mkdir()
        dest.write_bytes(self.source.read_bytes())
        owned = mcp.STATE + "/host.py"
        data = self.deploy([(self.source, self.relative), (self.source, owned)])
        self.assertFalse(data["files"][0]["owned"])
        mcp.uninstall(self.root)
        self.assertTrue(dest.is_file())
        self.assertFalse((self.root / owned).exists())
        self.assertFalse((self.root / mcp.MANIFEST).exists())

    def test_copy_failure_rolls_back_all_owned_files(self):
        original = core.atomic_copy_new
        calls = []
        def fail_second(src, dest):
            calls.append(dest)
            if len(calls) == 2:
                raise OSError("simulated disk error")
            original(src, dest)
        with patch.object(core, "atomic_copy_new", side_effect=fail_second):
            with self.assertRaisesRegex(OSError, "disk error"):
                self.deploy([(self.source, self.relative), (self.source, mcp.STATE + "/host.py")])
        self.assertFalse((self.root / self.relative).exists())
        self.assertFalse((self.root / mcp.MANIFEST).exists())

    def test_conflict_changes_nothing(self):
        dest = self.root / self.relative
        dest.parent.mkdir()
        dest.write_text("user changes")
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            self.deploy()
        self.assertEqual(dest.read_text(), "user changes")
        self.assertFalse((self.root / mcp.MANIFEST).exists())

    def test_modified_file_blocks_uninstall_before_deletion(self):
        self.deploy()
        dest = self.root / self.relative
        dest.write_text("user changes")
        with self.assertRaisesRegex(ValueError, "modified"):
            mcp.uninstall(self.root)
        self.assertTrue((self.root / mcp.MANIFEST).exists())
        self.assertEqual(dest.read_text(), "user changes")

    def test_manifest_cannot_remove_core_or_itself(self):
        for bad in ("ida.exe", mcp.MANIFEST, "../outside.py"):
            self.deploy()
            path = self.root / mcp.MANIFEST
            data = json.loads(path.read_text())
            data["files"][0]["path"] = bad
            path.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                mcp.uninstall(self.root)
            path.unlink()

    def test_lock_has_exact_versions_hashes_and_pypi_urls(self):
        wheels = mcp.LOCK["wheels"]
        self.assertEqual(len(wheels), 7)
        self.assertEqual(len({w["name"] for w in wheels}), 7)
        for wheel in wheels:
            self.assertRegex(wheel["sha256"], r"^[a-f0-9]{64}$")
            self.assertTrue(wheel["url"].startswith("https://files.pythonhosted.org/"))
            self.assertTrue(wheel["filename"].endswith("-py3-none-any.whl"))

    def test_semicolon_path_fails_before_any_target_mutation(self):
        with self.assertRaisesRegex(ValueError, "semicolon"):
            mcp.install(self.root / "ida;free", self.root / "cache")
        self.assertFalse((self.root / "ida;free").exists())


class MCPLoaderTests(unittest.TestCase):
    def test_pe_detection_and_unsupported_file(self):
        scripts = core.REPO / "scripts/mcp"
        sys.path.insert(0, str(scripts))
        self.addCleanup(lambda: sys.path.remove(str(scripts)))
        spec = importlib.util.spec_from_file_location("free_mcp_server_test", scripts / "server.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "file.exe"
            make_fixture(path)
            self.assertEqual(module.detect_file_type(path), "Portable executable for AMD64 (PE)")
            path.write_bytes(b"not a PE")
            self.assertIsNone(module.detect_file_type(path))
