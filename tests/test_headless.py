import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ida_free_installer import core, downloads, headless, mcp, native
from ida_free_installer.smoke import make_fixture


class HeadlessInstallTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        # Windows runners can expose TEMP through an 8.3 alias; entry.py uses
        # the resolved installation path, just as the production CLI does.
        self.root = Path(temp.name).resolve()
        for name in ("ida.exe", "ida.dll"):
            make_fixture(self.root / name)
        self.target = {"core_sha256": {n: downloads.sha256(self.root / n) for n in ("ida.exe", "ida.dll")}}
        self.source = self.root / "payload"
        self.source.write_bytes(b"test payload")

    def deploy(self):
        return mcp.deploy(self.root, [(self.source, "idalib.dll"), (self.source, headless.STATE + "/entry.py")],
                          self.target, self.root / "python313.dll", {}, **headless.POLICY)

    def test_headless_removal_preserves_gui_addon_and_kernel(self):
        mcp.deploy(self.root, [(self.source, mcp.STATE + "/server.py")], self.target, self.root / "python311.dll", {})
        self.deploy()
        mcp.uninstall(self.root, **headless.POLICY)
        self.assertFalse((self.root / "idalib.dll").exists())
        self.assertTrue((self.root / mcp.MANIFEST).exists())
        mcp.verify_files(self.root, mcp.read_manifest(self.root))

    def test_headless_rollback_removes_owned_native_host(self):
        original = core.atomic_copy_new
        def fail_script(source, dest):
            if dest.name == "entry.py":
                raise OSError("disk full")
            original(source, dest)
        with patch.object(core, "atomic_copy_new", side_effect=fail_script):
            with self.assertRaisesRegex(OSError, "disk full"):
                self.deploy()
        self.assertFalse((self.root / "idalib.dll").exists())
        self.assertFalse((self.root / headless.MANIFEST).exists())

    def test_manifest_cannot_claim_other_addon_core_or_license(self):
        self.deploy()
        manifest = self.root / headless.MANIFEST
        original = manifest.read_text()
        for path in ("ida.dll", "idafree.hexlic", mcp.STATE + "/server.py", headless.MANIFEST, "../outside.dll"):
            data = json.loads(original)
            data["files"][0]["path"] = path
            manifest.write_text(json.dumps(data))
            with self.subTest(path=path), self.assertRaises(ValueError):
                mcp.uninstall(self.root, **headless.POLICY)
            self.assertTrue((self.root / "idalib.dll").exists())

    def test_unknown_kernel_rejected_before_download_or_build(self):
        with patch.object(core, "check_target", return_value=self.target), patch.object(mcp, "download") as download:
            with self.assertRaisesRegex(ValueError, "validated Free"):
                headless.install(self.root, self.root / "cache")
            download.assert_not_called()
        self.assertFalse((self.root / headless.STATE).exists())

    def test_active_runtime_blocks_uninstall(self):
        self.deploy()
        with patch.object(headless.windows, "running_target", return_value=[123]):
            with self.assertRaisesRegex(ValueError, "123"):
                headless.uninstall(self.root)
        self.assertTrue((self.root / "idalib.dll").exists())

    def test_artifact_rejects_other_source_and_corrupted_binary(self):
        data = {"schema": 1, "abi": native.LOCK["abi"], "sdk_sha256": native.LOCK["sdk"]["sha256"],
                "source_sha256": {}, "files": {"idalib.dll": "0" * 64, "ida-nexus.exe": "0" * 64}}
        (self.root / "build.json").write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "source/SDK"):
            native.verify_bundle(self.root)
        data["source_sha256"] = {p.name: downloads.sha256(p) for p in (core.REPO / "native").glob("*.cpp")}
        (self.root / "build.json").write_text(json.dumps(data))
        (self.root / "idalib.dll").write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "hash/architecture"):
            native.verify_bundle(self.root)

    def test_entry_isolates_backend_from_inherited_pro_environment(self):
        state = self.root / headless.STATE
        state.mkdir()
        (self.root / "idalib.dll").write_bytes(b"test host")
        core.atomic_json(state / "manifest.json", {"status": "installed", "root": str(self.root), "target": self.target,
            "details": {"native_build": {"files": {"idalib.dll": downloads.sha256(self.root / "idalib.dll")}}}})
        spec = importlib.util.spec_from_file_location("headless_entry_test", core.REPO / "scripts/headless/entry.py")
        entry = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(entry)
        entry.ROOT, entry.STATE = self.root, state
        with patch.dict(os.environ, {"IDADIR": "wrong-pro", "IDAPYTHON_VENV_EXECUTABLE": "wrong-venv", "PYTHONPATH": "wrong-site"}), patch.object(entry.sys, "path", []):
            entry.configure()
            self.assertEqual(os.environ["IDADIR"], str(self.root))
            self.assertEqual(os.environ["IDA_NEXUS_IDALIB_ONLY"], "1")
            self.assertNotIn("IDAPYTHON_VENV_EXECUTABLE", os.environ)
            self.assertNotIn("PYTHONPATH", os.environ)
        (self.root / "ida.dll").write_bytes(b"upgraded kernel")
        with self.assertRaisesRegex(RuntimeError, "changed"):
            entry.configure()
