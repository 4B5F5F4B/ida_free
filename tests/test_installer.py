import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from ida_free_installer import core, downloads
from ida_free_installer.pe import PE, audit_bindings
from ida_free_installer.smoke import make_fixture


class FakeRegistry:
    def __init__(self, initial=None):
        self.current = initial

    def get(self):
        return self.current

    def set(self, value):
        self.current = value


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ida free test ")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "IDA Free 9.4"
        self.root.mkdir()
        for name in ["ida.exe", "ida.dll"]:
            make_fixture(self.root / name)
        self.target = {"version": [9, 4, 1, 0], "core_sha256": {name: downloads.sha256(self.root / name) for name in ["ida.exe", "ida.dll"]}}
        self.old_dll = self.base / "previous-python.dll"
        self.old_dll.write_bytes(b"previous runtime")
        self.previous = {"value": str(self.old_dll), "type": 1}
        self.registry = FakeRegistry(self.previous)
        self.source = self.base / "plugin-source"
        self.source.write_bytes(b"matching plugin")
        self.relative = "plugins/idapython3.dll"
        self.dll = self.root / ".ida-free-idapython/runtime/python313.dll"

    def deploy(self, pairs=None):
        return core.deploy(self.root, pairs or [(self.source, self.relative)], self.target, self.dll, self.registry)

    def test_install_uninstall_restores_registry_and_binaries(self):
        data = self.deploy()
        self.assertEqual(data["status"], "installed")
        self.assertEqual(self.registry.get()["value"], str(self.dll))
        core.verify_files(self.root, data)
        core.uninstall(self.root, self.registry)
        self.assertEqual(self.registry.get(), self.previous)
        self.assertFalse((self.root / self.relative).exists())
        self.assertFalse((self.root / core.MANIFEST).exists())
        for name, digest in self.target["core_sha256"].items():
            self.assertEqual(downloads.sha256(self.root / name), digest)

    def test_matching_preexisting_file_is_adopted_and_preserved(self):
        dest = self.root / self.relative
        dest.parent.mkdir()
        dest.write_bytes(self.source.read_bytes())
        data = self.deploy()
        self.assertFalse(data["files"][0]["owned"])
        core.uninstall(self.root, self.registry)
        self.assertEqual(dest.read_bytes(), self.source.read_bytes())

    def test_conflict_has_no_file_or_registry_side_effect(self):
        dest = self.root / self.relative
        dest.parent.mkdir()
        dest.write_bytes(b"user plugin")
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            self.deploy()
        self.assertEqual(dest.read_bytes(), b"user plugin")
        self.assertEqual(self.registry.get(), self.previous)
        self.assertFalse((self.root / core.MANIFEST).exists())

    def test_failed_copy_rolls_back_prior_files_and_does_not_expose_partial(self):
        actual_copy = core.shutil.copyfileobj
        calls = 0
        def fail_second(src, dst):
            nonlocal calls
            calls += 1
            if calls == 2:
                dst.write(b"partial")
                raise OSError("simulated disk failure")
            actual_copy(src, dst)
        with patch.object(core.shutil, "copyfileobj", side_effect=fail_second):
            with self.assertRaisesRegex(OSError, "disk failure"):
                self.deploy([(self.source, self.relative), (self.source, "python/init.py")])
        self.assertEqual(self.registry.get(), self.previous)
        self.assertFalse((self.root / self.relative).exists())
        self.assertFalse((self.root / "python/init.py").exists())
        self.assertFalse((self.root / core.MANIFEST).exists())

    def test_changed_payload_blocks_uninstall_without_removing_anything(self):
        self.deploy()
        (self.root / self.relative).write_bytes(b"user edit")
        with self.assertRaisesRegex(ValueError, "modified"):
            core.uninstall(self.root, self.registry)
        self.assertEqual((self.root / self.relative).read_bytes(), b"user edit")
        self.assertEqual(self.registry.get()["value"], str(self.dll))

    def test_external_registry_change_is_preserved(self):
        self.deploy()
        current = {"value": "another-runtime.dll", "type": 1}
        self.registry.set(current)
        core.uninstall(self.root, self.registry)
        self.assertEqual(self.registry.get(), current)

    def test_absent_previous_registry_is_deleted_on_uninstall(self):
        self.registry.set(None)
        self.deploy()
        core.uninstall(self.root, self.registry)
        self.assertIsNone(self.registry.get())

    def test_pending_journal_can_recover_after_interrupted_install(self):
        data = self.deploy()
        data["status"] = "installing"
        data["files"].append({"path": "python/not-yet-copied.py", "sha256": "0" * 64, "owned": True})
        core.atomic_json(self.root / core.MANIFEST, data)
        core.uninstall(self.root, self.registry)
        self.assertFalse((self.root / self.relative).exists())
        self.assertEqual(self.registry.get(), self.previous)

    def test_tampered_manifest_cannot_target_core_or_license(self):
        data = self.deploy()
        for name in ["ida.exe", "idafree.hexlic", "../outside", "C:/outside"]:
            data["files"][0]["path"] = name
            core.atomic_json(self.root / core.MANIFEST, data)
            with self.assertRaises(ValueError):
                core.read_manifest(self.root)

    def test_escape_paths_rejected(self):
        for name in ["../oops", "a/../../oops", "C:/oops", "/absolute", r"..\oops"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                core.contained(self.root, name)

    def test_symlink_parent_rejected(self):
        try:
            (self.root / "python").symlink_to(self.base, target_is_directory=True)
        except OSError:
            self.skipTest("Symlink privilege unavailable")
        with self.assertRaisesRegex(ValueError, "Reparse"):
            core.contained(self.root, "python/outside.py")

    def test_atomic_copy_does_not_overwrite_racing_file(self):
        dest = self.root / "userfile"
        dest.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            core.atomic_copy_new(self.source, dest)
        self.assertEqual(dest.read_bytes(), b"keep")

    def test_zip_path_traversal_and_symlinks_rejected(self):
        for index, name in enumerate(["../oops", "/oops", "C:/oops", r"..\oops", "x/../../oops"]):
            archive = self.base / f"bad{index}.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr(name, b"bad")
            with self.assertRaises(ValueError):
                downloads.safe_extract(archive, self.base / f"extract{index}")
        archive = self.base / "link.zip"
        with zipfile.ZipFile(archive, "w") as z:
            info = zipfile.ZipInfo("link")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, "outside")
        with self.assertRaisesRegex(ValueError, "symlink"):
            downloads.safe_extract(archive, self.base / "extract-link")

    def test_zip_case_collision_rejected(self):
        archive = self.base / "case.zip"
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("Python/a.py", "a")
            z.writestr("python/A.py", "b")
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            downloads.safe_extract(archive, self.base / "extract")

    def test_offline_assets_require_pinned_hash(self):
        with self.assertRaisesRegex(ValueError, "missing or corrupt"):
            downloads.fetch("config", self.base, offline=True)
        cached = self.base / downloads.ASSETS["config"]["filename"]
        cached.write_text("tampered")
        with self.assertRaisesRegex(ValueError, "missing or corrupt"):
            downloads.fetch("config", self.base, offline=True)

    def test_download_hash_mismatch_never_replaces_cache(self):
        import io
        with patch.object(downloads.urllib.request, "urlopen", return_value=io.BytesIO(b"corrupt")):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                downloads.fetch("config", self.base)
        self.assertFalse((self.base / downloads.ASSETS["config"]["filename"]).exists())

    def test_fixture_is_x64_pe_with_no_external_dependencies(self):
        pe = PE(self.root / "ida.exe")
        self.assertEqual(pe.machine, 0x8664)
        self.assertEqual(pe.imports(), {})
        self.assertEqual(pe.exports(), set())
        self.assertEqual(pe.data[pe.offset(0x1000):pe.offset(0x1000) + 4], bytes.fromhex("8d0411c3"))

    def test_malformed_pe_is_rejected(self):
        bad = self.base / "bad.exe"
        bad.write_bytes(b"not a PE")
        with self.assertRaises(ValueError):
            PE(bad)

    def test_clean_environment_removes_other_ida_and_python_overrides(self):
        dirty = {k: "wrong" for k in ["IDADIR", "PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV", "IDAPYTHON_VENV_EXECUTABLE", "IDAPYTHON_FORCE_UNCONFIGURED", "IDAPYTHON_DYNLOAD_BASE"]}
        with patch.dict(os.environ, dirty):
            env = core.clean_environment(self.root, self.dll, self.base / "test user")
        self.assertTrue(all(key not in env for key in dirty))
        self.assertNotIn("IDADIR", env)
        self.assertEqual(env["IDAUSR"], str(self.base / "test user"))

    def test_wrong_ida_version_rejected_before_any_download(self):
        (self.root / "Uninstall IDA Free 9.4.lnk").touch()
        with patch.object(core.windows, "file_version", return_value=(9, 5, 0, 0)):
            with self.assertRaisesRegex(ValueError, "Expected IDA 9.4"):
                core.check_target(self.root)

    def test_missing_free_edition_marker_rejected(self):
        with patch.object(core.windows, "file_version", return_value=(9, 4, 0, 0)):
            with self.assertRaisesRegex(ValueError, "Free installation marker"):
                core.check_target(self.root)

    def test_non_ascii_ida_path_fails_preflight_without_changing_files(self):
        root = self.base / "IDA \u4e2d\u6587"
        root.mkdir()
        with self.assertRaisesRegex(ValueError, "non-ASCII"):
            core.check_target(root)
        self.assertEqual(list(root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
