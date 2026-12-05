"""Safety tests for the LightShield-only VPS storage maintenance helper."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

MODULE_PATH = Path(__file__).resolve().parents[1] / "ops" / "maintenance" / "storage.py"
SPEC = importlib.util.spec_from_file_location("lightshield_storage_maintenance", MODULE_PATH)
STORAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STORAGE)


class StorageMaintenanceTests(unittest.TestCase):
    def test_within_requires_path_boundary(self):
        self.assertTrue(STORAGE.within("/srv/lightshield/app", "/srv/lightshield"))
        self.assertTrue(STORAGE.within("/srv/lightshield", "/srv/lightshield"))
        self.assertFalse(STORAGE.within("/srv/lightshield-old/app", "/srv/lightshield"))
        self.assertFalse(STORAGE.within("/srv/other/app", "/srv/lightshield"))

    def test_safe_path_accepts_owned_regular_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "owned.txt"
            target.write_text("synthetic")
            old_root = STORAGE.ROOT
            STORAGE.ROOT = root
            try:
                self.assertTrue(STORAGE.safe_path(target).st_size > 0)
            finally:
                STORAGE.ROOT = old_root

    def test_safe_path_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target.txt"
            target.write_text("synthetic")
            link = root / "link.txt"
            link.symlink_to(target)
            with self.assertRaises(RuntimeError):
                STORAGE.safe_path(link)

    def test_safe_path_rejects_hard_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target.txt"
            target.write_text("synthetic")
            alias = root / "alias.txt"
            os.link(target, alias)
            old_root = STORAGE.ROOT
            STORAGE.ROOT = root
            try:
                with self.assertRaises(RuntimeError):
                    STORAGE.safe_path(alias)
            finally:
                STORAGE.ROOT = old_root

    def make_fixture(self, root):
        (root / "lightshield" / "__pycache__").mkdir(parents=True)
        (root / "tests" / "__pycache__").mkdir(parents=True)
        (root / "build").mkdir()
        (root / ".gitignore").write_text("/build/\n__pycache__/\n")
        (root / "lightshield" / "sample.py").write_text("VALUE = 1\n")
        (root / "tests" / "test_sample.py").write_text("VALUE = 1\n")
        (root / "lightshield" / "__pycache__" / "sample.cpython-311.pyc").write_bytes(
            importlib.util.MAGIC_NUMBER + b"synthetic-bytecode")
        (root / "tests" / "__pycache__" / "test_sample.cpython-311.pyc").write_bytes(
            importlib.util.MAGIC_NUMBER + b"synthetic-bytecode")
        (root / "tests" / "__pycache__" / "old.cpython-310.pyc").write_bytes(b"unknown")
        (root / "build" / "report.json").write_text(json.dumps({"mode": "SYNTHETIC_ONLY", "events": []}))
        (root / "build" / "operator-notes.txt").write_text("retain me")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(root), "add", ".gitignore", "lightshield", "tests"], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture"], check=True)

    def test_candidates_only_select_known_ignored_synthetic_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_fixture(root)
            old_root = STORAGE.ROOT
            STORAGE.ROOT = root
            try:
                files, directories = STORAGE.candidates()
            finally:
                STORAGE.ROOT = old_root
            selected = {str(p.relative_to(root)) for p in files}
            self.assertEqual(selected, {
                "build/report.json",
                "lightshield/__pycache__/sample.cpython-311.pyc",
                "tests/__pycache__/test_sample.cpython-311.pyc",
            })
            self.assertIn(root / "build", directories)
            self.assertIn(root / "lightshield" / "__pycache__", directories)
            self.assertTrue((root / "build" / "operator-notes.txt").exists())
            self.assertTrue((root / "tests" / "__pycache__" / "old.cpython-310.pyc").exists())

    def test_candidates_reject_non_synthetic_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_fixture(root)
            (root / "build" / "report.json").write_text(json.dumps({"mode": "PRODUCTION"}))
            old_root = STORAGE.ROOT
            STORAGE.ROOT = root
            try:
                with self.assertRaises(RuntimeError):
                    STORAGE.candidates()
            finally:
                STORAGE.ROOT = old_root


if __name__ == "__main__":
    unittest.main()
