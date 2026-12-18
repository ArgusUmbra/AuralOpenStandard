import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from tools import verify_rf001b_sidecar as sidecar


REPO = Path(__file__).resolve().parents[1]
EXAMPLE = REPO / "examples/rf001b/demonstration.json"


class RfSidecarTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.input = self.root / "link.json"
        self.doc = json.loads(EXAMPLE.read_bytes())
        self.file = self.root / "capture.iq"
        self.file.write_bytes(b"IQ contents")
        self.doc["attachments"] = [{
            "path": self.file.name,
            "bytes": self.file.stat().st_size,
            "sha256": hashlib.sha256(self.file.read_bytes()).hexdigest(),
        }]

    def load(self):
        self.input.write_bytes(json.dumps(self.doc).encode("utf-8"))
        return sidecar.load_sidecar(self.input)

    def result(self, core_root=REPO):
        return sidecar.verify_association(self.load(), core_root, self.root)

    def test_exact_core_and_attachment_verify_independently(self):
        result = self.result()
        self.assertEqual(result["core"], "verified")
        self.assertEqual(result["attachments"][0]["status"], "verified")
        self.assertEqual(result["claims"], sidecar.CLAIMS)

    def test_missing_digest_and_length_mismatch(self):
        for contents, expected in (
            (b"XQ contents", "digest_mismatch"),
            (b"", "size_mismatch"),
            (None, "missing"),
        ):
            with self.subTest(expected=expected):
                if contents is None:
                    self.file.unlink()
                else:
                    self.file.write_bytes(contents)
                result = self.result()
                self.assertEqual(result["core"], "verified")
                self.assertEqual(result["attachments"][0]["status"], expected)

    def test_wrong_binding_and_invalid_core(self):
        self.doc["core"]["manifest_sha256"] = "0" * 64
        self.assertEqual(self.result()["core"], "binding_mismatch")
        corrupt = self.root / "corrupt.aural"
        shutil.copyfile(REPO / "tests/fixtures/conformance/invalid-altered-original.aural", corrupt)
        self.doc["core"]["path"] = corrupt.name
        self.assertEqual(self.result(self.root)["core"], "invalid_core")

    def test_reject_unsafe_paths_in_both_roles(self):
        for path in ("../capture", "folder/../capture", "/tmp/file", "C:/file",
                     "a\\file", "//host/share", "a:stream", "NUL.txt", "a//file", "file."):
            for role in (self.doc["core"], self.doc["attachments"][0]):
                with self.subTest(path=path):
                    before = role["path"]
                    role["path"] = path
                    with self.assertRaises(ValueError):
                        self.load()
                    role["path"] = before

    def test_reject_symlink_leaf_and_directory(self):
        leaf = self.root / "alias.iq"
        real_dir = self.root / "real"
        real_dir.mkdir()
        shutil.copyfile(self.file, real_dir / self.file.name)
        try:
            leaf.symlink_to(self.file)
            (self.root / "alias").symlink_to(real_dir, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable in this environment")
        for path in ("alias.iq", "alias/capture.iq"):
            self.doc["attachments"][0]["path"] = path
            self.assertEqual(self.result()["attachments"][0]["status"], "unavailable")

    def test_reject_duplicate_paths_limits_and_overstated_claims(self):
        original = copy.deepcopy(self.doc)
        cases = (
            [{"path": name, "bytes": 0, "sha256": "0" * 64} for name in ("a", "A")],
            [{"path": "a", "bytes": sidecar.FILE_LIMIT + 1, "sha256": "0" * 64}],
            [{"path": str(i), "bytes": sidecar.FILE_LIMIT, "sha256": "0" * 64} for i in range(3)],
            [{"path": str(i), "bytes": 0, "sha256": "0" * 64} for i in range(17)],
        )
        for attachments in cases:
            with self.subTest(attachments=len(attachments)):
                self.doc["attachments"] = attachments
                with self.assertRaises(ValueError):
                    self.load()
        self.doc = original
        self.doc["claims"]["timing"] = "synchronized"
        with self.assertRaises(ValueError):
            self.load()

    def test_reject_duplicate_json_and_oversized_sidecar(self):
        for data in (b'{"profile":"x","profile":"y"}', b" " * (sidecar.SIDECAR_LIMIT + 1)):
            self.input.write_bytes(data)
            with self.assertRaises(ValueError):
                sidecar.load_sidecar(self.input)
    def test_reject_directory_as_attachment(self):
        self.file.unlink()
        self.file.mkdir()
        self.assertEqual(self.result()["attachments"][0]["status"], "unavailable")

    @unittest.skipUnless(os.name == "nt", "Windows junction test")
    def test_reject_windows_junction(self):
        import _winapi

        real_dir = self.root / "real"
        real_dir.mkdir()
        shutil.copyfile(self.file, real_dir / self.file.name)
        junction = self.root / "junction"
        try:
            _winapi.CreateJunction(str(real_dir), str(junction))
        except OSError as exc:
            self.skipTest(f"junction unavailable: {exc}")
        self.addCleanup(junction.rmdir)
        self.doc["attachments"][0]["path"] = "junction/capture.iq"
        self.assertEqual(self.result()["attachments"][0]["status"], "unavailable")
