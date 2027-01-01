"""Offline regression tests. Every credential and host here is synthetic."""
import base64
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import CheckReleasePrivacy as privacy


class PrivacyTests(unittest.TestCase):
    prefix = "https" + "://"
    login = prefix + "fixture:synthetic@edge.invalid"

    def test_markers_and_redaction(self):
        values = [
            self.login,
            self.login.replace("/", r"\/"),
            self.prefix + "edge.invalid/api/v1/client/subscribe",
            self.prefix + "edge.invalid/path?token=" + "x" * 20,
            self.prefix + "edge.invalid/" + "a" * 32,
            "vmess" + "://synthetic",
            "ss" + "://synthetic",
            "password" + ": synthetic",
            '"api_key"' + ': "synthetic"',
            "ghp_" + "x" * 36,
            "-----BEGIN " + "PRIVATE KEY-----",
            base64.urlsafe_b64encode(self.login.encode()).decode().rstrip("="),
        ]
        for value in values:
            with self.subTest(index=values.index(value)):
                hits = list(privacy.findings("src/app.cpp", "\n" + value))
                self.assertTrue(hits)
                self.assertTrue(hits[0].startswith("src/app.cpp:2 "))
                self.assertNotIn(value, str(hits))
                self.assertNotIn("synthetic", str(hits))

    def test_test_files_are_not_blanket_exempt(self):
        name = "tests/fixture.cpp"
        reviewed = privacy.fingerprint(privacy.markers(self.login))
        with patch.dict(privacy.FIXTURES, {name: reviewed}):
            self.assertFalse(list(privacy.findings(name, self.login)))
            self.assertTrue(list(privacy.findings(name, self.login + "\n" + self.login)))
            self.assertTrue(list(privacy.findings(name, self.login.replace("edge", "other"))))
            self.assertTrue(list(privacy.findings("tests/other.cpp", self.login)))
        self.assertFalse(list(privacy.findings("README.md", self.prefix + "docs.invalid/help")))

    def test_index_paths_and_bytes(self):
        paths = [
            "config.yaml", "settings.ini", "cache/data", "sdk/public.h", "db.sqlite",
            "feed-f001-demo.bin", "node-n001.bin.tmp", "preview.ini.backup", "rules.yml.old",
            "release/test.exe", "server.pem", ".env.local", "ui.jmn.h",
            "assets/capture.png", "profiles.json", "src/test.dll",
        ]
        blobs = [(path, b"fixture") for path in paths]
        blobs.extend([("src/a.cpp", self.login.encode()), ("src/b.cpp", b"\0")])
        with patch.object(privacy, "index_blobs", return_value=blobs):
            self.assertEqual(len(list(privacy.inspect_index())), len(blobs))
        with patch.object(privacy, "index_blobs", return_value=[]):
            with self.assertRaises(ValueError):
                list(privacy.inspect_index())

    def test_payload(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "mcp").mkdir()
            for name in privacy.PAYLOAD:
                (root / name).write_bytes(b"MZstub")
            self.assertFalse(list(privacy.inspect_payload(root)))
            binary = root / "daffy-loong.exe"
            diagnostic = b"Bearer " + b"authentication problem, ignoring."
            binary.write_bytes(b"MZ\0" + diagnostic + b"\0")
            self.assertFalse(list(privacy.inspect_payload(root)))
            binary.write_bytes(b"MZ\0" + diagnostic + b" unexpected")
            self.assertEqual(len(list(privacy.inspect_payload(root))), 1)
            binary.write_bytes(b"MZ\0" + diagnostic + b"\0Bearer " + b"synthetic-token")
            self.assertEqual(len(list(privacy.inspect_payload(root))), 1)
            for encoding in ("ascii", "utf-16-le"):
                binary.write_bytes(b"MZ\0" + self.login.encode(encoding))
                hits = list(privacy.inspect_payload(root))
                self.assertEqual(len(hits), 1)
                self.assertIn("embedded", hits[0])
                self.assertNotIn("synthetic", hits[0])
            (root / "mihomo.exe").touch()
            self.assertEqual(list(privacy.inspect_payload(root)), ["payload: unexpected or missing files"])


if __name__ == "__main__":
    unittest.main()
