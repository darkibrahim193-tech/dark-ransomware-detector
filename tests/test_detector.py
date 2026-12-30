"""Automated tests for DARK RANSOMWARE DETECTOR.

All samples are synthetic indicator strings created for testing the
detector. No real malware is included.

Run from the project folder:
    python -m unittest discover -s tests -v
"""

import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main as detector
from main import extract_strings, scan_paths, verdict_for_score

PROJECT_DIR = Path(__file__).resolve().parent.parent


def make_apk(path: Path, manifest: str, dex: str) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr("classes.dex", dex)
    return path


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_ransomware_like_apk_scores_critical(self):
        apk = make_apk(
            self.dir / "suspicious.apk",
            "android.permission.BIND_DEVICE_ADMIN "
            "android.app.action.DEVICE_ADMIN_ENABLED "
            "android.permission.MANAGE_EXTERNAL_STORAGE "
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "DevicePolicyManager lockNow( Cipher.getInstance "
            "AES/CBC/PKCS5Padding SecretKeySpec DCIM Download Documents "
            "your files have been encrypted pay bitcoin wallet .locked",
        )
        report = scan_paths([str(apk)])
        self.assertGreaterEqual(report["risk_score"], 70)
        self.assertTrue(report["verdict"].startswith("CRITICAL"))
        ids = {item["id"] for item in report["findings"]}
        self.assertIn("device_admin", ids)
        self.assertIn("ransom_demand", ids)
        self.assertIn("file_encryption", ids)
        self.assertTrue(report["combination_bonuses"])
        self.assertEqual(len(report["targets"][0]["sha256"]), 64)

    def test_benign_apk_scores_minimal(self):
        apk = make_apk(
            self.dir / "notes.apk",
            "android.permission.INTERNET com.example.notes.MainActivity",
            "NotesActivity saveNote loadNotes reminder settings",
        )
        report = scan_paths([str(apk)])
        self.assertLess(report["risk_score"], 10)
        self.assertTrue(report["verdict"].startswith("MINIMAL"))

    def test_encryption_alone_is_not_critical(self):
        source = self.dir / "CryptoHelper.java"
        source.write_text(
            "Cipher.getInstance(\"AES/GCM/NoPadding\"); "
            "new SecretKeySpec(key, \"AES\");",
            encoding="utf-8",
        )
        report = scan_paths([str(source)])
        self.assertLess(report["risk_score"], 25)
        ids = {item["id"] for item in report["findings"]}
        self.assertEqual(ids, {"file_encryption"})

    def test_folder_with_ransom_note_and_locked_files(self):
        folder = self.dir / "victim"
        folder.mkdir()
        (folder / "photo.jpg.locked").write_bytes(b"not-a-real-photo")
        (folder / "document.pdf.encrypted").write_bytes(b"data")
        (folder / "HOW_TO_DECRYPT.txt").write_text(
            "Your files have been encrypted. Pay bitcoin to the wallet.",
            encoding="utf-8",
        )
        report = scan_paths([str(folder)])
        self.assertGreaterEqual(report["risk_score"], 45)
        ids = {item["id"] for item in report["findings"]}
        self.assertIn("ransom_demand", ids)
        self.assertIn("encrypted_extension", ids)

    def test_python_hybrid_ransomware_indicators_score_critical(self):
        # Synthetic indicator strings only - not runnable malware.
        source = self.dir / "sample.py"
        source.write_text(
            "AESGCM encrypt_file OAEP MGF1 rsa.generate_private_key "
            "load_pem_public_key wrap_key rglob( RANSOM_NOTE "
            "decryption_id send 0.5 BTC .locked "
            "path.rename(path.with_suffix(suffix + EXTENSION))",
            encoding="utf-8",
        )
        report = scan_paths([str(source)])
        self.assertGreaterEqual(report["risk_score"], 70)
        self.assertTrue(report["verdict"].startswith("CRITICAL"))
        ids = {item["id"] for item in report["findings"]}
        self.assertIn("hybrid_key_wrapping", ids)
        self.assertIn("mass_file_targeting", ids)
        self.assertIn("ransom_demand", ids)
        self.assertIn("encrypted_extension", ids)
        labels = {item["label"] for item in report["combination_bonuses"]}
        self.assertIn(
            "RSA key wrapping combined with a ransom demand", labels)

    def test_hybrid_encryption_alone_is_not_high(self):
        # Legitimate backup software also uses AES-GCM + RSA wrapping.
        source = self.dir / "backup.py"
        source.write_text(
            "AESGCM(key).encrypt(nonce, data, None) "
            "padding.OAEP(mgf=padding.MGF1(hashes.SHA256()))",
            encoding="utf-8",
        )
        report = scan_paths([str(source)])
        self.assertLess(report["risk_score"], 25)
        ids = {item["id"] for item in report["findings"]}
        self.assertEqual(ids, {"file_encryption", "hybrid_key_wrapping"})

    def test_folder_with_ransom_note_txt_and_locked_files(self):
        folder = self.dir / "victim2"
        folder.mkdir()
        (folder / "report.docx.locked").write_bytes(b"data")
        (folder / "RANSOM_NOTE.txt").write_text(
            "Your files have been encrypted. "
            "Decryption ID: abc123. Send 0.5 BTC to recover them.",
            encoding="utf-8",
        )
        report = scan_paths([str(folder)])
        self.assertGreaterEqual(report["risk_score"], 45)
        ids = {item["id"] for item in report["findings"]}
        self.assertIn("ransom_demand", ids)
        self.assertIn("encrypted_extension", ids)

    def test_multiple_source_files_aggregate(self):
        first = self.dir / "a.xml"
        first.write_text("BIND_DEVICE_ADMIN", encoding="utf-8")
        second = self.dir / "b.java"
        second.write_text("policy.lockNow();", encoding="utf-8")
        report = scan_paths([str(first), str(second)])
        ids = {item["id"] for item in report["findings"]}
        self.assertIn("device_admin", ids)
        self.assertIn("device_lock", ids)
        self.assertEqual(len(report["targets"]), 2)

    def test_invalid_apk_is_rejected(self):
        bad = self.dir / "bad.apk"
        bad.write_bytes(b"this is not a zip archive")
        with self.assertRaises(ValueError):
            scan_paths([str(bad)])

    def test_missing_path_is_rejected(self):
        with self.assertRaises(ValueError):
            scan_paths([str(self.dir / "does-not-exist.apk")])

    def test_extract_strings_ascii_and_utf16(self):
        data = b"\x00\x01hello-world\x00" + "device-admin".encode("utf-16le")
        text = extract_strings(data)
        self.assertIn("hello-world", text)
        self.assertIn("device-admin", text)

    def test_verdict_bands(self):
        self.assertTrue(verdict_for_score(90).startswith("CRITICAL"))
        self.assertTrue(verdict_for_score(50).startswith("HIGH"))
        self.assertTrue(verdict_for_score(30).startswith("MEDIUM"))
        self.assertTrue(verdict_for_score(10).startswith("LOW"))
        self.assertTrue(verdict_for_score(0).startswith("MINIMAL"))

    def test_cli_json_output(self):
        apk = make_apk(
            self.dir / "notes.apk",
            "android.permission.INTERNET",
            "MainActivity",
        )
        result = subprocess.run(
            [sys.executable, str(PROJECT_DIR / "main.py"),
             str(apk), "--json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["tool"], "DARK RANSOMWARE DETECTOR")
        self.assertEqual(report["version"], "3.0.2")
        self.assertEqual(report["developer"], "DARK IBRAHIM")

    def test_cli_high_risk_exit_code(self):
        sample = self.dir / "sample.txt"
        sample.write_text(
            "BIND_DEVICE_ADMIN lockNow( Cipher.getInstance AES/CBC "
            "your files have been encrypted pay bitcoin wallet",
            encoding="utf-8",
        )
        result = subprocess.run(
            [sys.executable, str(PROJECT_DIR / "main.py"), str(sample)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Risk score", result.stdout)

    def test_menu_exits_cleanly(self):
        result = subprocess.run(
            [sys.executable, str(PROJECT_DIR / "main.py")],
            input="00\n", capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("R A N S O M W A R E", result.stdout)
        self.assertIn("Developer : DARK IBRAHIM", result.stdout)
        self.assertIn("Version   : v3.0.2", result.stdout)
        self.assertIn("Scan an APK file", result.stdout)


if __name__ == "__main__":
    unittest.main()
