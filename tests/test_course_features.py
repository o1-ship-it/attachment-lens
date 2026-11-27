import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from attachment_lens.analysis import inspect_file
from attachment_lens.quarantine import quarantine, restore
from attachment_lens.reports import detail, priority, technical_json
from attachment_lens.review import refresh_notes, save_note
from attachment_lens.services import ai_explain, ai_input, update_scope, vt_lookup


class CourseFeatures(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.file = root / "private-name.txt"
        self.file.write_bytes(b"Notes about encrypt and decrypt.")
        self.digest = hashlib.sha256(self.file.read_bytes()).hexdigest()
        self.db = root / "review.sqlite3"
        self.env = patch("attachment_lens.review.database", return_value=self.db)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.report = inspect_file(self.file)

    def test_keywords_and_yara_are_attributed(self):
        signals = self.report["file"]["signals"]
        self.assertEqual(signals["keywords"][0]["offset"], 12)
        self.assertEqual(signals["yara"][0]["rule"], "CryptoTermsTogether")
        self.assertEqual(signals["yara"][0]["first_offsets"][0]["offset"], 12)
        self.assertGreater(signals["entropy_bits_per_byte"], 0)
        self.assertEqual(priority(self.report)["points"], 1)

    def test_review_notes_survive_restart_and_do_not_suppress_findings(self):
        save_note("file", self.digest, "资料已复核")
        second = inspect_file(self.file)
        self.assertEqual(second["file"]["review_notes"]["file"], "资料已复核")
        self.assertEqual(priority(second), priority(self.report))
        save_note("file", self.digest, "")
        self.assertNotIn("review_notes", refresh_notes(second)["file"])

    def test_publisher_requires_certificate_identity(self):
        save_note("publisher", self.digest, "内部发布者")
        self.assertNotIn("review_notes", refresh_notes(self.report)["file"])
        self.report["file"]["publisher"] = {"name": "Demo", "cert_sha256": self.digest}
        self.assertIn("publisher", refresh_notes(self.report)["file"]["review_notes"])

    def test_cloud_hash_only_and_partial_behaviour_access(self):
        calls = []
        def fake(url, headers):
            calls.append(url)
            if url.endswith("behaviour_summary"):
                return {"status": "权限不足"}
            return {"status": "成功", "result": {"data": {"attributes": {
                "last_analysis_stats": {"malicious": 2}, "last_analysis_date": 123}}}}
        self.report["file"]["virustotal"] = vt_lookup(self.digest, "test", fake)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(self.digest in url and self.file.name not in url for url in calls))
        self.assertEqual(self.report["file"]["virustotal"]["behaviour_status"], "权限不足")
        self.assertEqual(priority(self.report)["points"], 4)
        self.assertIn("VirusTotal", update_scope(self.report)["scope"])

    def test_cloud_unknown_is_not_zero_detections(self):
        for status in ["没有记录", "查询限流", "密钥无效"]:
            info = vt_lookup(self.digest, "test", lambda *args: {"status": status})
            self.assertNotIn("stats", info)
            self.assertEqual(info["status"], status)

    def test_cloud_behaviour_summary(self):
        def fake(url, headers):
            data = {"processes_created": ["sample"], "files_written": ["sample.tmp"]} if url.endswith("behaviour_summary") else {"attributes": {}}
            return {"status": "成功", "result": {"data": data}}
        self.assertEqual(vt_lookup(self.digest, "test", fake)["behaviour"]["files_written"], ["sample.tmp"])

    def test_ai_only_receives_preview_and_never_changes_priority(self):
        self.report["file"]["review_notes"] = {"file": "internal private note"}
        payload = ai_input(self.report)
        encoded = json.dumps(payload)
        for excluded in (self.file.name, self.digest, "internal private note", "Notes about"):
            self.assertNotIn(excluded, encoded)
        baseline = priority(self.report)
        def fake(url, headers, body):
            self.assertEqual(json.loads(body["messages"][1]["content"]), payload)
            return {"status": "成功", "result": {"choices": [{"message": {"content": "复核建议"}}]}}
        self.report["ai"] = ai_explain(self.report, "test", "model", fake)
        self.assertEqual(priority(self.report), baseline)
        self.assertIn("复核建议", detail(self.report))
        self.assertIn("DeepSeek", update_scope(self.report)["scope"])
        self.assertIn("review_priority", json.loads(technical_json(self.report)))

    def test_quarantine_restore_and_collision(self):
        receipt = quarantine(self.file, self.digest)
        self.assertFalse(self.file.exists())
        self.file.write_bytes(b"new")
        with self.assertRaises(FileExistsError):
            restore(receipt)
        self.assertEqual(self.file.read_bytes(), b"new")
        self.file.unlink()
        self.assertEqual(restore(receipt), self.file)
        self.assertEqual(hashlib.sha256(self.file.read_bytes()).hexdigest(), self.digest)

    def test_quarantine_hash_mismatch_and_tampering(self):
        with self.assertRaises(ValueError):
            quarantine(self.file, "0" * 64)
        receipt = quarantine(self.file, self.digest)
        payload = receipt.parent / "attachment.quarantined"
        payload.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            restore(receipt)
        self.assertTrue(payload.exists())
        self.assertFalse(self.file.exists())

    def test_restore_refuses_path_in_receipt(self):
        receipt = quarantine(self.file, self.digest)
        receipt.write_text(json.dumps({"name": "../other", "sha256": self.digest}), encoding="utf-8")
        with self.assertRaises(ValueError):
            restore(receipt)


if __name__ == "__main__":
    unittest.main()
