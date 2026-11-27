import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

from attachment_lens import analysis
from attachment_lens.analysis import inspect_bytes, inspect_file
from attachment_lens.demo import header_fixture
from attachment_lens.reports import detail, summary, technical_json


def make_zip(pairs):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in pairs:
            archive.writestr(name, data)
    return stream.getvalue()


def unverified(data):
    return "未检出可验证的内嵌签名"


class TriageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def scan(self, name, data):
        path = self.folder / name
        path.write_bytes(data)
        return inspect_file(path, verify=unverified)

    def test_double_extension_has_traceable_offset(self):
        report = self.scan("会议.pdf.exe", header_fixture())
        finding = report["file"]["findings"][0]
        self.assertEqual(finding["rule"], "PE_NAME_MISMATCH")
        self.assertIn("0x80", finding["location"])
        self.assertIn("建议暂停", summary(report))

    def test_good_name_unsigned_and_static_only(self):
        item = inspect_bytes("tool.exe", header_fixture(), unverified)
        self.assertEqual(item["findings"], [])
        self.assertEqual(item["signature"], unverified(None))
        self.assertTrue(item["limits"])

    def test_arbitrary_mz_is_not_a_verified_pe(self):
        for content in (b"MZ", b"MZ" + bytes(200), header_fixture()[:150]):
            item = inspect_bytes("bad.exe", content, unverified)
            self.assertNotIn("signature", item)
            self.assertTrue(item["limits"])

    def test_document_keywords_do_not_become_family_labels(self):
        report = self.scan("notes.txt", b"encrypt decrypt malware analysis")
        self.assertFalse(report["file"]["findings"])
        self.assertIn("未分析", summary(report))

    def test_zip_nested_and_duplicate(self):
        nested = make_zip([("a.txt", b"data")])
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            report = self.scan("incoming.zip", make_zip([
                ("a.zip", nested), ("a.zip", nested), ("../mail.pdf.exe", header_fixture())]))
        first, second, third = report["members"]
        self.assertIn("嵌套", first["limits"][0])
        self.assertEqual(second["entry"], 2)
        self.assertEqual(second["findings"][0]["rule"], "ZIP_DUPLICATE_NAME")
        self.assertEqual({f["rule"] for f in third["findings"]},
                         {"PE_NAME_MISMATCH", "ZIP_EXTERNAL_PATH"})
        self.assertFalse((self.folder.parent / "mail.pdf.exe").exists())
        self.assertNotIn(str(self.folder), technical_json(report))

    def test_encrypted_member_is_explicit(self):
        data = bytearray(make_zip([("invoice.txt", b"example")]))
        for marker, flags_at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            data[data.index(marker) + flags_at] |= 1
        report = self.scan("private.zip", data)
        self.assertIn("加密", summary(report))
        self.assertNotIn("sha256", report["members"][0])

    def test_empty_and_corrupted_zip(self):
        self.assertEqual(self.scan("empty.zip", make_zip([]))["file"]["limits"], [])
        for data in (b"PK\x03\x04bad", b"not zip"):
            self.assertIn("无法完整展开", detail(self.scan("bad.zip", data)))

    def test_control_characters_are_escaped(self):
        item = inspect_bytes("abc\u202efile.exe", header_fixture(), unverified)
        self.assertIn(r"\u202e", item["name"])
        self.assertNotIn("\u202e", item["name"])
        self.assertEqual(item["findings"][0]["rule"], "NAME_CONTROL")

    def test_member_and_total_limits(self):
        with patch.object(analysis, "MAX_MEMBER", 4), patch.object(analysis, "MAX_EXPANDED", 5):
            report = self.scan("budget.zip", make_zip([("1", b"12345"), ("2", b"1234"), ("3", b"12")]))
        self.assertNotIn("sha256", report["members"][0])
        self.assertIn("sha256", report["members"][1])
        self.assertNotIn("sha256", report["members"][2])

    def test_entry_and_input_limits(self):
        with patch.object(analysis, "MAX_ENTRIES", 1):
            report = self.scan("many.zip", make_zip([("1", b""), ("2", b"")]))
        self.assertIn("上限", detail(report))
        with patch.object(analysis, "MAX_INPUT", 1), self.assertRaises(ValueError):
            self.scan("big.bin", b"12")

    def test_cli_outputs_utf8_json(self):
        proc = subprocess.run([sys.executable, "-m", "attachment_lens", "--demo", "--json"],
                              capture_output=True, check=True)
        self.assertEqual(json.loads(proc.stdout.decode("utf-8"))["members"][0]["type"], "Windows PE")

    @unittest.skipUnless(os.name == "nt", "Windows trust provider")
    def test_windows_trust_provider_on_fixture(self):
        status = analysis.embedded_signature(header_fixture())
        self.assertFalse(status.startswith("本机信任策略通过"))
        self.assertFalse(status.startswith("未检查"))


if __name__ == "__main__":
    unittest.main()
