import tempfile
import unittest
from pathlib import Path

from attachment_lens.analysis import inspect_file
from attachment_lens.reports import course_result, overview, technical_json


class WorkbenchTests(unittest.TestCase):
    def scan(self, data, name="example.txt"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / name
            path.write_bytes(data)
            events = []
            report = inspect_file(path, progress=lambda f, s: events.append((f, s)))
            self.assertEqual([f for f, _ in events], sorted(f for f, _ in events))
            return report

    def test_coursework_control_and_both_missing_categories(self):
        for content, group in [(b"zombie", "Botnet"), (b"del ", "Virus")]:
            with self.subTest(group=group):
                report = self.scan(content)
                result = course_result(report["file"])
                self.assertEqual(result["components"], {"启发式": 40})
                self.assertIn(group, overview(report))
        self.assertEqual(course_result(self.scan(b"ordinary notes")["file"])["score"], 0)

    def test_all_hits_and_position_past_two_mib(self):
        offset = 2 * 1024 * 1024 + 5
        report = self.scan(b"." * offset + b"encrypt and decrypt")
        signals = report["file"]["signals"]
        self.assertEqual(len(signals["keywords"]), 2)
        self.assertEqual(signals["keywords"][0]["offset"], offset)
        self.assertEqual(signals["yara"][0]["first_offsets"][0]["offset"], offset)
        self.assertEqual(course_result(report["file"])["score"], 90)
        self.assertIn("course_result", technical_json(report))
