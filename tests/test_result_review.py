import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from attachment_lens.demo import demo_report, demo_bytes
from attachment_lens.reports import all_items, course_result, review_advice, review_order, technical_json


class ReviewOrderTests(unittest.TestCase):
    def test_demo_order_and_overlapping_evidence(self):
        report = demo_report()
        items = all_items(report)
        self.assertEqual(review_order(report), [1, 2, 0])
        self.assertEqual([course_result(i)["score"] for i in items], [50, 0, 90])
        self.assertEqual(items[1]["pe_header_offset"], 0x80)
        reason = json.loads(technical_json(report))["members"][1]["review"]["reason"]
        for offset in ("0xC", "0x23"):
            self.assertIn(offset, reason)

    def test_unread_member_and_cloud_result(self):
        report = demo_report()
        report["members"].append({"type": "未检查", "limits": ["加密条目"], "findings": []})
        self.assertEqual(review_order(report), [1, 3, 2, 0])
        report["members"][1]["virustotal"] = {"stats": {"malicious": 1}}
        self.assertEqual(review_order(report), [2, 1, 3, 0])
        nested = {**report["file"], "limits": ["嵌套 ZIP，未进一步展开。"]}
        self.assertEqual(review_advice(nested)[1], "补充检查")


@unittest.skipUnless(os.name == "nt", "Windows desktop interaction")
class ReviewWindowTests(unittest.TestCase):
    def test_keyboard_scan_selection_scope_retry_and_export(self):
        import tkinter as tk
        from attachment_lens.gui import ProfessionalScannerUI

        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "test.zip"
            sample.write_bytes(demo_bytes())
            output = Path(tmp) / "report.json"
            app = ProfessionalScannerUI()
            def close_test_window():
                for callback in app.tk.call("after", "info"):
                    app.tk.call("after", "cancel", callback)
                app.destroy()
            self.addCleanup(close_test_window)
            app.geometry("900x560+20000+0")
            app.update()
            app.focus_force()

            def settle():
                deadline = time.monotonic() + 12
                while app.busy and time.monotonic() < deadline:
                    app.update()
                    time.sleep(.01)
                self.assertFalse(app.busy)
                # CTkTabview completes a deferred visibility update after 100 ms.
                time.sleep(.14)
                app.update()

            def key(event):
                app.focus_get().event_generate(event)
                app.update()

            def click_text(parent, label):
                for child in parent.winfo_children():
                    if isinstance(child, tk.Button) and child.cget("text") == label:
                        child.invoke()
                        return True
                    if click_text(child, label):
                        return True
                return False

            with patch("attachment_lens.gui.filedialog.askopenfilename", return_value=str(sample)):
                key("<Control-o>")
            settle()
            self.assertEqual(app.results.index, 1)
            self.assertTrue(app.results.body.winfo_viewable())
            self.assertIn("0x80", app.results.body.get("1.0", "end"))
            key("<F6>")
            key("<Down>")
            self.assertEqual(app.results.index, 2)
            self.assertEqual(app.btn_quarantine.cget("text"), "隔离整个 ZIP")

            app.service_keys.update(VirusTotal="test", DeepSeek="test")
            member_hash = app.report["members"][1]["sha256"]
            with patch("attachment_lens.gui.inspect_file", side_effect=AssertionError("unexpected rescan")), \
                 patch("attachment_lens.gui.messagebox.askyesno", return_value=True) as confirm, \
                 patch("attachment_lens.gui.vt_lookup", return_value={"status": "连接超时"}) as vt:
                app.btn_vt.invoke()
                settle()
                self.assertIn("说明.txt", confirm.call_args.args[1])
                vt.assert_called_once_with(member_hash, "test")
                self.assertNotIn("virustotal", app.report["file"])
                self.assertIn("重试", app.btn_vt.cget("text"))
                app.btn_vt.invoke()
                settle()
                self.assertEqual(vt.call_count, 2)
                self.assertEqual(app.results.index, 2)

                with patch("attachment_lens.gui.ai_explain", side_effect=[
                    {"status": "连接超时"}, {"status": "成功", "explanation": "演示说明"}
                ]):
                    for attempt in range(2):
                        app.btn_ai.invoke()
                        self.assertTrue(click_text(app.form, "发送以上摘要并解读"))
                        settle()
                        if attempt == 0:
                            self.assertIn("重试", app.btn_ai.cget("text"))
                    self.assertEqual(app.results.index, 2)
                    self.assertIn("演示说明", app.results.body.get("1.0", "end"))

                with patch("attachment_lens.gui.quarantine", return_value=Path(tmp)/"receipt") as isolate, \
                     patch("attachment_lens.gui.messagebox.showinfo"):
                    app.btn_quarantine.invoke()
                    isolate.assert_called_once_with(sample, app.report["file"]["sha256"])

            app.focus_force()
            key("<Control-s>")
            self.assertTrue(app.form.winfo_viewable())
            with patch("attachment_lens.gui.filedialog.asksaveasfilename", return_value=str(output)):
                for label in ("简短答复 TXT", "完整证据 TXT"):
                    self.assertEqual(app.focus_get().cget("text"), label)
                    key("<Tab>")
                self.assertEqual(app.focus_get().cget("text"), "结构化 JSON")
                key("<Return>")
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["members"][1]["sha256"], member_hash)
