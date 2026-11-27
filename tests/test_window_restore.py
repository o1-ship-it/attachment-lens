import ctypes
import os
import time
import unittest
from ctypes import wintypes
from unittest.mock import patch


@unittest.skipUnless(os.name == "nt", "Windows window-manager regression")
class WindowsRestoreTests(unittest.TestCase):
    def test_restore_during_input_and_scan(self):
        import customtkinter as ctk
        from attachment_lens.gui import ProfessionalScannerUI

        app = ProfessionalScannerUI()
        self.addCleanup(app.destroy)
        app.geometry("1000x700+20000+0")
        app.update()
        user = ctypes.windll.user32
        user.GetParent.argtypes = [wintypes.HWND]
        user.GetParent.restype = wintypes.HWND
        user.ShowWindowAsync.argtypes = [wintypes.HWND, ctypes.c_int]
        user.IsIconic.argtypes = [wintypes.HWND]
        hwnd = user.GetParent(app.winfo_id())

        def until(condition):
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                app.update()
                if condition():
                    return
                time.sleep(.02)
            self.fail("Window or background work did not reach expected state")

        def minimize():
            user.ShowWindowAsync(hwnd, 6)
            until(lambda: user.IsIconic(hwnd) and not app.winfo_viewable())

        def restore():
            user.ShowWindowAsync(hwnd, 9)
            until(lambda: not user.IsIconic(hwnd) and app.winfo_viewable())

        def descendants(widget):
            for child in widget.winfo_children():
                yield child
                yield from descendants(child)

        def button(label):
            return next(w for w in descendants(app.form)
                        if isinstance(w, ctk.CTkButton) and w.cget("text") == label)

        app.set_key("DeepSeek")
        entry = next(w for w in app.form.winfo_children() if isinstance(w, ctk.CTkEntry))
        entry.insert(0, "test-only")
        for _ in range(2):
            minimize()
            restore()
            self.assertTrue(entry.winfo_viewable())
            self.assertIsNone(app.grab_current())
            self.assertEqual(entry.get(), "test-only")
        button("保存").invoke()
        self.assertEqual(app.service_keys["DeepSeek"], "test-only")
        self.assertIsNone(app.form)

        app.demonstrate()
        minimize()
        until(lambda: app.report is not None and not app.busy)
        restore()
        app.ai()
        minimize()
        restore()
        self.assertTrue(button("取消").winfo_viewable())
        button("取消").invoke()

        app.note("file")
        minimize()
        restore()
        button("确定").invoke()
        button("取消").invoke()
        self.assertIsNone(app.form)
        self.assertEqual(app.btn_scan.cget("state"), "normal")

        app.service_keys["DeepSeek"] = ""
        with patch("attachment_lens.gui.ai_explain") as explain:
            explain.return_value = {"status": "成功", "explanation": "测试说明"}
            app.ai()
            button("发送以上摘要并解读").invoke()
            minimize()
            restore()
            entry = next(w for w in app.form.winfo_children() if isinstance(w, ctk.CTkEntry))
            entry.insert(0, "disposable-test")
            button("继续").invoke()
            until(lambda: not app.busy)
            self.assertEqual(app.report["ai"]["explanation"], "测试说明")
            self.assertEqual(app.service_keys["DeepSeek"], "")
