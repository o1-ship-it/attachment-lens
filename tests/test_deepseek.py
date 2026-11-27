import unittest

from attachment_lens.services import ai_explain


class DeepSeekResponseTests(unittest.TestCase):
    def explain(self, content, reason, reasoning=None):
        def fetch(url, headers, body):
            self.assertEqual(body["thinking"], {"type": "disabled"})
            self.assertGreaterEqual(body["max_tokens"], 2048)
            choice = {"finish_reason": reason, "message": {
                "content": content, "reasoning_content": reasoning}}
            return {"status": "成功", "result": {"choices": [choice]}}

        report = {"file": {"type": "文件", "findings": [], "limits": []}, "members": []}
        return ai_explain(report, "test", "deepseek-flash", fetch)

    def test_reasoning_exhausted_budget(self):
        result = self.explain("", "length", "internal-only")
        self.assertIn("生成上限", result["status"])
        self.assertEqual(result["finish_reason"], "length")
        self.assertNotIn("internal-only", str(result))

    def test_empty_final_answer(self):
        for reason, reasoning, expected in [
                ("stop", "internal-only", "只返回了推理过程"),
                ("stop", None, "返回空正文"),
                ("content_filter", None, "内容过滤"),
                ("insufficient_system_resource", None, "资源不足")]:
            with self.subTest(reason=reason, expected=expected):
                result = self.explain(None, reason, reasoning)
                self.assertIn(expected, result["status"])
                self.assertNotIn("explanation", result)

    def test_partial_answer_is_labelled_in_display_text(self):
        result = self.explain("已读取文件结构", "length")
        self.assertIn("已读取文件结构", result["explanation"])
        self.assertIn("部分回答", result["explanation"])

    def test_normal_answer_reaches_report(self):
        result = self.explain("  核实附件来源。  ", "stop", "internal-only")
        self.assertEqual(result["status"], "成功")
        self.assertEqual(result["explanation"], "核实附件来源。")
