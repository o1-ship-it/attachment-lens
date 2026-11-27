"""Desktop workbench adapted from the course project's ProfessionalScannerUI."""
import json
import os
import queue
import threading
import time
from copy import deepcopy
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
import tkinter as tk
from tkinter.scrolledtext import ScrolledText

import customtkinter as ctk

from . import __version__
from .analysis import inspect_file
from .demo import demo_report
from .quarantine import quarantine, restore
from .reports import all_items, course_result, detail, overview, summary, technical_json
from .review import refresh_notes, save_note
from .services import ai_explain, ai_input, update_scope, vt_lookup


class ProfessionalScannerUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title(f"SEC-ANALYSIS · 恶意代码深度分析平台 | Attachment Lens {__version__}")
        self.geometry("1050x780")
        self.minsize(860, 660)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.report = None
        self.path = None
        self.receipt = None
        self.events = queue.Queue()
        self.service_keys = {"VirusTotal": os.getenv("VT_API_KEY", ""), "DeepSeek": os.getenv("DEEPSEEK_API_KEY", "")}
        self.busy = False
        # ---- 侧边栏 ----
        self.sidebar = ctk.CTkFrame(self, width=200, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")

        self.logo_label = ctk.CTkLabel(self.sidebar, text="SEC-ANALYSIS",
                                       font=ctk.CTkFont(size=20, weight="bold"))
        self.logo_label.pack(pady=20)

        self.status_indicator = ctk.CTkLabel(self.sidebar, text="系统就绪", text_color="#00FF00")
        self.status_indicator.pack(pady=5)

        self.btn_scan = ctk.CTkButton(self.sidebar, text="开始扫描", command=self.choose)
        self.btn_scan.pack(pady=5, padx=20)
        self.mode = ctk.CTkOptionMenu(self.sidebar, values=["本地扫描", "本地 + 云端联合分析"])
        self.mode.pack(pady=5, padx=20)
        self.btn_demo = ctk.CTkButton(self.sidebar, text="打开无害演示", command=self.demonstrate)
        self.btn_demo.pack(pady=5, padx=20)

        self.btn_add_trust = ctk.CTkButton(self.sidebar, text="文件信任记录",
                                           command=lambda: self.note("file"),
                                           state="disabled", fg_color="#555555")
        self.btn_add_trust.pack(pady=5, padx=20)

        self.btn_quarantine = ctk.CTkButton(self.sidebar, text="⚠ 隔离文件",
                                            command=self.isolate,
                                            state="disabled", fg_color="#555555")
        self.btn_quarantine.pack(pady=5, padx=20)
        self.btn_restore = ctk.CTkButton(self.sidebar, text="恢复隔离文件", command=self.recover)
        self.btn_restore.pack(pady=5, padx=20)

        self.btn_export = ctk.CTkButton(self.sidebar, text="导出完整报告",
                                        command=lambda: self.save("detail"),
                                        state="disabled", fg_color="#555555")
        self.btn_export.pack(pady=5, padx=20)

        self.btn_settings_vt = ctk.CTkButton(self.sidebar, text="设置 VirusTotal 密钥",
                                             command=lambda: self.set_key("VirusTotal"))
        self.btn_settings_vt.pack(pady=5, padx=20)

        self.btn_settings_ai = ctk.CTkButton(self.sidebar, text="设置 DeepSeek 密钥",
                                             command=lambda: self.set_key("DeepSeek"))
        self.btn_settings_ai.pack(pady=5, padx=20)

        self.btn_reload_signers = ctk.CTkButton(self.sidebar, text="发布者信任记录",
                                                command=lambda: self.note("publisher"))
        self.btn_reload_signers.pack(pady=5, padx=20)

        self.btn_exit = ctk.CTkButton(self.sidebar, text="退出系统", fg_color="transparent",
                                      border_width=1, command=self.destroy)
        self.btn_exit.pack(side="bottom", pady=10)

        # ---- 右侧主界面 ----
        self.main_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.main_frame.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")

        self.card = ctk.CTkFrame(self.main_frame, height=120)
        self.card.pack(fill="x", pady=(0, 10))

        self.result_title = ctk.CTkLabel(self.card, text="选择本地文件开始分析",
                                         font=ctk.CTkFont(size=18))
        self.result_title.pack(pady=10)

        self.progress_bar = ctk.CTkProgressBar(self.card, progress_color="#2B5B84")
        self.progress_bar.pack(fill="x", padx=100)
        self.progress_bar.set(0)

        self.tabs = ctk.CTkTabview(self.main_frame)
        self.tabs.pack(fill="both", expand=True)
        for name in ("扫描日志", "技术证据", "报送答复"):
            self.tabs.add(name)
        self.views = []
        for name in ("报送答复", "技术证据"):
            box = ctk.CTkTextbox(self.tabs.tab(name), font=("Microsoft YaHei UI", 13), wrap="word")
            box.pack(fill="both", expand=True)
            box.configure(state="disabled")
            self.views.append(box)
        self.console = ctk.CTkTextbox(self.tabs.tab("扫描日志"), font=("Consolas", 13),
                                      text_color="#00FF00", fg_color="#000000")
        self.console.pack(fill="both", expand=True)
        self.print_ascii_title()
        footer = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        footer.pack(fill="x", pady=(8, 0))
        self.actions = []
        for caption, callback in (("查询 VT", self.vt), ("AI 解读", self.ai),
                                  ("复制答复", self.copy), ("答复 TXT", lambda: self.save("txt")),
                                  ("证据 JSON", lambda: self.save("json"))):
            button = ctk.CTkButton(footer, text=caption, width=90, command=callback)
            button.pack(side="left", padx=(0, 6))
            self.actions.append(button)
        self.controls()
        self.after(60, self.poll)

    def print_ascii_title(self):
        title = r"""
   ███████╗  ██████╗  █████╗ ███╗   ██╗
  ██╔════╝ ██╔════╝ ██╔══██╗████╗  ██║
  ███████╗ ██║      ███████║██╔██╗ ██║
  ╚════██║ ██║      ██╔══██║██║╚██╗██║
  ███████║ ╚██████╗ ██║  ██║██║ ╚████║
  ╚══════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝
    Malware Analysis Platform
"""
        self.console.insert("end", title + "\n")
        self.log("系统初始化完成，等待操作...")

    def log(self, message):
        self.console.insert("end", f"[{time.strftime('%H:%M:%S')}] {message}\n")
        self.console.see("end")

    def set_progress_color(self, color):
        self.progress_bar.configure(progress_color=color)

    def controls(self):
        ready = self.report is not None and not self.busy
        for button in [self.btn_scan, self.btn_demo, self.mode, self.btn_restore,
                       self.btn_settings_vt, self.btn_settings_ai]:
            button.configure(state="disabled" if self.busy else "normal")
        for button in [*self.actions, self.btn_add_trust, self.btn_export, self.btn_reload_signers]:
            button.configure(state="normal" if ready else "disabled")
        self.btn_quarantine.configure(state="normal" if ready and self.path else "disabled")

    def set_key(self, provider):
        key = simpledialog.askstring("设置 " + provider, "输入本次会话的 API Key，留空可清除。",
                                     show="*", parent=self)
        if key is not None:
            self.service_keys[provider] = key.strip()
            self.log(provider + (" 密钥已设置" if key.strip() else " 密钥已清除"))

    def choose(self):
        path = filedialog.askopenfilename(title="选择要分析的文件", parent=self)
        if not path:
            return
        cloud = self.mode.get() == "本地 + 云端联合分析"
        vt_key = self.service_keys["VirusTotal"] if cloud else ""
        ai_key = self.service_keys["DeepSeek"] if cloud else ""
        if cloud:
            if not (vt_key or ai_key):
                messagebox.showinfo("联合分析", "请先设置至少一个服务的密钥，或选择本地扫描。")
                return
            disclosure = []
            if vt_key:
                disclosure.append("VirusTotal 将收到所选文件的 SHA-256。")
            if ai_key:
                disclosure.append("DeepSeek 将收到类型、熵、命中规则、导入 API 与已有引擎统计。")
            if not messagebox.askyesno("运行联合分析", "\n".join(disclosure) + "\n继续此次扫描？"):
                return
        self.path = Path(path)

        def scan():
            def local_step(fraction, message):
                self.progress(fraction * (0.72 if cloud else 1), message)
            report = inspect_file(path, progress=local_step)
            if vt_key:
                self.progress(0.75, "正在按指纹查询 VirusTotal 与沙箱行为摘要")
                root = report["file"]
                root["virustotal"] = vt_lookup(root["sha256"], vt_key)
                self.progress(0.85, "VirusTotal · " + root["virustotal"]["status"])
            if ai_key:
                self.progress(0.90, "正在请求 DeepSeek 研判")
                report["ai"] = ai_explain(report, ai_key, os.getenv("DEEPSEEK_MODEL", "deepseek-flash"))
            return update_scope(report)
        self.run(scan)

    def demonstrate(self):
        self.path = None
        self.run(lambda: demo_report(progress=self.progress), label="读取无害演示")

    def progress(self, fraction, message):
        self.events.put(("progress", fraction, message))

    def run(self, task, keep=False, label="开始文件扫描"):
        if self.busy:
            return
        self.busy = True
        if not keep:
            self.report = None
            self.console.delete("1.0", "end")
            self.print_ascii_title()
            for box in self.views:
                self.show(box, "")
        self.controls()
        self.tabs.set("扫描日志")
        self.result_title.configure(text=label, text_color="#EBCB8B")
        self.status_indicator.configure(text="处理中", text_color="#EBCB8B")
        self.progress_bar.set(0)
        self.set_progress_color("#4C9DCC")
        self.log(label)

        def worker():
            try:
                self.events.put(("result", task(), None))
            except Exception as exc:
                self.events.put(("result", None, str(exc)))
        threading.Thread(target=worker).start()

    @staticmethod
    def show(box, text):
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", text)
        box.configure(state="disabled")

    def poll(self):
        while not self.events.empty():
            event, value, message = self.events.get_nowait()
            if event == "progress":
                self.progress_bar.set(value)
                self.log(message)
            else:
                self.busy = False
                if message:
                    self.log("操作未完成 · " + message)
                    self.result_title.configure(text="操作未完成", text_color="#E68175")
                    self.status_indicator.configure(text="操作未完成", text_color="#E68175")
                else:
                    self.present(value)
                self.controls()
        self.after(60, self.poll)

    def present(self, report):
        self.report = report
        self.show(self.views[0], summary(report))
        self.show(self.views[1], detail(report))
        scores = [course_result(i) for i in all_items(report) if "sha256" in i]
        peak = max(scores, key=lambda result: result["score"])
        color = "#E68175" if peak["score"] >= 71 else "#EBCB8B" if peak["score"] else "#88C0D0"
        label = f'{peak["level"]} · 特征分 {peak["score"]}'
        if report["members"]:
            label += f'　|　包内 {len(report["members"])} 个文件'
        self.result_title.configure(text=label, text_color=color)
        self.status_indicator.configure(text="分析完成", text_color=color)
        self.progress_bar.set(1)
        self.set_progress_color(color)
        self.log(overview(report))
        self.log(report["scope"])
        if "ai" in report:
            self.log("AI 研判 · " + report["ai"].get("explanation", report["ai"]["status"]))


    def item_index(self):
        items = [self.report["file"], *self.report["members"]]
        if len(items) == 1:
            return 0
        picker = tk.Toplevel(self)
        picker.title("选择要处理的文件")
        picker.transient(self)
        picker.grab_set()
        choices = ["输入文件　" + items[0]["name"]] + [
            f'包内 #{item["entry"]}　{item["name"]}' for item in items[1:]]
        combo = ttk.Combobox(picker, values=choices, state="readonly", width=65)
        combo.current(0)
        combo.pack(padx=12, pady=12)
        selected = None

        def select():
            nonlocal selected
            selected = combo.current()
            picker.destroy()

        ttk.Button(picker, text="确定", command=select).pack(pady=(0, 12))
        self.wait_window(picker)
        return selected

    def vt(self):
        index = self.item_index()
        if index is None:
            return
        report = deepcopy(self.report)
        item = [report["file"], *report["members"]][index]
        if not item.get("sha256"):
            messagebox.showinfo("未取得指纹", "该条目未能读取。")
            return
        if not messagebox.askyesno("VirusTotal 查询", "仅发送此项 SHA-256，查询已有检测和沙箱记录。\n" + item["sha256"]):
            return
        key = self.service_keys["VirusTotal"] or simpledialog.askstring("VirusTotal", "API Key（仅本次使用）", show="*")
        if key:
            def lookup():
                item["virustotal"] = vt_lookup(item["sha256"], key)
                return update_scope(report)
            self.run(lookup, keep=True, label="查询 VirusTotal")

    def ai(self):
        report = deepcopy(self.report)
        preview = tk.Toplevel(self)
        preview.title("查看将发送给 DeepSeek 的摘要")
        preview.transient(self)
        preview.grab_set()
        box = ScrolledText(preview, width=65, height=17, wrap="word")
        box.pack(fill="both", expand=True)
        self.show(box, json.dumps(ai_input(report), ensure_ascii=False, indent=2))

        def send():
            preview.destroy()
            key = self.service_keys["DeepSeek"] or simpledialog.askstring("DeepSeek", "API Key（仅本次使用）", show="*")
            if key:
                def explain():
                    report["ai"] = ai_explain(report, key, os.getenv("DEEPSEEK_MODEL", "deepseek-flash"))
                    return update_scope(report)
                self.run(explain, keep=True, label="DeepSeek 辅助分析")
        ttk.Button(preview, text="发送以上摘要并解读", command=send).pack(pady=6)

    def note(self, kind):
        index = self.item_index()
        if index is None:
            return
        item = [self.report["file"], *self.report["members"]][index]
        fp = item.get("sha256") if kind == "file" else item.get("publisher", {}).get("cert_sha256")
        if not fp:
            messagebox.showinfo("无法添加记录", "需要可读取的文件指纹或已验证的签名证书。")
            return
        note = simpledialog.askstring("本机复核记录", "输入备注，清空可移除。记录只适用于此指纹。\n" + fp,
                                      initialvalue=item.get("review_notes", {}).get(kind, ""))
        if note is not None:
            def write():
                save_note(kind, fp, note)
                return refresh_notes(deepcopy(self.report))
            self.run(write, keep=True)

    def isolate(self):
        if not messagebox.askyesno("确认隔离", "移动此文件到同目录下独立的隔离文件夹？\n" + str(self.path)):
            return
        try:
            self.receipt = quarantine(self.path, self.report["file"]["sha256"])
            self.path = None
            self.controls()
            messagebox.showinfo("已隔离", "恢复时请选择此记录：\n" + str(self.receipt))
        except (OSError, ValueError) as exc:
            messagebox.showerror("隔离未完成", str(exc))

    def recover(self):
        path = filedialog.askopenfilename(title="选择隔离记录 restore.json",
                                          initialdir=self.receipt.parent if self.receipt else None,
                                          filetypes=[("隔离记录", "restore.json")])
        if path and messagebox.askyesno("确认恢复", "将隔离文件移回原目录，保留原文件名？"):
            try:
                target = restore(path)
                messagebox.showinfo("已恢复", str(target))
            except (OSError, ValueError) as exc:
                messagebox.showerror("恢复未完成", str(exc))


    def copy(self):
        self.clipboard_clear()
        self.clipboard_append(summary(self.report))
        self.log("答复已复制")

    def save(self, kind):
        extension = "json" if kind == "json" else "txt"
        dest = filedialog.asksaveasfilename(defaultextension="." + extension,
                                            initialfile=f"attachment-{kind}.{extension}",
                                            filetypes=[(extension.upper(), "*." + extension)])
        if dest:
            try:
                text = {"json": technical_json, "detail": detail, "txt": summary}[kind](self.report)
                Path(dest).write_text(text, encoding="utf-8")
                self.log("报告已导出")
            except OSError as exc:
                messagebox.showerror("导出失败", str(exc))


def launch():
    ctk.set_appearance_mode("dark")
    app = ProfessionalScannerUI()
    app.mainloop()
