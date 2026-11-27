"""Desktop workbench adapted from the course project's ProfessionalScannerUI."""
import json
import os
import queue
import threading
import time
from copy import deepcopy
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import customtkinter as ctk

from . import __version__
from .analysis import inspect_file
from .demo import demo_report
from .quarantine import quarantine, restore
from .reports import all_items, detail, overview, summary, technical_json
from .result_view import ACCENT, BASE, MUTED, PANEL, TEXT, ResultView, ui_button
from .review import refresh_notes, save_note
from .services import ai_explain, ai_input, update_scope, vt_lookup


class WorkbenchTabs(ctk.CTkTabview):
    def _grid_forget_all_tabs(self, exclude_name=None):
        # CTk schedules this cleanup 100 ms after set(). A fast scan or a
        # keyboard shortcut can select another page before the callback runs.
        if exclude_name is None or exclude_name == self.get():
            super()._grid_forget_all_tabs(exclude_name)


class ProfessionalScannerUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title(f"SEC-ANALYSIS · 恶意代码深度分析平台 | Attachment Lens {__version__}")
        scaling = self._get_window_scaling()
        if os.name == "nt":
            self.tk.call("tk", "scaling", scaling * 96 / 72)
        width = min(1080, int(self.winfo_screenwidth() / scaling) - 24)
        height = min(740, int(self.winfo_screenheight() / scaling) - 72)
        self.geometry(f"{width}x{height}")
        self.minsize(min(690, width), min(410, height))
        self.configure(fg_color=BASE)

        self.report = None
        self.path = None
        self.receipt = None
        self.events = queue.Queue()
        self.service_keys = {"VirusTotal": os.getenv("VT_API_KEY", ""), "DeepSeek": os.getenv("DEEPSEEK_API_KEY", "")}
        self.busy = False
        self.form = None
        header = tk.Frame(self, bg=PANEL, padx=16, pady=8)
        header.pack(fill="x")
        tk.Label(header, text="SEC-ANALYSIS", bg=PANEL, fg=ACCENT,
                 font=("Consolas", 15, "bold")).pack(side="left")
        tk.Label(header, text=" / 文件分析工作台", bg=PANEL, fg=TEXT,
                 font=("Microsoft YaHei UI", 10)).pack(side="left")
        self.status_indicator = ctk.CTkLabel(header, text="就绪", text_color=ACCENT, fg_color=PANEL)
        self.status_indicator.pack(side="right")

        self.main_frame = ctk.CTkFrame(self, fg_color=BASE)
        self.main_frame.pack(fill="both", expand=True, padx=12, pady=6)
        toolbar = tk.Frame(self.main_frame, bg=BASE)
        toolbar.pack(fill="x", pady=(2, 4))
        self.btn_scan = ui_button(toolbar, "开始扫描", self.choose, primary=True)
        self.btn_scan.pack(side="left", padx=(0, 4))
        self.btn_demo = ui_button(toolbar, "打开无害演示", self.demonstrate)
        self.btn_demo.pack(side="left", padx=(0, 8))
        self.mode = ttk.Combobox(toolbar, values=["本地扫描", "本地 + 云端联合分析"],
                                 state="readonly", width=18, style="Scan.TCombobox")
        self.mode.current(0)
        self.mode.pack(side="left")
        self.btn_export = ui_button(toolbar, "导出报告…", self.export_options)
        self.btn_export.pack(side="right")
        self.btn_settings = ui_button(toolbar, "工具与设置", self.settings)
        self.btn_settings.pack(side="right", padx=4)
        self.result_title = ctk.CTkLabel(self.main_frame, text="选择本地文件开始分析",
                                         text_color=TEXT, anchor="w", height=24)
        self.result_title.pack(fill="x")
        self.progress_bar = ctk.CTkProgressBar(self.main_frame, height=3, progress_color=ACCENT)
        self.progress_bar.pack(fill="x", pady=(1, 3))
        self.progress_bar.set(0)

        self.tabs = WorkbenchTabs(self.main_frame, fg_color=PANEL, corner_radius=6,
                                  anchor="nw", segmented_button_fg_color=BASE,
                                  segmented_button_unselected_color=BASE,
                                  segmented_button_selected_color="#285754")
        self.tabs.pack(fill="both", expand=True)
        for name in ("文件复核", "扫描日志", "报送答复"):
            self.tabs.add(name)
        self.tabs.set("扫描日志")
        self.console = ctk.CTkTextbox(self.tabs.tab("扫描日志"), font=("Consolas", 13),
                                      text_color="#aad3b8", fg_color=BASE)
        self.console.pack(fill="both", expand=True)
        self.print_ascii_title()
        reply = self.tabs.tab("报送答复")
        self.btn_copy = ui_button(reply, "复制答复", self.copy)
        self.btn_copy.pack(anchor="e")
        self.reply = ctk.CTkTextbox(reply, wrap="word", fg_color=BASE)
        self.reply.pack(fill="both", expand=True)
        self.reply.configure(state="disabled")

        page = self.tabs.tab("文件复核")
        tools = tk.Frame(page, bg=PANEL)
        tools.pack(side="bottom", fill="x", pady=(5, 0))
        self.btn_vt = ui_button(tools, "查询所选文件 VT", self.vt)
        self.btn_note = ui_button(tools, "复核备注", self.notes)
        self.btn_quarantine = ui_button(tools, "隔离输入文件", self.isolate)
        self.btn_ai = ui_button(tools, "解读整个报告", self.ai)
        for button in (self.btn_vt, self.btn_note, self.btn_quarantine):
            button.pack(side="left", padx=(0, 4))
        self.btn_ai.pack(side="right")
        self.results = ResultView(page, self.controls)
        self.results.pack(fill="both", expand=True)
        self.cloud_status = tk.Label(self.main_frame, anchor="w", justify="left", bg=BASE, fg=MUTED)
        self.cloud_status.pack(fill="x", pady=(2, 0))
        self.bind("<Control-o>", lambda event: self.btn_scan.invoke())
        self.bind("<Control-s>", lambda event: self.btn_export.invoke())
        self.bind("<F6>", lambda event: self.focus_files())
        for number, tab in enumerate(("文件复核", "扫描日志", "报送答复"), 1):
            self.bind(f"<Control-Key-{number}>", lambda event, tab=tab: self.tabs.set(tab) if not self.form else None)
        self.controls()
        self.bind("<Escape>", lambda event: self.close_form())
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
        available = not self.busy and self.form is None
        ready = self.report is not None and available
        for button in (self.btn_scan, self.btn_demo, self.btn_settings):
            button.configure(state="normal" if available else "disabled")
        self.mode.configure(state="readonly" if available else "disabled")
        for button in (self.btn_export, self.btn_ai, self.btn_copy):
            button.configure(state="normal" if ready else "disabled")
        item = all_items(self.report)[self.results.index] if ready and self.results.index is not None else {}
        for button in (self.btn_vt, self.btn_note):
            button.configure(state="normal" if item.get("sha256") else "disabled")
        self.btn_quarantine.configure(state="normal" if ready and self.path else "disabled")
        self.results.files.configure(selectmode="browse" if available else "none")
        if ready:
            vt = item.get("virustotal", {}).get("status", "未查询")
            ai = self.report.get("ai", {}).get("status", "未调用")
            self.btn_vt.configure(text="重试所选文件 VT" if vt not in ("成功", "未查询") else "查询所选文件 VT")
            self.btn_ai.configure(text="重试 AI 解读" if ai not in ("成功", "未调用") else "解读整个报告")
            self.cloud_status.configure(text=f"所选文件 · VT {vt}     /     整个报告 · AI {ai}")
        elif self.report is None:
            self.cloud_status.configure(text="")

    def focus_files(self):
        if self.report and not self.form:
            self.tabs.set("文件复核")
            self.results.files.focus_set()

    def settings(self):
        pane = self.open_form("服务设置 · 密钥仅在本次会话生效")
        for name in ("VirusTotal", "DeepSeek"):
            status = "已设置" if self.service_keys[name] else "未设置"
            ui_button(pane, f"{name} · {status}", lambda n=name: self.set_key(n)).pack(side="left", padx=4)
        def recover():
            self.close_form()
            self.recover()
        ui_button(pane, "恢复隔离文件…", recover).pack(side="left", padx=4)
        ui_button(pane, "关闭", self.close_form).pack(side="left", padx=4)

    def export_options(self):
        pane = self.open_form("导出整个报告")
        def export(kind):
            self.close_form()
            self.save(kind)
        for label, kind in (("简短答复 TXT", "txt"), ("完整证据 TXT", "detail"), ("结构化 JSON", "json")):
            ui_button(pane, label, lambda k=kind: export(k)).pack(side="left", padx=4)
        ui_button(pane, "取消", self.close_form).pack(side="left", padx=4)
        next(w for w in pane.winfo_children() if isinstance(w, tk.Button)).focus_set()

    def notes(self):
        idx = self.results.index
        item = all_items(self.report)[idx]
        pane = self.open_form("复核备注 · " + item["name"])
        ui_button(pane, "文件备注", lambda: self.edit_note("file", idx)).pack(side="left", padx=4)
        pub = ui_button(pane, "发布者备注", lambda: self.edit_note("publisher", idx))
        pub.pack(side="left", padx=4)
        if not item.get("publisher", {}).get("cert_sha256"):
            pub.configure(state="disabled")
        ui_button(pane, "取消", self.close_form).pack(side="left", padx=4)

    def open_form(self, title):
        self.close_form()
        self.form = ctk.CTkFrame(self.main_frame)
        self.form.pack(before=self.tabs, fill="x", pady=(0, 6))
        ctk.CTkLabel(self.form, text=title).pack(anchor="w", padx=12, pady=(6, 2))
        self.controls()
        return self.form

    def close_form(self):
        if self.form is not None:
            self.form.destroy()
            self.form = None
            self.controls()
            self.focus_set()

    def form_actions(self, label, submit):
        bar = ctk.CTkFrame(self.form, fg_color="transparent")
        bar.pack(fill="x", padx=12, pady=6)
        commit = ui_button(bar, label, submit, primary=True)
        commit.pack(side="left")
        ui_button(bar, "取消", self.close_form).pack(side="left", padx=8)
        commit.focus_set()

    def ask_text(self, title, label, accept, *, secret=False, initial=""):
        pane = self.open_form(title)
        entry = ctk.CTkEntry(pane, show="*" if secret else "")
        entry.pack(fill="x", padx=12)
        entry.insert(0, initial)

        def submit(event=None):
            value = entry.get()
            entry.delete(0, "end")
            self.close_form()
            accept(value)
            return "break"

        self.form_actions(label, submit)
        entry.bind("<Return>", submit)
        entry.focus_set()

    def set_key(self, provider):
        def save(value):
            self.service_keys[provider] = value.strip()
            self.log(provider + (" 密钥已设置" if value.strip() else " 密钥已清除"))
        self.ask_text(provider + " API Key（本次会话有效，留空可清除）", "保存", save, secret=True)

    def with_key(self, provider, action):
        key = self.service_keys[provider]
        if key:
            action(key)
        else:
            self.ask_text(provider + " API Key（仅本次使用）", "继续",
                          lambda value: action(value.strip()) if value.strip() else None, secret=True)

    def choose(self):
        path = filedialog.askopenfilename(title="选择要分析的文件", parent=self)
        if not path:
            return
        cloud = self.mode.get() == "本地 + 云端联合分析"
        vt_key = self.service_keys["VirusTotal"] if cloud else ""
        ai_key = self.service_keys["DeepSeek"] if cloud else ""
        if cloud:
            if not (vt_key or ai_key):
                messagebox.showinfo("联合分析", "请先设置至少一个服务的密钥，或选择本地扫描。", parent=self)
                return
            disclosure = []
            if vt_key:
                disclosure.append("VirusTotal 将收到所选文件的 SHA-256。")
            if ai_key:
                disclosure.append("DeepSeek 将收到类型、熵、命中规则、导入 API 与已有引擎统计。")
            if not messagebox.askyesno("运行联合分析", "\n".join(disclosure) + "\n继续此次扫描？", parent=self):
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
            self.results.clear()
            self.show(self.reply, "")
        self.controls()
        if not keep:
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
        threading.Thread(target=worker, daemon=True).start()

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
        preferred = self.results.index
        service_updated = self.report is not None and preferred is not None and (
            report.get("ai") != self.report.get("ai") or
            all_items(report)[preferred].get("virustotal") != all_items(self.report)[preferred].get("virustotal")
        )
        self.report = report
        self.show(self.reply, summary(report))
        self.results.load(report, preferred)
        self.tabs.set("文件复核")
        self.result_title.configure(text=report["file"]["name"], text_color=TEXT)
        self.status_indicator.configure(text="分析完成", text_color=ACCENT)
        self.progress_bar.set(1)
        self.set_progress_color(ACCENT)
        self.btn_quarantine.configure(text="隔离整个 ZIP" if report["file"]["type"] == "ZIP 容器" else "隔离输入文件")
        if service_updated:
            self.results.switch("服务记录")
        self.log(overview(report))
        self.log(report["scope"])
        if "ai" in report:
            self.log("AI 研判 · " + report["ai"].get("explanation", report["ai"]["status"]))


    def vt(self):
        self.lookup_item(self.results.index)

    def lookup_item(self, index):
        report = deepcopy(self.report)
        item = [report["file"], *report["members"]][index]
        if not item.get("sha256"):
            messagebox.showinfo("未取得指纹", "该条目未能读取。", parent=self)
            return
        if not messagebox.askyesno("VirusTotal 查询", f'{item["name"]}\n仅发送此项 SHA-256，查询已有检测和沙箱记录。\n{item["sha256"]}', parent=self):
            return
        def start(key):
            def lookup():
                item["virustotal"] = vt_lookup(item["sha256"], key)
                return update_scope(report)
            self.run(lookup, keep=True, label="查询 VirusTotal")
        self.with_key("VirusTotal", start)

    def ai(self):
        report = deepcopy(self.report)
        preview = self.open_form("将发送给 DeepSeek 的摘要")
        box = ctk.CTkTextbox(preview, height=140, wrap="word")
        box.pack(fill="x", padx=12)
        self.show(box, json.dumps(ai_input(report), ensure_ascii=False, indent=2))

        def start(key):
            def explain():
                report["ai"] = ai_explain(report, key, os.getenv("DEEPSEEK_MODEL", "deepseek-flash"))
                return update_scope(report)
            self.run(explain, keep=True, label="DeepSeek 辅助分析")

        def send():
            self.close_form()
            self.with_key("DeepSeek", start)
        self.form_actions("发送以上摘要并解读", send)

    def note(self, kind):
        self.edit_note(kind, self.results.index)

    def edit_note(self, kind, index):
        item = [self.report["file"], *self.report["members"]][index]
        fp = item.get("sha256") if kind == "file" else item.get("publisher", {}).get("cert_sha256")
        if not fp:
            messagebox.showinfo("无法添加记录", "需要可读取的文件指纹或已验证的签名证书。", parent=self)
            return
        def save(note):
            def write():
                save_note(kind, fp, note)
                return refresh_notes(deepcopy(self.report))
            self.run(write, keep=True, label="保存复核备注")
        self.ask_text("复核备注，清空可移除 · " + fp, "保存", save,
                      initial=item.get("review_notes", {}).get(kind, ""))

    def isolate(self):
        if not messagebox.askyesno("确认隔离", self.btn_quarantine.cget("text") + "，移动到同目录下的隔离文件夹？\n" + str(self.path), parent=self):
            return
        try:
            self.receipt = quarantine(self.path, self.report["file"]["sha256"])
            self.path = None
            self.controls()
            messagebox.showinfo("已隔离", "恢复时请选择此记录：\n" + str(self.receipt), parent=self)
        except (OSError, ValueError) as exc:
            messagebox.showerror("隔离未完成", str(exc), parent=self)

    def recover(self):
        path = filedialog.askopenfilename(parent=self, title="选择隔离记录 restore.json",
                                          initialdir=self.receipt.parent if self.receipt else None,
                                          filetypes=[("隔离记录", "restore.json")])
        if path and messagebox.askyesno("确认恢复", "将隔离文件移回原目录，保留原文件名？", parent=self):
            try:
                target = restore(path)
                messagebox.showinfo("已恢复", str(target), parent=self)
            except (OSError, ValueError) as exc:
                messagebox.showerror("恢复未完成", str(exc), parent=self)


    def copy(self):
        self.clipboard_clear()
        self.clipboard_append(summary(self.report))
        self.log("答复已复制")

    def save(self, kind):
        extension = "json" if kind == "json" else "txt"
        dest = filedialog.asksaveasfilename(parent=self, defaultextension="." + extension,
                                            initialfile=f"attachment-{kind}.{extension}",
                                            filetypes=[(extension.upper(), "*." + extension)])
        if dest:
            try:
                text = {"json": technical_json, "detail": detail, "txt": summary}[kind](self.report)
                Path(dest).write_text(text, encoding="utf-8")
                self.log("报告已导出")
            except OSError as exc:
                messagebox.showerror("导出失败", str(exc), parent=self)


def launch():
    ctk.set_appearance_mode("dark")
    app = ProfessionalScannerUI()
    app.mainloop()
