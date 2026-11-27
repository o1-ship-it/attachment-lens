"""File selection and its evidence share a stable report item index."""
import tkinter as tk
from tkinter import ttk

from .reports import all_items, course_result, item_evidence, review_advice, review_order

BASE = "#14232e"
PANEL = "#1c303d"
TEXT = "#e9f0f3"
MUTED = "#b1c3cc"
ACCENT = "#82d6cb"
AMBER = "#f0bf85"


def ui_button(parent, label, command, *, primary=False):
    button = tk.Button(parent, text=label, command=command, takefocus=True, relief="flat",
                       font=("Microsoft YaHei UI", 10), padx=9, pady=3,
                       bg="#246b67" if primary else PANEL, fg=TEXT, activebackground="#335663",
                       activeforeground=TEXT, disabledforeground="#8699a0", highlightthickness=1,
                       highlightbackground=PANEL, highlightcolor=ACCENT)
    button.bind("<Return>", lambda _event: button.invoke())
    return button


class ResultView(tk.Frame):
    def __init__(self, parent, on_selection):
        super().__init__(parent, bg=BASE)
        self.report = None
        self.on_selection = on_selection
        self.index = None
        self.page = "原始证据"
        self.columnconfigure(0, weight=1, uniform="split")
        self.columnconfigure(1, weight=2, uniform="split")
        self.rowconfigure(0, weight=1)

        left = tk.Frame(self, bg=PANEL, padx=8, pady=8)
        left.grid(row=0, column=0, sticky="nsew")
        self.list_title = tk.Label(left, text="待检查文件", bg=PANEL, fg=MUTED, anchor="w")
        self.list_title.pack(fill="x", pady=(0, 6))
        self.files = ttk.Treeview(left, show="tree", selectmode="browse", height=3,
                                  style="Review.Treeview", takefocus=True)
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Vertical.TScrollbar", troughcolor=BASE, background="#36505c",
                        bordercolor=PANEL, arrowcolor=TEXT, lightcolor=PANEL, darkcolor=PANEL)
        style.configure("Scan.TCombobox", arrowcolor=TEXT, background=PANEL, padding=3)
        style.map("Scan.TCombobox", fieldbackground=[("readonly", PANEL)],
                  foreground=[("readonly", TEXT)], selectbackground=[("readonly", PANEL)],
                  selectforeground=[("readonly", TEXT)])
        style.configure("Review.Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=TEXT, borderwidth=0, rowheight=max(30, round(self.winfo_fpixels("22p"))),
                        font=("Microsoft YaHei UI", 10))
        style.map("Review.Treeview", background=[("selected", "#285754")],
                  foreground=[("selected", "#ffffff")])
        ybar = ttk.Scrollbar(left, orient="vertical", command=self.files.yview)
        self.files.configure(yscrollcommand=ybar.set)
        ybar.pack(side="right", fill="y")
        self.files.column("#0", minwidth=35, width=145, stretch=True)
        self.files.pack(fill="both", expand=True)
        self.files.bind("<<TreeviewSelect>>", self.selection_changed)

        right = tk.Frame(self, bg=BASE, padx=12, pady=6)
        right.grid(row=0, column=1, sticky="nsew")
        self.filename = tk.Label(right, text="", bg=BASE, fg=TEXT, anchor="w", justify="left",
                                 font=("Microsoft YaHei UI", 14, "bold"))
        self.filename.pack(fill="x")
        self.decision = tk.Label(right, text="", bg=BASE, fg=AMBER, anchor="w",
                                 font=("Microsoft YaHei UI", 11, "bold"))
        self.decision.pack(fill="x", pady=(4, 0))
        self.reason = tk.Label(right, text="", bg=BASE, fg=TEXT, anchor="w", justify="left")
        self.reason.pack(fill="x", pady=(2, 7))
        right.bind("<Configure>", self.resize_labels)
        selector = tk.Frame(right, bg=BASE)
        selector.pack(fill="x")
        self.choices = {}
        for page in ("原始证据", "课设计分", "服务记录"):
            button = ui_button(selector, page, lambda value=page: self.switch(value))
            button.pack(side="left", padx=(0, 3))
            self.choices[page] = button
        body = tk.Frame(right, bg=BASE)
        body.pack(fill="both", expand=True, pady=(6, 0))
        self.body = tk.Text(body, height=3, width=1, wrap="char", font=("Microsoft YaHei UI", 10),
                            padx=12, pady=8, spacing1=2, spacing3=2, bg=BASE, fg=TEXT,
                            relief="flat", takefocus=True,
                            highlightcolor=ACCENT, highlightbackground=PANEL, highlightthickness=1)
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.body.yview)
        self.body.configure(yscrollcommand=scroll.set, state="disabled")
        scroll.pack(side="right", fill="y")
        self.body.pack(fill="both", expand=True)
        self.body.tag_configure("field", foreground=MUTED)
        self.body.tag_configure("rule", foreground=AMBER)

    def resize_labels(self, event):
        width = max(90, event.width - 30)
        self.filename.configure(wraplength=width)
        self.reason.configure(wraplength=width)

    def load(self, report, preferred=None):
        self.report = report
        items = all_items(report)
        order = review_order(report)
        self.files.delete(*self.files.get_children())
        for index in order:
            item = items[index]
            prefix = "整个包 · " if index == 0 and report["members"] else ""
            self.files.insert("", "end", iid=str(index), text=prefix + item["name"])
        self.list_title.configure(text=f'检查对象　{len(items)}')
        self.index = preferred if preferred in order else order[0]
        self.files.selection_set(str(self.index))
        self.files.focus(str(self.index))
        self.files.see(str(self.index))
        self.render()

    def clear(self):
        self.report = None
        self.index = None
        self.page = "原始证据"
        self.files.delete(*self.files.get_children())
        self.list_title.configure(text="待检查文件")
        for widget in (self.filename, self.decision, self.reason):
            widget.configure(text="")
        self.body.configure(state="normal")
        self.body.delete("1.0", "end")
        self.body.configure(state="disabled")

    def selection_changed(self, _event=None):
        selected = self.files.selection()
        if selected and self.report:
            index = int(selected[0])
            if index != self.index:
                self.index = index
                self.render()
                self.on_selection()

    def switch(self, page):
        self.page = page
        if self.report is not None:
            self.render()

    def render(self):
        item = all_items(self.report)[self.index]
        tier, action, reason = review_advice(item)
        self.filename.configure(text=item["name"], height=1)
        self.decision.configure(text=action, fg=AMBER if tier <= 2 else ACCENT)
        self.reason.configure(text=reason)
        for page, button in self.choices.items():
            button.configure(bg="#285754" if page == self.page else PANEL,
                             relief="sunken" if page == self.page else "flat")
        if self.page == "原始证据":
            text = item_evidence(item).strip()
        elif self.page == "课设计分":
            score = course_result(item)
            parts = [f"{label}　+{value}" for label, value in score["components"].items()]
            text = "\n".join([f'课设特征分　{score["score"]}', *(parts or ["五项计分均未命中。"]),
                              "", "本分值用于追溯课程设计的权重。复核顺序还考虑文件格式、路径和未查条目。"])
        else:
            vt = item.get("virustotal", {})
            ai = self.report.get("ai", {})
            text = f'所选文件 · VirusTotal　{vt.get("status", "未查询")}'
            if vt.get("stats"):
                text += f'\n恶意引擎 {vt["stats"].get("malicious", 0)} · 可疑引擎 {vt["stats"].get("suspicious", 0)}'
            text += f'\n\n整个报告 · DeepSeek　{ai.get("status", "未调用")}'
            if ai.get("explanation"):
                text += "\n" + ai["explanation"]
        self.body.configure(state="normal")
        self.body.delete("1.0", "end")
        self.body.insert("1.0", text)
        if self.page == "原始证据":
            for line, value in enumerate(text.splitlines(), 1):
                if "　" in value:
                    self.body.tag_add("field", f"{line}.0", f"{line}.{value.index('　')}")
                elif " · " in value:
                    self.body.tag_add("rule", f"{line}.0", f"{line}.{value.index(' · ')}")
        self.body.configure(state="disabled")
