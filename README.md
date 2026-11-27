# Attachment Lens · 恶意代码深度分析平台

本项目以信息安全课程设计的 SEC-ANALYSIS 桌面扫描器为基础，沿用 CustomTkinter 主界面、逐步扫描日志、七类启发式特征和三条 YARA 规则。可在本地分析文件及 ZIP 条目，也可按需联用 VirusTotal 和 DeepSeek。

## 快速体验

**Windows x64**：从 [Releases](https://github.com/o1-ship-it/attachment-lens/releases/latest) 下载 `AttachmentLens.exe`，打开后点击 **打开无害演示**，或者点击 **开始扫描** 选择本地文件。发布的便携版未做代码签名，可用同页 SHA-256 校验下载是否完整。

**从源码启动**（Python 3.10+，桌面界面需要 Tk）

```console
python -m pip install -r requirements.txt
python -m attachment_lens
python -m attachment_lens --demo
python -m attachment_lens --demo --json
python -m attachment_lens "附件.zip" --json
```

命令行默认输出可复制的中文答复，`--json` 输出 UTF-8 技术报告。成功完成检查返回 0（包含有发现或部分内容未检查的情形），输入错误返回 2。macOS 和 Linux 可以运行命令行，内嵌签名状态会标记为需要 Windows。

## 一次检查能回答什么

演示 ZIP 包含一个只有 PE 文件头的无害测试文件 `报销明细.pdf.exe` 和一份说明。检查会指出双后缀与内容格式，并给出 PE 头所在的字节偏移。你可以从两个角度查看同一结果：

- **给报送人的答复**列出建议、关键观察和未查项目，可复制或导出 TXT。
- **技术证据**列出各条目的包内位置、SHA-256、类型、签名状态、命中规则和检查限制，可导出 JSON。报告保留附件名与包内文件名，对外转发前可检查其中的敏感信息。

当前规则检查文档式名称与 PE 内容不符、不可见控制字符、ZIP 路径越界和重复路径。Windows 内嵌签名通过本机 WinVerifyTrust 检查，限制为本地缓存，不在线核查吊销状态。有效签名也会保留名称异常等发现。

## 扫描、研判与处置

- **本地证据**包括字节信息熵、PE 导入表、常见 API 的用途、七组文本关键词及三条内置 YARA 规则。对预算内成功读取的文件，YARA 检查全部字节，文本启发式检查完整文本候选，记录各词与规则的首次命中位置。YARA 超时会标记为检查未完成。演示中的普通说明文档也会命中加密术语规则，可用它观察这类误报。
- **课设特征分**沿用五项权重，每个文件分别计分。高熵（超过 7.2，排除 ZIP 容器）加 30，敏感导入加 20，启发式加 40，YARA 加 50，云端引擎告警加 100。主界面显示本次文件中的最高分，日志逐项列明来源。单个教学文档也可能命中多个项目，分值用于解释规则，不是经校准的恶意概率。
- **附件复核顺序**展示每项加分依据。文件名或路径异常加 3 分，YARA 命中加 1 分，VirusTotal 已有恶意引擎告警加 3 分；每类只计一次，3 分起优先复核。分值仅用于安排人工检查顺序。
- **查询 VT** 可选择外层文件或包内条目，确认后只将该项 SHA-256 发给服务，查询已有引擎统计、威胁标签及沙箱行为摘要。无记录、权限不足与限流会分别显示。本机不运行样本。
- **AI 解读** 可先预览将发送的特征摘要，确认后获取单独标注的辅助解读。摘要不含文件内容、文件名、指纹、本机路径或人工备注。使用者提供自己的密钥；调用受服务商配额及计费约束。
- **文件与发布者复核记录**保存在本机 SQLite。发布者按已通过 Windows 内嵌签名验证的叶证书 SHA-256 匹配。可以添加、修改或清空备注，历史记录保留在技术证据中，后续扫描继续执行。
- **手动隔离与恢复**会把确认的原文件移动到同目录下的独立文件夹，生成恢复记录。恢复时重新校验指纹，原位置已有同名文件会停止。它能减少误打开，不提供系统级访问隔离。

**本地扫描**默认离线。选择 **本地 + 云端联合分析** 可在确认发送范围后，一次完成本地扫描、已配置的云端指纹查询及 AI 解读。默认对外层输入查询 VT；需要查询包内项时使用 **查询 VT**。侧栏设置的密钥在本次会话有效。命令行设置相应环境变量后，可显式使用以下选项。GUI 也支持仅在当前操作中输入密钥，应用不保存密钥。模型可通过 `DEEPSEEK_MODEL` 设置。

```console
python -m attachment_lens "附件.zip" --vt --json
python -m attachment_lens "附件.zip" --ai --json
```

前者读取 `VT_API_KEY`，后者读取 `DEEPSEEK_API_KEY`。CLI 查询整个输入的哈希；GUI 可另选成员。报告可分别导出简短答复 TXT、完整技术 TXT 和 JSON。

## 检查边界

| 项目 | 行为 |
| --- | --- |
| ZIP | 检查普通 stored/deflate 条目；不按包内路径写盘，不跟随链接。逐项记录加密、损坏、未支持压缩方法和嵌套 ZIP。 |
| Windows PE | 读取格式标记、机器类型和节表边界。为调用 Windows 信任服务，将所检查的 PE 字节写入随机临时目录，核验后清理。 |
| 其他格式 | 记录文件名、大小、哈希与静态字节线索，标明是否解析文档结构和行为。 |
| 资源限制 | 输入上限 32 MiB，每包最多 256 个目录条目，中央目录最多 512 KiB。单个成员最多 8 MiB，每包累计展开最多 48 MiB。 |
| 处置 | 扫描只读，手动隔离或恢复需单独确认。离线检查不能证明文件无害，也不能判断附件是否已在某台电脑上执行。 |

首版不递归展开压缩包，不分析 Office 宏、PDF 脚本、自解压程序中的资源或外部目录签名。演示样例用于验证检查逻辑，不包含恶意软件。

## 开发与验证

```console
python -m unittest discover -s tests -v
```

桌面使用 CustomTkinter，文件解析使用 pefile 和 yara-python。要在 Windows 复现 x64 便携版，使用 x64 Python，在已安装项目依赖的虚拟环境中安装打包工具：

```console
python -m pip install pyinstaller==6.20.0
python -m PyInstaller --clean --noconfirm --noupx --onefile --windowed --collect-data customtkinter --copy-metadata customtkinter --copy-metadata pefile --copy-metadata yara-python --name AttachmentLens desktop.py
```

输出位于 `dist/AttachmentLens.exe`。核心检查在 `attachment_lens/analysis.py`，签名核验在 `trust.py`，文字答复和结构化报告共享同一份证据记录。
