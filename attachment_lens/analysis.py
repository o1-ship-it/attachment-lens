"""Bounded, static inspection of individual files and ZIP members."""
import hashlib
import io
import stat
import struct
import unicodedata
import zipfile
import zlib
from pathlib import Path, PurePosixPath

from . import __version__
import pefile

from .indicators import content_evidence, import_evidence
from .trust import embedded_signature, signature_details
from .review import refresh_notes

MIB = 1024 * 1024
MAX_INPUT = 32 * MIB
MAX_MEMBER = 8 * MIB
MAX_EXPANDED = 48 * MIB
MAX_ENTRIES = 256
MAX_DIRECTORY = 512 * 1024
PE_SUFFIXES = {".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx"}
DOC_SUFFIXES = {".pdf", ".txt", ".doc", ".docx", ".jpg", ".png", ".xlsx", ".pptx"}
ZIP_MARKERS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


def display(value):
    """Escape control and bidi formatting characters in all displayed names."""
    return "".join(f"\\u{ord(c):04x}" if unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
                   else c for c in value)


def issue(rule, location, observation):
    return {"rule": rule, "location": location, "observation": observation}


def inspect_bytes(name, data, verify=signature_details, progress=None):
    findings = []
    gaps = []
    item = {"name": display(name), "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "type": "未识别",
            "findings": findings, "limits": gaps}
    if display(name) != name:
        findings.append(issue("NAME_CONTROL", "文件名", "文件名包含不可见控制字符，已转义显示。"))
    path = PurePosixPath(name.replace("\\", "/"))
    suffix = path.suffix.lower()
    text_candidate = (suffix not in PE_SUFFIXES | {".dat", ".bin", ".com"} and not
                      data.startswith((b"MZ", *ZIP_MARKERS)) and b"\0" not in data[:4096])
    if progress:
        progress(0.12, "已取得 SHA-256，开始信息熵、启发式与 YARA 检查")
    item["signals"] = content_evidence(data, text_candidate)
    if progress:
        signals = item["signals"]
        progress(0.32, f'熵 {signals["entropy_bits_per_byte"]} bit/byte，关键词 {len(signals["keywords"])} 项，YARA {len(signals["yara"])} 项')
    if "yara_limit" in item["signals"]:
        gaps.append(item["signals"]["yara_limit"])
    if data[:2] == b"MZ":
        item["type"] = "MZ 文件"
        offset = int.from_bytes(data[60:64], "little")
        if (len(data) < 64 or offset < 64 or offset + 24 > len(data)
                or data[offset:offset + 4] != b"PE\0\0"):
            gaps.append("MZ 文件缺少完整 PE 头，无法确认格式。")
            return item
        machine, count = struct.unpack_from("<HH", data, offset + 4)
        optional_size = struct.unpack_from("<H", data, offset + 20)[0]
        header = offset + 24
        magic = int.from_bytes(data[header:header + 2], "little")
        minimum_optional = {0x10B: 96, 0x20B: 112}.get(magic)
        if (not minimum_optional or optional_size < minimum_optional or not 1 <= count <= 96
                or header + optional_size + 40 * count > len(data)):
            gaps.append("PE 可选头或节表不完整，无法确认结构。")
            return item
        item.update(type="Windows PE", machine=f"0x{machine:04X}", sections=count,
                    pe_header_offset=offset)
        if suffix not in PE_SUFFIXES or any(s.lower() in DOC_SUFFIXES for s in path.suffixes[:-1]):
            findings.append(issue("PE_NAME_MISMATCH", f"文件名及 PE 头 @ 0x{offset:X}",
                                  "文件内容是 Windows 程序，名称缺少常见程序后缀或带有文档式双后缀。"))
        try:
            if progress:
                progress(0.40, "正在验证 Windows 签名并解析 PE 导入表")
            result = verify(data)
            item["signature"] = result["status"] if isinstance(result, dict) else result
            if isinstance(result, dict) and result.get("publisher"):
                item["publisher"] = result["publisher"]
        except OSError:
            item["signature"] = "未检查（本机签名服务或临时文件不可用）"
        try:
            item["imports"] = import_evidence(data)
        except (pefile.PEFormatError, ValueError, IndexError, struct.error, OverflowError):
            gaps.append("PE 导入表未能解析。")
        if not item["signature"].startswith("本机信任策略通过"):
            gaps.append(item["signature"])
    elif data.startswith(ZIP_MARKERS):
        item["type"] = "ZIP 容器"
    else:
        if data.startswith(b"%PDF-"):
            item["type"] = "PDF 文件头"
        gaps.append("仅检查静态字节特征，未分析文档结构或运行行为。")
    return item


def archive_entries(data):
    # Preflight central-directory size before ZipFile allocates one object per entry.
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if end < 0 or end + 22 > len(data):
        raise ValueError("ZIP 目录缺失或截断。")
    disk, start_disk, here, total, size, _, comment = struct.unpack_from("<4H2IH", data, end + 4)
    if disk or start_disk or here != total or end + 22 + comment != len(data):
        raise ValueError("未支持的分卷 ZIP 或目录尾部异常。")
    if data[max(0, end - 20):end - 16] == b"PK\x06\x07" or total == 0xFFFF:
        raise ValueError("首版不展开 ZIP64。")
    if total > MAX_ENTRIES or size > MAX_DIRECTORY:
        raise ValueError("ZIP 目录超出检查上限。")
    return total


def inspect_archive(data, report, verify, progress=None):
    expected = archive_entries(data)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) != expected or len(entries) > MAX_ENTRIES:
            raise ValueError("ZIP 目录条目数量异常。")
        remaining = MAX_EXPANDED
        seen = set()
        for index, entry in enumerate(entries, 1):
            if entry.is_dir() and not entry.file_size:
                continue
            name = entry.orig_filename
            if progress:
                progress(0.50 + 0.44 * index / len(entries), f"ZIP 条目 {index}/{len(entries)} · {display(name)}")
            item = {"entry": index, "name": display(name), "declared_bytes": entry.file_size,
                    "type": "未检查", "findings": [], "limits": []}
            report["members"].append(item)
            if entry.flag_bits & 1:
                item["limits"].append("加密条目，内容未检查。")
            elif stat.S_ISLNK(entry.external_attr >> 16):
                item["limits"].append("符号链接，未跟随。")
            elif entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                item["limits"].append("未支持该压缩方法。")
            elif entry.file_size > min(MAX_MEMBER, remaining):
                item["limits"].append("条目超出单文件或累计展开预算。")
            else:
                remaining -= entry.file_size  # Failed attempts still consume their budget.
                try:
                    with archive.open(entry) as stream:
                        content = stream.read(entry.file_size + 1)
                    if len(content) != entry.file_size:
                        raise ValueError("长度不符")
                    item.update(inspect_bytes(name, content, verify))
                    if item["type"] == "ZIP 容器":
                        item["limits"].append("嵌套 ZIP，未进一步展开。")
                except (OSError, EOFError, ValueError, RuntimeError, zipfile.BadZipFile, zlib.error):
                    item["limits"].append("条目损坏或无法读取。")
            member_path = PurePosixPath(name.replace("\\", "/"))
            if member_path.is_absolute() or ".." in member_path.parts or (len(name) >= 2 and name[1] == ":"):
                item["findings"].append(issue("ZIP_EXTERNAL_PATH", f"中央目录 #{index}",
                                              "条目名包含绝对路径或上级目录，展开前需要复核。"))
            key = member_path.as_posix().casefold()
            if key in seen:
                item["findings"].append(issue("ZIP_DUPLICATE_NAME", f"中央目录 #{index}",
                                              "同一包内存在重复路径（按 Windows 大小写规则对比）。"))
            seen.add(key)


def inspect_file(path, verify=signature_details, progress=None):
    path = Path(path)
    if not path.is_file():
        raise ValueError("请选择普通文件。")
    if path.stat().st_size > MAX_INPUT:
        raise ValueError("输入文件超过 32 MiB。")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise ValueError("输入文件超过 32 MiB。")
    if progress:
        progress(0.05, f"读取 {display(path.name)} · {len(data):,} 字节")
    root = inspect_bytes(path.name, data, verify, progress)
    report = {"schema": 1, "version": __version__, "file": root, "members": [],
              "scope": "仅本地静态检查；没有执行文件或查询云端。"}
    if root["type"] == "ZIP 容器" or (path.suffix.lower() == ".zip" and root["type"] != "Windows PE"):
        try:
            inspect_archive(data, report, verify, progress)
        except (ValueError, EOFError, zipfile.BadZipFile, OSError, NotImplementedError) as exc:
            root["limits"].append("无法完整展开 ZIP：" + display(str(exc)))
    if progress:
        progress(0.96, "正在匹配本机复核记录并汇总证据")
    return refresh_notes(report)
