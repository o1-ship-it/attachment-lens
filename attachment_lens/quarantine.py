"""User-initiated, reversible same-volume moves; never launch a specimen."""
import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path


def regular(path):
    mode = path.lstat()
    if not stat.S_ISREG(mode.st_mode) or getattr(mode, "st_file_attributes", 0) & 0x400:
        raise ValueError("隔离操作仅支持普通文件。")


def fingerprint(path):
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
        return digest.hexdigest()


def move_new(src, dst):
    if os.name == "nt":
        os.rename(src, dst)  # Windows fails if dst exists.
    else:
        os.link(src, dst, follow_symlinks=False)
        src.unlink()


def quarantine(path, expected):
    path = Path(path).absolute()
    regular(path)
    if fingerprint(path) != expected:
        raise ValueError("文件已变化，请重新检查。")
    case = Path(tempfile.mkdtemp(prefix=".attachment-lens-", dir=path.parent))
    payload = case / "attachment.quarantined"
    receipt = case / "restore.json"
    try:
        receipt.write_text(json.dumps({"name": path.name, "sha256": expected}, ensure_ascii=False),
                           encoding="utf-8")
        move_new(path, payload)
    except OSError:
        if not payload.exists():
            receipt.unlink(missing_ok=True)
            case.rmdir()
        raise
    if fingerprint(payload) != expected:
        raise ValueError(f"移动期间文件发生变化，已保留在 {payload}，请人工复核。")
    return receipt


def restore(receipt):
    receipt = Path(receipt).absolute()
    case = receipt.parent
    if (receipt.name != "restore.json" or not case.name.startswith(".attachment-lens-")
            or case.is_symlink() or getattr(case.lstat(), "st_file_attributes", 0) & 0x400):
        raise ValueError("请选择隔离记录 restore.json。")
    regular(receipt)
    if receipt.stat().st_size > 8192:
        raise ValueError("隔离记录超长。")
    data = json.loads(receipt.read_text(encoding="utf-8"))
    name = data.get("name") if isinstance(data, dict) else None
    if (not isinstance(name, str) or not name or name in {".", ".."} or name != Path(name).name
            or any(c in name for c in ("/", "\\", ":", "\0")) or Path(name).is_reserved()):
        raise ValueError("隔离记录中的原始文件名无效。")
    payload = case / "attachment.quarantined"
    regular(payload)
    if fingerprint(payload) != data.get("sha256"):
        raise ValueError("隔离副本与记录的指纹不符。")
    target = case.parent / name
    move_new(payload, target)  # Never replace an existing file.
    receipt.unlink()
    if not any(case.iterdir()):
        case.rmdir()
    return target
