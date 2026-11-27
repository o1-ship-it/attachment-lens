"""Per-user review notes. A note never suppresses analysis."""
import os
import sqlite3
from contextlib import closing
from pathlib import Path


def database():
    base = os.getenv("LOCALAPPDATA") or os.getenv("XDG_DATA_HOME") or Path.home() / ".local" / "share"
    return Path(base) / "AttachmentLens" / "review.sqlite3"


def save_note(kind, fingerprint, note, path=None):
    path = path or database()
    if kind not in {"file", "publisher"} or not fingerprint:
        raise ValueError("缺少文件或已验证的签名证书指纹。")
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS notes (kind TEXT, fingerprint TEXT, note TEXT, "
                   "PRIMARY KEY (kind, fingerprint))")
        if note.strip():
            db.execute("INSERT OR REPLACE INTO notes VALUES (?,?,?)", (kind, fingerprint, note.strip()[:500]))
        else:
            db.execute("DELETE FROM notes WHERE kind=? AND fingerprint=?", (kind, fingerprint))


def refresh_notes(report, path=None):
    path = path or database()
    items = [report["file"], *report["members"]]
    for item in items:
        item.pop("review_notes", None)
    if not path.is_file():
        return report
    with closing(sqlite3.connect(path)) as db:
        for item in items:
            rows = db.execute("SELECT kind, note FROM notes WHERE (kind='file' AND fingerprint=?) "
                              "OR (kind='publisher' AND fingerprint=?)",
                              (item.get("sha256"), item.get("publisher", {}).get("cert_sha256")))
            notes = dict(rows)
            if notes:
                item["review_notes"] = notes
    return report
