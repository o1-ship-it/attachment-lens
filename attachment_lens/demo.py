"""Generate inert regression fixtures locally. No executable instructions."""
import io
import struct
import tempfile
import zipfile
from pathlib import Path

from .analysis import inspect_file


def header_fixture():
    data = bytearray(512)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 128)
    data[128:132] = b"PE\0\0"
    struct.pack_into("<HH", data, 132, 0x14C, 1)
    struct.pack_into("<H", data, 148, 224)
    struct.pack_into("<H", data, 152, 0x10B)
    return bytes(data)


def demo_bytes():
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, content in [("报销明细.pdf.exe", header_fixture()),
                              ("说明.txt", "术语表：encrypt 表示加密，decrypt 表示解密。此文档用于演示规则命中。".encode())]:
            archive.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), content)
    return output.getvalue()


def demo_report(progress=None):
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "演示附件.zip"
        path.write_bytes(demo_bytes())
        return inspect_file(path, progress=progress)
