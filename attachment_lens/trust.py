"""Check embedded Authenticode against the local Windows trust store."""
import ctypes as ct
import hashlib
import os
import tempfile
import uuid
from ctypes import wintypes as wt
from pathlib import Path


class FileInfo(ct.Structure):
    _fields_ = [("size", wt.DWORD), ("path", wt.LPCWSTR),
                ("handle", wt.HANDLE), ("subject", ct.c_void_p)]


class TrustData(ct.Structure):
    _fields_ = [("size", wt.DWORD), ("policy", ct.c_void_p),
                ("client", ct.c_void_p), ("ui", wt.DWORD),
                ("revocation", wt.DWORD), ("choice", wt.DWORD),
                ("file", ct.POINTER(FileInfo)), ("action", wt.DWORD),
                ("state", wt.HANDLE), ("url", wt.LPWSTR),
                ("flags", wt.DWORD), ("context", wt.DWORD),
                ("signature_settings", ct.c_void_p)]


class CertContext(ct.Structure):
    _fields_ = [("encoding", wt.DWORD), ("encoded", ct.c_void_p), ("length", wt.DWORD)]


class ProviderCert(ct.Structure):
    _fields_ = [("size", wt.DWORD), ("cert", ct.POINTER(CertContext))]


def publisher_identity(library, state):
    provider = library.WTHelperProvDataFromStateData
    provider.argtypes, provider.restype = [wt.HANDLE], ct.c_void_p
    signer = library.WTHelperGetProvSignerFromChain
    signer.argtypes, signer.restype = [ct.c_void_p, wt.DWORD, wt.BOOL, wt.DWORD], ct.c_void_p
    certificate = library.WTHelperGetProvCertFromChain
    certificate.argtypes, certificate.restype = [ct.c_void_p, wt.DWORD], ct.POINTER(ProviderCert)
    chain = provider(state)
    leaf = signer(chain, 0, False, 0) if chain else None
    info = certificate(leaf, 0) if leaf else None
    if not info or not info.contents.cert:
        return {}
    cert = info.contents.cert
    raw = ct.string_at(cert.contents.encoded, cert.contents.length)
    get_name = ct.WinDLL("crypt32").CertGetNameStringW
    get_name.argtypes = [ct.c_void_p, wt.DWORD, wt.DWORD, ct.c_void_p, wt.LPWSTR, wt.DWORD]
    get_name.restype = wt.DWORD
    name = ct.create_unicode_buffer(512)
    get_name(cert, 4, 0, None, name, len(name))
    return {"name": name.value, "cert_sha256": hashlib.sha256(raw).hexdigest()}


def signature_details(data):
    if os.name != "nt":
        return {"status": "未检查（需要 Windows）"}
    # The trust provider takes a path. Always verify the exact bytes we hashed.
    # No archive-supplied path or filename is used.
    with tempfile.TemporaryDirectory(prefix="attachment-lens-") as scratch:
        path = Path(scratch) / "sample.exe"
        path.write_bytes(data)
        file = FileInfo(ct.sizeof(FileInfo), str(path), None, None)
        request = TrustData()
        request.size = ct.sizeof(TrustData)
        request.ui = 2  # WTD_UI_NONE
        request.choice = 1  # WTD_CHOICE_FILE
        request.action = 1  # WTD_STATEACTION_VERIFY
        request.file = ct.pointer(file)
        request.flags = 0x1000  # WTD_CACHE_ONLY_URL_RETRIEVAL
        action = (ct.c_ubyte * 16).from_buffer_copy(
            uuid.UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee").bytes_le)
        library = ct.WinDLL("wintrust")
        verify = library.WinVerifyTrust
        verify.argtypes = [wt.HWND, ct.c_void_p, ct.POINTER(TrustData)]
        verify.restype = ct.c_int32
        status = verify(wt.HWND(-1), ct.byref(action), ct.byref(request)) & 0xFFFFFFFF
        try:
            publisher = publisher_identity(library, request.state) if status == 0 and request.state else {}
        finally:
            request.action = 2  # WTD_STATEACTION_CLOSE
            verify(wt.HWND(-1), ct.byref(action), ct.byref(request))
    if status == 0:
        return {"status": "本机信任策略通过（离线，未在线核对吊销状态）", "publisher": publisher}
    if status == 0x800B0100:
        return {"status": "未检出可验证的内嵌签名"}
    return {"status": f"未通过或无法验证（Windows 0x{status:08X}）"}


def embedded_signature(data):
    return signature_details(data)["status"]
