"""Describe static evidence, without inferring malware families from keywords."""
import math
from collections import Counter
from functools import lru_cache

import pefile
import yara


# The indicators in the course project are useful as review leads. Preserve the
# underlying observation and its location independently of the eventual verdict.
WORDS = {
    '僵尸网络 (Botnet)': (b'irc', b'cnc', b'command and control', b'ddos', b'flood', b'bot_id', b'zombie'),
    '窃密木马 (Stealer)': (b'login data', b'cookies', b'wallet.dat', b'privatekey', b'password', b'credential', b'browser_history'),
    '电脑病毒/破坏脚本 (Virus)': (b'shutdown', b'del ', b'format ', b'rd /s', b'taskkill'),
    '特洛伊木马 (Trojan)': (b'temp_path', b'startup_reg', b'hook_keyboard', b'inject_code', b'net user'),
    '勒索软件 (Ransomware)': (b'encrypt', b'decrypt', b'payment', b'.locked'),
    '挖矿程序 (Miner)': (b'stratum+tcp', b'minerd', b'monero', b'pool.mine'),
    '网络蠕虫 (Worm)': (b'copy_to_share', b'autorun.inf', b'scan_network'),
}
APIS = {
    "CreateRemoteThread": "线程操作", "WriteProcessMemory": "跨进程内存写入",
    "ShellExecuteA": "调用系统 Shell", "ShellExecuteW": "调用系统 Shell",
    "SetWindowsHookExA": "设置系统钩子", "SetWindowsHookExW": "设置系统钩子",
    "GetClipboardData": "读取剪贴板", "connect": "建立网络连接",
    "WSAStartup": "初始化网络组件", "send": "发送数据", "recv": "接收数据",
}
SOURCE = '''
rule RemoteControlStrings {
    strings:
        $s1 = "irc.server" nocase
        $s2 = "http://cnc." nocase
        $s3 = "UDP_FLOOD" nocase
    condition: any of them
}
rule BrowserProfileStrings {
    strings:
        $s1 = "Login Data" nocase
        $s2 = "Web Data" nocase
        $s3 = "Local State" nocase
        $s4 = "keylogger" nocase
    condition: 2 of them
}
rule CryptoTermsTogether {
    strings:
        $a = "encrypt" nocase
        $b = "decrypt" nocase
    condition: all of them
}
'''


@lru_cache(maxsize=1)
def compiled_rules():
    return yara.compile(source=SOURCE)


def content_evidence(data, text_candidate):
    size = len(data)
    entropy = -sum((n / size) * math.log2(n / size) for n in Counter(data).values()) if size else 0
    result = {"entropy_bits_per_byte": round(entropy, 3), "keywords": [], "yara": []}
    if text_candidate:
        prefix = data.lower()
        result["keyword_bytes_checked"] = len(prefix)
        for group, words in WORDS.items():
            for word in words:
                offset = prefix.find(word)
                if offset >= 0:
                    result["keywords"].append({"group": group, "text": word.decode(), "offset": offset})
    result["yara_bytes_checked"] = len(data)
    try:
        for match in compiled_rules().match(data=data, timeout=5, fast=True):
            strings = [{"id": s.identifier, "offset": s.instances[0].offset}
                       for s in match.strings if s.instances]
            result["yara"].append({"rule": match.rule, "first_offsets": strings})
    except yara.Error:
        result["yara_limit"] = "YARA 检查未完成。"
    return result


def import_evidence(data):
    with pefile.PE(data=data, fast_load=True) as pe:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        result = []
        count = 0
        for library in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            for symbol in library.imports:
                count += 1
                name = (symbol.name or b"").decode("ascii", errors="replace")
                if name in APIS and len(result) < 32:
                    result.append({"name": name, "capability": APIS[name],
                                   "dll": ascii(library.dll[:128].decode("ascii", errors="replace"))[1:-1]})
        return {"parsed_imports": count, "notable": result,
                "parser_warnings": len(pe.get_warnings())}
