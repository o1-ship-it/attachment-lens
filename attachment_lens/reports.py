import json


def all_items(report):
    return [report["file"], *report["members"]]


def review_advice(item):
    """Stable review order; coursework weights remain a separate explanation."""
    stats = item.get("virustotal", {}).get("stats", {})
    if stats.get("malicious", 0):
        return 0, "核对云端告警", f'已有 {stats["malicious"]} 个引擎报告恶意。请结合报告时间与本地证据复核。'
    if item["findings"]:
        finding = item["findings"][0]
        title = "核实文件用途" if finding["rule"] == "PE_NAME_MISMATCH" else "复核名称或路径"
        reason = finding["observation"]
        if finding["rule"] == "PE_NAME_MISMATCH":
            reason = "文件头表明这是 Windows 程序。打开前，请向发送人核实是否确实要发送程序。"
        return 1, title, reason
    if item["type"] in ("未检查", "MZ 文件") or (item["type"] == "ZIP 容器" and item["limits"]) or item.get("signals", {}).get("yara_limit"):
        return 2, "补充检查", "；".join(item["limits"]) or "该条目未取得可用证据。"
    signals = item.get("signals", {})
    if item["type"] != "ZIP 容器" and (signals.get("yara") or signals.get("keywords")):
        words = {hit["offset"] for hit in signals.get("keywords", [])}
        rule_offsets = {hit["offset"] for rule in signals.get("yara", []) for hit in rule["first_offsets"]}
        shared = sorted(words & rule_offsets)
        if shared:
            locations = "、".join(f"0x{n:X}" for n in shared[:4])
            return 3, "核对命中上下文", f"关键词与 YARA 在 {locations} 命中同一处字节。请结合文件用途判断这些词的含义。"
        return 3, "核对命中上下文", "检查命中规则、原词和文件内偏移，再决定是否转交深入分析。"
    if item.get("imports", {}).get("notable") or (item["type"] != "ZIP 容器" and signals.get("entropy_bits_per_byte", 0) > 7.2):
        return 3, "复核字节与导入特征", "查看信息熵、导入函数及其用途，并与文件的预期功能核对。"
    if item["type"] == "ZIP 容器":
        return 5, "查看包内条目", "容器和成员分别检查。请结合各条目的格式、命中与检查限制复核。"
    return 4, "查看检查记录", "核对文件来源、已完成的检查和记录的限制。"


def review_order(report):
    items = all_items(report)
    return sorted(range(len(items)), key=lambda index: review_advice(items[index])[0])


def course_result(item):
    """Original coursework weights applied to one file, with visible evidence."""
    signals = item.get("signals", {})
    weights = {}
    if signals.get("entropy_bits_per_byte", 0) > 7.2 and item["type"] != "ZIP 容器":
        weights["高信息熵"] = 30
    if item.get("imports", {}).get("notable"):
        weights["敏感 API 导入"] = 20
    if signals.get("keywords"):
        weights["启发式"] = 40
    if signals.get("yara"):
        weights["YARA"] = 50
    vt = item.get("virustotal", {})
    if vt.get("stats", {}).get("malicious", 0):
        weights["云端引擎告警"] = 100
    score = sum(weights.values())
    level = "高关注" if score >= 71 else "较高关注" if score >= 46 else "可疑线索" if score >= 21 else "未命中计分项"
    categories = list(dict.fromkeys(h["group"] for h in signals.get("keywords", [])))
    return {"score": score, "level": level, "components": weights, "local_categories": categories}


def overview(report):
    lines = []
    for item in all_items(report):
        result = course_result(item)
        parts = "，".join(f"{k} +{v}" for k, v in result["components"].items()) or "无"
        lines.append(f'{item["name"]}　{result["level"]} · {result["score"]} 分')
        lines.append("  计分依据　" + parts)
        if result["local_categories"]:
            lines.append("  本地类别线索　" + "、".join(result["local_categories"]))
        if item.get("virustotal", {}).get("suggested_label"):
            lines.append("  VirusTotal 标签　" + item["virustotal"]["suggested_label"])
        if "virustotal" in item:
            vt = item["virustotal"]
            lines.append("  VirusTotal　" + vt["status"])
            if "stats" in vt:
                lines.append(f'  引擎统计　恶意 {vt["stats"].get("malicious", 0)} · 可疑 {vt["stats"].get("suspicious", 0)}')
        lines.extend("  " + f["observation"] for f in item["findings"])
        if item["type"] == "未检查":
            lines.extend("  未检查　" + reason for reason in item["limits"])
    return "\n".join(lines)


def priority(report):
    """Rank the review queue. Each independent evidence class contributes once."""
    items = all_items(report)
    weights = {}
    if any(i["findings"] for i in items):
        weights["名称或路径异常"] = 3
    if any(i.get("signals", {}).get("yara") for i in items):
        weights["静态规则命中"] = 1
    if any(i.get("virustotal", {}).get("stats", {}).get("malicious", 0) for i in items):
        weights["云端存在引擎告警"] = 3
    score = sum(weights.values())
    return {"label": "优先复核" if score >= 3 else "常规复核", "points": score, "components": weights}


def summary(report):
    items = all_items(report)
    findings = [(item, f) for item in items for f in item["findings"]]
    incomplete = [item for item in items if item["limits"]]
    if priority(report)["points"] >= 3 or findings:
        title = "建议暂停打开，先核实来源和预期文件类型。"
    elif incomplete:
        title = "检查范围有限，仍需结合来源人工复核。"
    else:
        title = "本次静态检查未发现已定义的异常，仍需核实来源。"
    lines = [title, f'文件：{report["file"]["name"]}']
    for item, finding in findings[:3]:
        lines.append(f'• {item["name"]}：{finding["observation"]}')
    if len(findings) > 3:
        lines.append(f"另有 {len(findings) - 3} 项发现，详见技术报告。")
    if incomplete:
        item = next((i for i in incomplete if i["type"] == "未检查"), incomplete[0])
        lines.append(f'检查限制涉及 {len(incomplete)} 个文件。{item["name"]}：{item["limits"][0]}')
    if any(i.get("virustotal", {}).get("stats", {}).get("malicious", 0) for i in items):
        lines.append("VirusTotal 的已有报告含引擎告警，详见技术证据。")
    if any(i.get("signals", {}).get("yara") for i in items):
        lines.append("文件字节命中静态规则，规则及位置可在技术证据中复核。")
    groups = list(dict.fromkeys(h["group"] for i in items for h in i.get("signals", {}).get("keywords", [])))
    if groups:
        lines.append("本地类别线索：" + "、".join(groups) + "。可在技术证据中核对原词与偏移。")
    lines.append(report["scope"])
    return "\n".join(lines)


def item_evidence(item):
    lines = []
    tag = f'包内 #{item["entry"]}' if "entry" in item else "输入文件"
    lines.extend([f'{tag}  {item["name"]}', f'类型　{item["type"]}'])
    for finding in item["findings"]:
        lines.append(f'{finding["rule"]} · {finding["location"]} · {finding["observation"]}')
    if "sha256" in item:
        lines.append(f'SHA-256　{item["sha256"]}')
    if "pe_header_offset" in item:
        lines.append(f'PE 头　0x{item["pe_header_offset"]:X}　'
                     f'机器类型　{item["machine"]}　节数　{item["sections"]}')
    if "signature" in item:
        lines.append(f'内嵌签名　{item["signature"]}')
    if item.get("publisher"):
        lines.append("签名证书　" + item["publisher"]["name"] + "　" + item["publisher"]["cert_sha256"])
    signals = item.get("signals", {})
    if signals:
        lines.append(f'字节信息熵　{signals["entropy_bits_per_byte"]} bit/byte')
        lines.append(f'YARA 扫描范围　前 {signals["yara_bytes_checked"]} 字节')
    for hit in signals.get("keywords", []):
        lines.append(f'文本线索　{hit["group"]} · {hit["text"]} @ 0x{hit["offset"]:X}')
    for match in signals.get("yara", []):
        offsets = ", ".join(f'{s["id"]} @ 0x{s["offset"]:X}' for s in match["first_offsets"])
        lines.append(f'YARA　{match["rule"]} · {offsets}')
    if "imports" in item:
        table = item["imports"]
        lines.append(f'导入表　解析 {table["parsed_imports"]} 个导入项；解析器提示 {table["parser_warnings"]} 项')
        for imp in table["notable"]:
            lines.append(f'  {imp["dll"]} / {imp["name"]} · {imp["capability"]}')
    if "review_notes" in item:
        for kind, note in item["review_notes"].items():
            lines.append(("文件复核记录　" if kind == "file" else "发布者复核记录　") + note)
    if "virustotal" in item:
        vt = item["virustotal"]
        lines.append("VirusTotal　" + vt["status"])
        if vt.get("tags"):
            lines.append("云端标签　" + "、".join(vt["tags"]))
        for sandbox, verdict in vt.get("sandbox_verdicts", {}).items():
            lines.append(f"沙箱判定　{sandbox} · {verdict}")
        if "behaviour_status" in vt:
            lines.append("沙箱行为摘要　" + vt["behaviour_status"])
        for field, title in (("processes_created", "进程创建"), ("ip_traffic", "网络连接"),
                             ("files_written", "文件写入"), ("mutexes_created", "互斥体")):
            for value in vt.get("behaviour", {}).get(field, []):
                lines.append(title + "　" + json.dumps(value, ensure_ascii=False))
    lines.extend("检查限制　" + gap for gap in item["limits"])
    lines.append("")
    return "\n".join(lines)


def detail(report):
    rank = priority(report)
    parts = "，".join(f"{k} +{v}" for k, v in rank["components"].items()) or "无加分项"
    lines = [overview(report), "", f'人工复核顺序　{rank["label"]}（{rank["points"]} 分，{parts}）', ""]
    lines.extend(item_evidence(item) for item in all_items(report))
    if "ai" in report:
        ai = report["ai"]
        lines.extend(["AI 辅助解读 · " + ai["status"], ai.get("explanation", "")])
    return "\n".join(lines).rstrip()


def technical_json(report):
    assessed = []
    for item in all_items(report):
        _, action, reason = review_advice(item)
        assessed.append({**item, "course_result": course_result(item),
                         "review": {"action": action, "reason": reason}})
    return json.dumps({**report, "file": assessed[0], "members": assessed[1:],
                       "review_priority": priority(report)}, ensure_ascii=False, indent=2) + "\n"
