"""Optional enrichment. The user explicitly invokes each provider."""
import json
import re
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request_json(url, headers, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = Request(url, data=data, headers=headers)
    try:
        with build_opener(NoRedirect()).open(request, timeout=30) as response:
            content = response.read(4 * 1024 * 1024 + 1)
        if len(content) > 4 * 1024 * 1024:
            return {"status": "响应超过大小限制"}
        return {"status": "成功", "result": json.loads(content)}
    except HTTPError as exc:
        messages = {401: "密钥无效", 403: "权限不足", 404: "没有记录", 429: "查询限流"}
        return {"status": messages.get(exc.code, f"HTTP {exc.code}")}
    except (URLError, OSError, ValueError):
        return {"status": "连接失败或响应格式异常"}


def vt_lookup(digest, key, fetch=request_json):
    if not re.fullmatch("[a-f0-9]{64}", digest) or not key.strip():
        raise ValueError("需要有效的 SHA-256 和 VirusTotal 密钥。")
    url = "https://www.virustotal.com/api/v3/files/" + digest
    headers = {"x-apikey": key.strip(), "Accept": "application/json"}
    response = fetch(url, headers)
    out = {"sha256": digest, "status": response["status"]}
    if response["status"] != "成功":
        return out
    result = response.get("result")
    data = result.get("data") if isinstance(result, dict) else None
    attrs = data.get("attributes") if isinstance(data, dict) else None
    if not isinstance(attrs, dict):
        return {"sha256": digest, "status": "报告格式异常"}
    out["stats"] = attrs.get("last_analysis_stats", {})
    out["analysis_epoch"] = attrs.get("last_analysis_date")
    out["suggested_label"] = attrs.get("popular_threat_classification", {}).get("suggested_threat_label")
    out["tags"] = attrs.get("tags", [])[:12]
    out["sandbox_verdicts"] = {name: verdict.get("category") for name, verdict in
                               attrs.get("sandbox_verdicts", {}).items() if isinstance(verdict, dict)}
    response = fetch(url + "/behaviour_summary", headers)
    out["behaviour_status"] = response["status"]
    if response["status"] == "成功":
        result = response.get("result")
        data = result.get("data") if isinstance(result, dict) else None
        if isinstance(data, dict):
            out["behaviour"] = {field: data[field][:8] for field in
                                ("processes_created", "files_written", "ip_traffic", "mutexes_created")
                                if isinstance(data.get(field), list)}
        else:
            out["behaviour_status"] = "报告格式异常"
    return out


def ai_input(report):
    # Only enumerated fields derived by the application. No names, hashes,
    # paths, arbitrary document strings or sandbox output go to the model.
    items = [report["file"], *report["members"]]
    rows = []
    for i in items[:32]:
        signals = i.get("signals", {})
        rows.append({"type": i["type"], "size": i.get("bytes"),
                     "entropy": signals.get("entropy_bits_per_byte"),
                     "name_rules": [f["rule"] for f in i["findings"]],
                     "yara": [m["rule"] for m in signals.get("yara", [])],
                     "keyword_groups": [m["group"] for m in signals.get("keywords", [])],
                     "apis": [m["name"] for m in i.get("imports", {}).get("notable", [])],
                     "vt_counts": i.get("virustotal", {}).get("stats", {}),
                     "limited": bool(i["limits"])})
    return {"total_items": len(items), "items": rows}


def ai_explain(report, key, model, fetch=request_json):
    if not key.strip() or not model.strip():
        raise ValueError("需要 DeepSeek 密钥和模型名。")
    body = {"model": model.strip(), "messages": [
        {"role": "system", "content": "你是防守方初检助手。用中文解释静态证据、局限和人工复核建议。避免给出恶意概率、家族定性或运行附件的建议。"},
        {"role": "user", "content": json.dumps(ai_input(report), ensure_ascii=False)}],
        "max_tokens": 1200}
    response = fetch("https://api.deepseek.com/chat/completions",
                     {"Authorization": "Bearer " + key.strip(), "Content-Type": "application/json"}, body)
    if response["status"] != "成功":
        return {"status": response["status"]}
    try:
        content = response["result"]["choices"][0]["message"].get("content")
    except (KeyError, IndexError, AttributeError, TypeError):
        return {"status": "模型返回格式异常"}
    if not isinstance(content, str) or not content.strip():
        return {"status": "模型未返回解释"}
    return {"status": "成功", "model": model, "explanation": content[:6000]}


def update_scope(report):
    providers = []
    if any("virustotal" in i for i in [report["file"], *report["members"]]):
        providers.append("VirusTotal（指定文件的 SHA-256）")
    if "ai" in report:
        providers.append("DeepSeek（结构化特征摘要）")
    if providers:
        report["scope"] = "本地静态检查，未执行附件。已请求 " + "、".join(providers) + "。"
    return report
