import argparse
import os
import sys
from pathlib import Path
from . import __version__
from .analysis import inspect_file
from .demo import demo_bytes, demo_report
from .reports import summary, technical_json
from .services import ai_explain, update_scope, vt_lookup


def main():
    if sys.stdout is not None and not sys.stdout.isatty():
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="可疑附件本地静态初检")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("file", nargs="?", help="输入文件路径")
    group.add_argument("--demo", action="store_true", help="检查内置的无害示例")
    group.add_argument("--write-demo", metavar="ZIP", type=Path, help="在新路径生成同一份无害演示 ZIP")
    parser.add_argument("--json", action="store_true", help="输出技术报告 JSON")
    parser.add_argument("--vt", action="store_true", help="向 VirusTotal 查询输入文件指纹（VT_API_KEY）")
    parser.add_argument("--ai", action="store_true", help="向 DeepSeek 发送结构化摘要（DEEPSEEK_API_KEY）")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args()
    if args.write_demo is not None:
        if args.json or args.vt or args.ai:
            parser.error("--write-demo 仅生成示例，请单独运行分析命令")
        try:
            data = demo_bytes()
            with args.write_demo.open("xb") as output:
                output.write(data)
        except OSError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        return 0
    if args.file is None and not args.demo:
        if args.json or args.vt or args.ai:
            parser.error("请指定文件或 --demo")
        from .gui import launch
        launch()
        return 0
    try:
        report = demo_report() if args.demo else inspect_file(args.file)
        if args.vt:
            root = report["file"]
            root["virustotal"] = vt_lookup(root["sha256"], os.getenv("VT_API_KEY", ""))
        if args.ai:
            report["ai"] = ai_explain(report, os.getenv("DEEPSEEK_API_KEY", ""),
                                      os.getenv("DEEPSEEK_MODEL", "deepseek-flash"))
        update_scope(report)
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(technical_json(report).rstrip() if args.json else summary(report))
    if not args.json and args.vt:
        print("VirusTotal　" + report["file"]["virustotal"]["status"])
    if not args.json and args.ai:
        print(report["ai"].get("explanation", report["ai"]["status"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
