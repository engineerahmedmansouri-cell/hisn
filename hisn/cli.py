"""واجهة سطر الأوامر."""

from __future__ import annotations

import argparse
import datetime
import json
import os
import socket
import sys

from . import __version__
from .core import CHECKS, Ctx, FAIL, WARN, run_all, summarize
from .report import render_html, render_text


def _meta(root: str) -> dict:
    return {
        "host": socket.gethostname(),
        "when": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "root": root,
    }


def cmd_audit(args) -> int:
    findings = run_all(
        Ctx(root=args.root, nvd_enabled=not args.no_nvd, nvd_max_queries=args.nvd_max_queries)
    )
    counts = summarize(findings)
    meta = _meta(args.root)

    if args.html:
        with open(args.html, "w", encoding="utf-8") as handle:
            handle.write(render_html(findings, meta))
    if args.json_path:
        payload = {"meta": meta, "summary": counts, "findings": [f.as_dict() for f in findings]}
        with open(args.json_path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)

    if not args.quiet:
        print(render_text(findings))
        if args.html:
            print(f"\nالتقرير: {os.path.abspath(args.html)}")

    if args.fail_on == "warn" and (counts.get(WARN, 0) or counts.get(FAIL, 0)):
        return 1
    if args.fail_on == "fail" and counts.get(FAIL, 0):
        return 1
    return 0


def cmd_checks(_args) -> int:
    print(f"فحوص حِصن {__version__}: {len(CHECKS)}")
    for check in CHECKS:
        doc = (check.__doc__ or "").strip().splitlines()
        print(f"  - {check.__name__}" + (f": {doc[0]}" if doc else ""))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hisn", description="حِصن — مدقّق تحصين سيرفرات لينكس بالعربي"
    )
    parser.add_argument("--version", action="version", version=f"hisn {__version__}")
    sub = parser.add_subparsers(dest="command")

    audit = sub.add_parser("audit", help="افحص الجهاز واطبع النتيجة")
    audit.add_argument("--root", default="/", help="جذر بديل للملفات (للاختبار)")
    audit.add_argument("--html", help="اكتب تقرير HTML في المسار ده")
    audit.add_argument("--json", dest="json_path", help="اكتب النتيجة JSON في المسار ده")
    audit.add_argument("--fail-on", choices=["warn", "fail"], help="كود خروج 1 لو فيه حالة كده أو أعلى")
    audit.add_argument("--quiet", action="store_true", help="ماتطبعش النتيجة في الشاشة")
    audit.add_argument("--no-nvd", action="store_true", help="ماتسألش قاعدة NVD عن الحزم المتثبتة")
    audit.add_argument("--nvd-max-queries", type=int, default=4, help="حد استعلامات NVD في الفحص (افتراضي 4)")
    audit.set_defaults(func=cmd_audit)

    checks = sub.add_parser("checks", help="اعرض الفحوص المتاحة")
    checks.set_defaults(func=cmd_checks)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
