"""توليد التقرير: ملف HTML واحد، عربي، من غير جافاسكريبت ومن غير أي ملف خارجي."""

from __future__ import annotations

import html

from .core import FAIL, OK, STATE_AR, UNKNOWN, WARN, summarize

CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; background: #0d1117; color: #e6edf3;
  font-family: "Segoe UI", Tahoma, "Noto Naskh Arabic", Arial, sans-serif;
  direction: rtl; line-height: 1.75; }
.wrap { max-width: 980px; margin: 0 auto; padding: 32px 20px 64px; }
header { border-bottom: 1px solid #21262d; padding-bottom: 18px; margin-bottom: 24px; }
h1 { font-size: 26px; margin: 0 0 6px; letter-spacing: .5px; }
.sub { color: #8b949e; font-size: 14px; }
.counts { display: flex; flex-wrap: wrap; gap: 10px; margin: 18px 0 6px; }
.chip { border: 1px solid #30363d; border-radius: 999px; padding: 6px 14px; font-size: 14px; }
.chip b { font-size: 16px; }
.ok { color: #3fb950; border-color: #238636; }
.warn { color: #d29922; border-color: #9e6a03; }
.fail { color: #f85149; border-color: #da3633; }
.unknown { color: #8b949e; border-color: #30363d; }
.note { color: #8b949e; font-size: 13px; margin-top: 4px; }
.cat { margin: 28px 0 10px; font-size: 15px; color: #8b949e; letter-spacing: 1px; }
.card { border: 1px solid #21262d; border-radius: 10px; padding: 16px 18px; margin-bottom: 12px; background: #11161d; }
.card h3 { margin: 0 0 6px; font-size: 17px; display: flex; justify-content: space-between; gap: 12px; }
.state { font-size: 13px; font-weight: 600; white-space: nowrap; }
.reason { margin: 4px 0 8px; }
.label { color: #8b949e; font-size: 13px; margin-top: 10px; }
pre { background: #0b0f14; border: 1px solid #21262d; border-radius: 8px; padding: 10px 12px;
  overflow-x: auto; direction: ltr; text-align: left; font-size: 13px; }
footer { margin-top: 40px; border-top: 1px solid #21262d; padding-top: 14px; color: #8b949e; font-size: 13px; }
"""

STATE_CLASS = {OK: "ok", WARN: "warn", FAIL: "fail", UNKNOWN: "unknown"}


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def render_html(findings, meta=None) -> str:
    meta = meta or {}
    counts = summarize(findings)
    parts = []
    parts.append("<!doctype html><html lang=\"ar\" dir=\"rtl\"><head><meta charset=\"utf-8\">")
    parts.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    parts.append(f"<title>تقرير حِصن — {_esc(meta.get('host', ''))}</title>")
    parts.append(f"<style>{CSS}</style></head><body><div class=\"wrap\">")

    parts.append("<header><h1>تقرير حِصن لتحصين السيرفر</h1>")
    host = _esc(meta.get("host", ""))
    when = _esc(meta.get("when", ""))
    parts.append(f"<div class=\"sub\">الجهاز: {host} · التاريخ: {when}</div>")

    parts.append("<div class=\"counts\">")
    for state in (FAIL, WARN, OK, UNKNOWN):
        parts.append(
            f"<span class=\"chip {STATE_CLASS[state]}\">{STATE_AR[state]} <b>{counts.get(state, 0)}</b></span>"
        )
    parts.append("</div>")
    parts.append(
        "<div class=\"note\">«مش مقاس» مش نجاح. أي فحص مش قادر يقيس حاجة بيقول السبب، "
        "ومابيتحسبش في صالحك.</div></header>"
    )

    order = [FAIL, WARN, UNKNOWN, OK]
    categories = []
    for finding in findings:
        if finding.category not in categories:
            categories.append(finding.category)

    for category in categories:
        group = [f for f in findings if f.category == category]
        group.sort(key=lambda f: order.index(f.state) if f.state in order else 99)
        parts.append(f"<div class=\"cat\">{_esc(category)}</div>")
        for finding in group:
            cls = STATE_CLASS.get(finding.state, "unknown")
            parts.append("<div class=\"card\">")
            parts.append(
                f"<h3><span>{_esc(finding.title)}</span>"
                f"<span class=\"state {cls}\">{_esc(STATE_AR.get(finding.state, finding.state))}</span></h3>"
            )
            parts.append(f"<div class=\"reason\">{_esc(finding.reason)}</div>")
            if finding.why:
                parts.append(f"<div class=\"label\">الخطر</div><div>{_esc(finding.why)}</div>")
            if finding.fix:
                parts.append(f"<div class=\"label\">الإصلاح</div><pre>{_esc(finding.fix)}</pre>")
            if finding.verify:
                parts.append(f"<div class=\"label\">إزاي تتأكد</div><pre>{_esc(finding.verify)}</pre>")
            parts.append("</div>")

    parts.append(
        "<footer>حِصن بيعمل قياسات محلية على الجهاز اللي بيشتغل عليه، ومابيبعتش أي حاجة لأي مكان. "
        "الفحص ده نقطة بداية، مش بديل عن مراجعة بشرية.</footer>"
    )
    parts.append("</div></body></html>")
    return "".join(parts)


def render_text(findings) -> str:
    counts = summarize(findings)
    lines = []
    for finding in findings:
        lines.append(f"[{STATE_AR.get(finding.state, finding.state)}] {finding.title}: {finding.reason}")
    lines.append("")
    lines.append(
        f"خطر {counts.get(FAIL, 0)} | تحذير {counts.get(WARN, 0)} | سليم {counts.get(OK, 0)} | "
        f"مش مقاس {counts.get(UNKNOWN, 0)} — «مش مقاس» مش نجاح"
    )
    return "\n".join(lines)
