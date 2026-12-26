"""عميل NVD: يسأل قاعدة الثغرات الرسمية عن مكوّن وإصدار، مع كاش وحد للمعدل.

نفس الفكرة اللي في مِرصاد، بلغة بايثون وبالمكتبة القياسية:

1. اللي بيخرج من الجهاز هو اسم المكوّن وإصداره بس. مفيش أي حاجة عن الجهاز نفسه.
2. الفحص مابيعتمدش على الشبكة. كل إجابة بتتحفظ، والإجابة الحديثة بتتستخدم من غير طلب،
   والطلب اللي بيفشل بيرجع لآخر إجابة محفوظة ومعاها تاريخها.
3. NVD مجاني وبحد معدل: 5 طلبات كل 30 ثانية من غير مفتاح. الطلبات متباعدة، والعدد
   محدود في الفحص الواحد، والمكرر بيتجاوب من الذاكرة.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL_SECONDS = 7 * 24 * 60 * 60
MIN_INTERVAL_SECONDS = 6.0
MIN_INTERVAL_WITH_KEY_SECONDS = 0.7
DEFAULT_CACHE = os.path.join(
    os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")), "hisn", "nvd.json"
)

# أسماء CPE 2.3 للحزم اللي بنعرف نقرا إصدارها من مدير الحزم. أي حزمة مش هنا
# مابتتسألش، عشان البحث بالكلمة بيلاقي ثغرات منتجات تانية بنفس الاسم.
CPE_NAMES = {
    "openssh-server": "cpe:2.3:a:openbsd:openssh",
    "openssh-client": "cpe:2.3:a:openbsd:openssh",
    "nginx": "cpe:2.3:a:nginx:nginx",
    "nginx-common": "cpe:2.3:a:nginx:nginx",
    "apache2": "cpe:2.3:a:apache:http_server",
    "apache2-bin": "cpe:2.3:a:apache:http_server",
    "php": "cpe:2.3:a:php:php",
    "sudo": "cpe:2.3:a:sudo:sudo",
}


def cpe_match(package: str, version: str):
    base = CPE_NAMES.get(package)
    if not base or not version:
        return None
    return f"{base}:{version}:*:*:*:*:*:*:*"


def severity_from_score(score):
    if not isinstance(score, (int, float)):
        return "info"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def read_cve(cve: dict) -> dict:
    metrics = cve.get("metrics") or {}
    score = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            score = (entries[0].get("cvssData") or {}).get("baseScore")
            if score is not None:
                break
    english = next((d for d in cve.get("descriptions") or [] if d.get("lang") == "en"), None)
    references = [r.get("url") for r in (cve.get("references") or []) if r.get("url")]
    return {
        "id": cve.get("id"),
        "score": score,
        "severity": severity_from_score(score),
        "published": cve.get("published"),
        "summary": (english or {}).get("value", "")[:400],
        "references": references[:4],
    }


def _http_get_json(url: str, api_key: str, timeout: float):
    request = urllib.request.Request(url, headers={"accept": "application/json"})
    if api_key:
        request.add_header("apiKey", api_key)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def fetch_product(package: str, version: str, *, fetcher=None, api_key: str = "", timeout: float = 15.0):
    match = cpe_match(package, version)
    if not match:
        raise ValueError(f"مفيش CPE للحزمة: {package}")
    url = f"{NVD_ENDPOINT}?virtualMatchString={urllib.parse.quote(match)}&resultsPerPage=20"
    fetcher = fetcher or _http_get_json
    payload = fetcher(url, api_key, timeout)
    cves = [read_cve(entry.get("cve") or {}) for entry in payload.get("vulnerabilities") or []]
    cves = [cve for cve in cves if cve.get("id")]
    cves.sort(key=lambda cve: (cve.get("score") is None, -(cve.get("score") or 0)))
    return cves[:10]


def load_cache(path: str):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            return {"updated_at": data.get("updated_at"), "entries": data.get("entries") or {}}
    except (OSError, ValueError):
        pass
    return None


def save_cache(cache: dict, path: str):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(cache, handle, ensure_ascii=False, indent=2)
    except OSError:
        pass


def lookup(packages, *, fetcher=None, cache_path: str = DEFAULT_CACHE, api_key: str = "",
           max_queries: int = 4, ttl_seconds: int = CACHE_TTL_SECONDS, now=None, sleep=None):
    """يسأل عن كل حزمة بإصدار، ويرجع نتيجة لكل واحدة مع مصدرها."""
    now = now or time.time
    sleep = sleep or time.sleep
    cache = load_cache(cache_path) or {"updated_at": None, "entries": {}}
    entries = cache["entries"]

    items = []
    seen = set()
    wanted = []
    for package, version in packages:
        if not version or package not in CPE_NAMES:
            continue
        key = f"{package}@{version}"
        if key in seen:
            continue
        seen.add(key)
        wanted.append((key, package, version))

    queries = 0
    failed = 0
    used_live = False
    used_stale = False

    for key, package, version in wanted[:max_queries]:
        cached = entries.get(key)
        fresh = False
        if cached:
            try:
                age = now() - datetime.fromisoformat(cached["fetched_at"]).timestamp()
                fresh = age < ttl_seconds
            except (KeyError, ValueError):
                fresh = False

        if fresh:
            items.append({"package": package, "version": version, "cves": cached.get("cves", []),
                          "source": "cache", "fetched_at": cached.get("fetched_at")})
            continue

        if queries:
            sleep(MIN_INTERVAL_WITH_KEY_SECONDS if api_key else MIN_INTERVAL_SECONDS)
        queries += 1
        try:
            cves = fetch_product(package, version, fetcher=fetcher, api_key=api_key)
            fetched_at = datetime.fromtimestamp(now(), tz=timezone.utc).isoformat()
            entries[key] = {"cves": cves, "fetched_at": fetched_at}
            items.append({"package": package, "version": version, "cves": cves,
                          "source": "live", "fetched_at": fetched_at})
            used_live = True
        except Exception as exc:  # الشبكة أو حد المعدل: منقعش الفحص
            failed += 1
            if cached:
                items.append({"package": package, "version": version, "cves": cached.get("cves", []),
                              "source": "cache", "fetched_at": cached.get("fetched_at"), "stale": True})
                used_stale = True
            else:
                items.append({"package": package, "version": version, "cves": [],
                              "source": "unavailable", "error": str(exc)})

    if used_live:
        cache["updated_at"] = datetime.fromtimestamp(now(), tz=timezone.utc).isoformat()
        save_cache(cache, cache_path)

    usable = [item for item in items if item.get("source") in ("live", "cache")]

    return {
        "items": items,
        "vulnerable": [item for item in items if item["cves"]],
        "meta": {
            "source": "live" if used_live else ("cache" if usable else "none"),
            "cache_date": cache.get("updated_at"),
            "stale": used_stale,
            "queries": queries,
            "failed": failed,
            "skipped": max(0, len(wanted) - max_queries),
            "checked": len(items),
        },
    }
