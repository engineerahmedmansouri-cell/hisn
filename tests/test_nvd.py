import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timezone

from hisn import nvd
from hisn.core import OK, FAIL, UNKNOWN, WARN, Ctx, check_package_cves


def nvd_payload(cve_id="CVE-2021-23017", score=9.8):
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "published": "2021-06-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "A resolver issue."}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]},
                    "references": [{"url": "https://nginx.org/en/security_advisories.html"}],
                }
            }
        ]
    }


def fake_fetcher(payload=None, error=None, calls=None):
    calls = calls if calls is not None else []

    def fetch(url, api_key, timeout):
        calls.append(url)
        if error:
            raise RuntimeError(error)
        return payload or nvd_payload()

    fetch.calls = calls
    return fetch


DPKG = """Package: nginx
Status: install ok installed
Version: 1.18.0-6.1
Package: bash
Status: install ok installed
Version: 5.2.15-2
"""


def make_root(files):
    root = tempfile.mkdtemp(prefix="hisn-nvd-")
    for relative, content in files.items():
        path = os.path.join(root, relative.lstrip("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
    return root


class LookupTests(unittest.TestCase):
    def test_cpe_carries_the_version(self):
        self.assertEqual(nvd.cpe_match("nginx", "1.18.0"), "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*")
        self.assertIsNone(nvd.cpe_match("bash", "5.2"))

    def test_severity_from_score(self):
        self.assertEqual(nvd.severity_from_score(9.8), "critical")
        self.assertEqual(nvd.severity_from_score(7.1), "high")
        self.assertEqual(nvd.severity_from_score(4), "medium")
        self.assertEqual(nvd.severity_from_score(None), "info")

    def test_live_answer_is_cached_and_reused(self):
        cache = os.path.join(tempfile.mkdtemp(), "nvd.json")
        fetcher = fake_fetcher()
        first = nvd.lookup([("nginx", "1.18.0")], fetcher=fetcher, cache_path=cache)
        self.assertEqual(first["items"][0]["source"], "live")
        self.assertEqual(len(fetcher.calls), 1)

        second = nvd.lookup([("nginx", "1.18.0")], fetcher=fetcher, cache_path=cache)
        self.assertEqual(second["items"][0]["source"], "cache")
        self.assertEqual(len(fetcher.calls), 1, "الإجابة التانية لازم تيجي من الكاش")

        stored = json.load(open(cache, encoding="utf-8"))
        self.assertIn("nginx@1.18.0", stored["entries"])

    def test_failure_falls_back_to_the_cache(self):
        cache = os.path.join(tempfile.mkdtemp(), "nvd.json")
        old = datetime.fromtimestamp(time.time() - nvd.CACHE_TTL_SECONDS * 2, tz=timezone.utc).isoformat()
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        with open(cache, "w", encoding="utf-8") as handle:
            json.dump({"updated_at": old, "entries": {"nginx@1.18.0": {"fetched_at": old, "cves": [{"id": "CVE-2021-23017", "score": 9.8, "severity": "critical", "references": []}]}}}, handle)

        result = nvd.lookup([("nginx", "1.18.0")], fetcher=fake_fetcher(error="network down"), cache_path=cache)
        self.assertEqual(result["items"][0]["source"], "cache")
        self.assertTrue(result["items"][0]["stale"])
        self.assertEqual(len(result["vulnerable"]), 1)

    def test_no_cache_and_failure_is_unavailable_not_clean(self):
        cache = os.path.join(tempfile.mkdtemp(), "nvd.json")
        result = nvd.lookup([("nginx", "1.18.0")], fetcher=fake_fetcher(error="network down"), cache_path=cache)
        self.assertEqual(result["items"][0]["source"], "unavailable")
        self.assertEqual(result["vulnerable"], [])
        self.assertEqual(result["meta"]["failed"], 1)


class PackageCheckTests(unittest.TestCase):
    def ctx(self, files=None, **kwargs):
        root = make_root(files if files is not None else {"/var/lib/dpkg/status": DPKG})
        kwargs.setdefault("nvd_cache", os.path.join(tempfile.mkdtemp(), "nvd.json"))
        return Ctx(root=root, **kwargs)

    def test_a_critical_cve_in_an_installed_package_is_a_fail(self):
        finding = check_package_cves(self.ctx(nvd_fetcher=fake_fetcher(nvd_payload(score=9.8))))
        self.assertEqual(finding.state, FAIL)
        self.assertIn("CVE-2021-23017", finding.evidence)

    def test_a_medium_cve_is_a_warning(self):
        finding = check_package_cves(self.ctx(nvd_fetcher=fake_fetcher(nvd_payload(score=5.0))))
        self.assertEqual(finding.state, WARN)

    def test_no_cves_is_ok(self):
        finding = check_package_cves(self.ctx(nvd_fetcher=fake_fetcher({"vulnerabilities": []})))
        self.assertEqual(finding.state, OK)

    def test_network_failure_without_cache_is_unknown(self):
        finding = check_package_cves(self.ctx(nvd_fetcher=fake_fetcher(error="network down")))
        self.assertEqual(finding.state, UNKNOWN)
        self.assertTrue(finding.reason.strip())

    def test_no_package_database_is_unknown(self):
        finding = check_package_cves(self.ctx(files={}))
        self.assertEqual(finding.state, UNKNOWN)

    def test_the_lookup_can_be_turned_off(self):
        finding = check_package_cves(self.ctx(nvd_enabled=False))
        self.assertEqual(finding.state, UNKNOWN)

    def test_only_packages_with_a_cpe_are_asked_about(self):
        calls = []
        check_package_cves(self.ctx(nvd_fetcher=fake_fetcher(calls=calls)))
        self.assertEqual(len(calls), 1)
        self.assertIn("nginx", calls[0])
        self.assertNotIn("bash", calls[0])


if __name__ == "__main__":
    unittest.main()
