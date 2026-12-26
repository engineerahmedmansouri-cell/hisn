import unittest

from hisn.core import FAIL, OK, UNKNOWN, Finding
from hisn.report import render_html, render_text


def finding(**kwargs):
    base = dict(
        id="x", title="عنوان", category="قسم", state=OK, reason="سبب",
        why="", fix="", verify="", evidence="",
    )
    base.update(kwargs)
    return Finding(**base)


class ReportTests(unittest.TestCase):
    def test_html_is_rtl_and_has_no_script(self):
        page = render_html([finding()], {"host": "srv", "when": "2026-12-26"})
        self.assertIn('dir="rtl"', page)
        self.assertNotIn("<script", page.lower())

    def test_html_escapes_values_from_the_system(self):
        evil = finding(reason='<script>alert(1)</script>', state=FAIL)
        page = render_html([evil])
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_counts_appear_in_the_page(self):
        findings = [finding(), finding(state=FAIL, id="y"), finding(state=UNKNOWN, id="z")]
        page = render_html(findings)
        self.assertIn("خطر <b>1</b>", page)
        self.assertIn("مش مقاس <b>1</b>", page)

    def test_unknown_note_is_present(self):
        page = render_html([finding(state=UNKNOWN)])
        self.assertIn("«مش مقاس» مش نجاح", page)

    def test_text_summary_line(self):
        text = render_text([finding(), finding(state=FAIL, id="y")])
        self.assertIn("خطر 1", text)
        self.assertIn("مش نجاح", text)


if __name__ == "__main__":
    unittest.main()
