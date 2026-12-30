# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Contracts for the sample-report SEO metadata script."""

import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "add-sample-seo.py"
spec = importlib.util.spec_from_file_location("add_sample_seo", SCRIPT)
seo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seo)

PAGE_URL = "https://example.github.io/repo/sample.html"
IMAGE_URL = "https://example.github.io/repo/docs/images/social-preview.png"
REPORT = (
    '<!DOCTYPE html>\n<html lang="en">\n<head>\n'
    '    <meta charset="UTF-8">\n'
    "    <title>AWS Observability Assessment Report — 111122223333</title>\n"
    "    <style>body{margin:0}</style>\n"
    "</head>\n<body><script>const t = '<title>keep</title>';</script></body>\n</html>"
)


class ApplySeoTests(unittest.TestCase):
    def setUp(self):
        self.meta = seo.SeoMeta(title="Sample & Report", description='Says "hi"')

    def test_replaces_title_and_inserts_metadata(self):
        result = seo.apply_seo(REPORT, self.meta, PAGE_URL, IMAGE_URL)
        self.assertIn("<title>Sample &amp; Report</title>", result)
        self.assertNotIn("111122223333</title>", result)
        self.assertIn('<meta name="description" content="Says &quot;hi&quot;">', result)
        self.assertIn(f'<link rel="canonical" href="{PAGE_URL}">', result)
        self.assertIn(f'<meta property="og:image" content="{IMAGE_URL}">', result)
        self.assertIn('<meta name="robots" content="index, follow">', result)

    def test_only_edits_the_head(self):
        result = seo.apply_seo(REPORT, self.meta, PAGE_URL, IMAGE_URL)
        self.assertIn("const t = '<title>keep</title>';", result)
        self.assertLess(result.index(seo.BLOCK_END), result.index("<style>"))

    def test_is_idempotent(self):
        once = seo.apply_seo(REPORT, self.meta, PAGE_URL, IMAGE_URL)
        twice = seo.apply_seo(once, self.meta, PAGE_URL, IMAGE_URL)
        self.assertEqual(once, twice)
        self.assertEqual(twice.count(seo.BLOCK_START), 1)

    def test_noindex_pages_are_still_followed(self):
        meta = seo.SeoMeta(title="t", description="d", indexable=False)
        result = seo.apply_seo(REPORT, meta, PAGE_URL, IMAGE_URL)
        self.assertIn('<meta name="robots" content="noindex, follow">', result)

    def test_rejects_report_without_title(self):
        with self.assertRaises(ValueError):
            seo.apply_seo(
                "<head><style></style></head>", self.meta, PAGE_URL, IMAGE_URL
            )


class MetaForTests(unittest.TestCase):
    def test_org_account_reports_are_noindex(self):
        meta = seo.meta_for(
            "sample-result/org-scan-sample/observability_assessment_222233334444.html"
        )
        self.assertFalse(meta.indexable)
        self.assertIn("222233334444", meta.title)

    def test_primary_samples_are_indexable(self):
        for path in (seo.SINGLE_ACCOUNT_SAMPLE, seo.ORG_SUMMARY_SAMPLE):
            with self.subTest(path=path):
                self.assertTrue(seo.meta_for(path).indexable)

    def test_unknown_path_is_rejected(self):
        with self.assertRaises(ValueError):
            seo.meta_for("sample-result/other.html")


class CommittedSampleTests(unittest.TestCase):
    """Regenerated samples must be re-run through scripts/add-sample-seo.py."""

    def test_every_committed_sample_has_current_metadata(self):
        for path in seo.sample_paths():
            relative_path = path.relative_to(seo.REPO_ROOT).as_posix()
            with self.subTest(path=relative_path):
                content = path.read_text(encoding="utf-8")
                expected = seo.apply_seo(
                    content,
                    seo.meta_for(relative_path),
                    f"{seo.DEFAULT_BASE_URL}/{relative_path}",
                    f"{seo.DEFAULT_BASE_URL}/{seo.SOCIAL_IMAGE}",
                )
                self.assertEqual(
                    content,
                    expected,
                    "Run python3 scripts/add-sample-seo.py after regenerating samples.",
                )


if __name__ == "__main__":
    unittest.main()
