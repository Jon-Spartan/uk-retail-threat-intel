import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from briefings import kev_article_url, render_summary, validate_briefing
from decision_briefings import decision_candidates, qualifies
from threat_intel_pipeline import generate_briefing


NOW = datetime.now(timezone.utc)
CVE = "CVE-2026-12345"
STORE = {
    "source": "NHS England", "title": "WordPress plugin vulnerability under active exploitation",
    "url": "https://digital.nhs.uk/cyber-alerts/2026/cc-1234", "publication_date": NOW.date().isoformat(),
}
KEV = {
    "source": "CISA KEV Catalog", "title": f"CISA KEV addition: {CVE} in Example Gateway",
    "url": kev_article_url(CVE), "id": "cisa-kev-cve_2026_12345", "cves": [CVE],
    "_timestamp": NOW.timestamp(),
}


class DecisionBriefingTests(unittest.TestCase):
    def edition(self, candidates, period):
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
            edition, state = generate_briefing(candidates, period, "current", decision_mode=True)
        self.assertEqual(state, "available")
        validate_briefing(edition, period)
        return edition

    def test_daily_admits_specific_exploitation_and_can_be_quiet(self):
        guidance = {**STORE, "title": "WordPress security guidance"}
        negative = "WordPress advisory reports no known active exploitation"
        self.assertFalse(qualifies("NHS England", negative))
        self.assertFalse(qualifies("SANS Internet Storm Center", STORE["title"]))
        quiet = self.edition(decision_candidates([], [guidance], None, "daily", NOW), "daily")
        self.assertIn("No items met the follow-up threshold", render_summary(quiet))

        candidates = decision_candidates([], [guidance, STORE], None, "daily", NOW)
        document = self.edition(candidates, "daily")
        self.assertEqual(len(document["selection"]["facts"]), 1)
        self.assertEqual(document["selection"]["facts"], document["selection"]["recommendations"])
        summary = render_summary(document)
        self.assertIn("WordPress plugin vulnerability under active exploitation", summary)
        self.assertIn("Affected versions are unverified", summary)
        self.assertNotIn(guidance["title"], summary)

    def test_weekly_carries_prior_evidence_and_flags_verified_changes(self):
        candidates = decision_candidates([KEV], [STORE], None, "weekly", NOW)
        previous = self.edition(candidates, "weekly")
        next_week = NOW + timedelta(days=7, hours=1)
        version = {"vendor": "Example", "product": "Gateway", "from": "1.0", "before": "1.4"}
        remediation = {"affected_versions": [version], "vendor_advisories": []}
        updated = {**KEV, "classification": {
            "vulnerabilities": [{"id": CVE, "evidence": "cve_list", "remediation": remediation}],
        }}
        carried = decision_candidates([updated], [], previous, "weekly", next_week)
        by_url = {item["url"]: item["decision"] for item in carried}
        self.assertEqual(by_url[KEV["url"]]["status"], "updated")
        self.assertEqual(by_url[STORE["url"]]["status"], "last_available")
        self.assertEqual(by_url[STORE["url"]]["last_seen"], NOW.date().isoformat())
        self.assertEqual(by_url[KEV["url"]]["remediation"], remediation)
        self.assertEqual(decision_candidates([], [], previous, "weekly", NOW + timedelta(days=29)), [])


if __name__ == "__main__":
    unittest.main()
