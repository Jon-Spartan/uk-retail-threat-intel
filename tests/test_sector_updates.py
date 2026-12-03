import json
import unittest
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from official_updates import FILENAME as OFFICIAL, SOURCES, refresh_updates
from press_updates import FILENAME as PRESS, SANS_FEED, refresh_press
from sector_updates import FILENAME, build, read, validate


class SectorUpdatesTests(unittest.TestCase):
    def test_publish_classify_and_retain_evidence_when_one_source_fails(self):
        checked = datetime(2026, 12, 3, 12, tzinfo=timezone.utc)
        ncsc = SOURCES["ncsc"][1]
        sans_story = "https://isc.sans.edu/diary/rss/12345"

        def feed(*items):
            entries = "".join(
                f"<item><title>{title}</title><link>{url}</link><pubDate>"
                f"{format_datetime(checked - timedelta(hours=1))}</pubDate></item>"
                for title, url in items
            )
            return f'<rss version="2.0"><channel><title>Fixture</title>{entries}</channel></rss>'.encode()

        lead = ("Cyber security for UK retailers and suppliers", "https://www.ncsc.gov.uk/guidance/retail")
        payloads = {ncsc: feed(lead, lead), SANS_FEED: feed(("Patch guidance", sans_story))}

        def download(url, **kwargs):
            result = payloads.get(url, feed())
            if isinstance(result, Exception):
                raise result
            return result

        with TemporaryDirectory() as temporary, patch("feed_transport.download_source", side_effect=download):
            directory = Path(temporary)

            def collect(now):
                refresh_updates(directory / OFFICIAL, now)
                refresh_press(directory / PRESS, now, automated=True)
                build(directory, now)
                sector, official, press = [read(directory / name) for name in (FILENAME, OFFICIAL, PRESS)]
                validate(sector, official, press)
                return sector, official, press

            first, official, _ = collect(checked)
            self.assertEqual(first["records"][0]["functions"], ["physical_stores", "supply_chain"])
            self.assertTrue(first["records"][0]["uk_context"])
            self.assertEqual(official["observations"]["ncsc"]["deduplicated"], 1)
            self.assertEqual(official["observations"]["cisa"]["accepted"], 0)
            self.assertEqual(official["sources"]["cisa"], "current")

            payloads[ncsc] = ValueError("unavailable")
            second, official, press = collect(checked + timedelta(minutes=15))
            self.assertEqual(official["sources"]["ncsc"], "unavailable")
            self.assertEqual(official["observations"]["ncsc"]["last_success_at"], checked.isoformat())
            self.assertEqual(second["records"], first["records"])
            self.assertEqual(second["last_new_at"], first["last_new_at"])
            self.assertEqual(press["observation"]["accepted"], 1)

            tampered = json.loads(json.dumps(second))
            tampered["records"][0]["url"] = "https://example.invalid"
            with self.assertRaisesRegex(ValueError, "do not match"):
                validate(tampered, official, press)
